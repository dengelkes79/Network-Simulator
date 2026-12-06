using System;
using System.Collections.Generic;
using System.Linq;

namespace CertExamStudio_V2._0;

internal static class TopologyOspfOriginWire
{
    internal static void Fletcher(byte[] b)
    {
        b[16]=b[17]=0;int c0=0,c1=0;for(int i=2;i<b.Length;i++){c0=(c0+b[i])%255;c1=(c1+c0)%255;}
        int x=((b.Length-17)*c0-c1)%255;if(x<=0)x+=255;int y=510-c0-x;if(y>255)y-=255;b[16]=(byte)x;b[17]=(byte)y;
    }
    internal static OspfWireLsa Router(uint id,uint sequence,(uint Id,uint Data,byte Type,int Cost)[] links)
    {
        if(links.Length>100)throw new ArgumentException("Wire Router-LSA supports at most 100 links.");
        var b=new byte[24+12*links.Length];b[2]=2;b[3]=1;CloudEthernetWire.W32(b,4,id);CloudEthernetWire.W32(b,8,id);CloudEthernetWire.W32(b,12,sequence);
        CloudEthernetWire.W16(b,18,b.Length);CloudEthernetWire.W16(b,22,links.Length);
        for(int i=0;i<links.Length;i++){int at=24+12*i;var l=links[i];CloudEthernetWire.W32(b,at,l.Id);CloudEthernetWire.W32(b,at+4,l.Data);b[at+8]=l.Type;CloudEthernetWire.W16(b,at+10,Math.Clamp(l.Cost,1,65535));}
        Fletcher(b);return new(TopologyOspfLsaWire.Header(b),b);
    }
    internal static OspfWireLsa Age(OspfWireLsa lsa,int seconds)
    {var b=(byte[])lsa.Bytes.Clone();CloudEthernetWire.W16(b,0,Math.Clamp(lsa.Header.Age+seconds,0,3600));return new(TopologyOspfLsaWire.Header(b),b);}
    internal static byte[] Update(uint id,uint area,OspfWireLsa lsa)
    {var payload=new byte[4+lsa.Bytes.Length];CloudEthernetWire.W32(payload,0,1);lsa.Bytes.CopyTo(payload,4);return TopologyOspfLsaWire.Packet(4,id,area,payload);}
}

internal static partial class TopologyOspfWire
{
    private sealed class Origin
    {
        internal OspfWireLsa? Lsa;
        internal double Born=double.NegativeInfinity;
        internal bool Failed;
    }
    private sealed class SyncSession
    {
        internal OspfWireLsaHeader[] Summary=Array.Empty<OspfWireLsaHeader>();
        internal int Cursor;
        internal bool LastMore=true,ExchangeDone,FinalReply;
        internal readonly Queue<OspfWireLsaKey> Replies=new();
        internal readonly Dictionary<OspfWireLsaKey,OspfWireLsa> PendingAcks=new();
        internal double NextAck;
        internal readonly Dictionary<OspfWireLsaKey,(OspfWireLsa Lsa,double Next,int Tries)> Retransmit=new();
        internal double LastRequest=double.NegativeInfinity;
        internal long RequestsReceived,UpdatesSent,AcksReceived;
    }
    private static string OriginKey(Endpoint e)=>e.Config.Router.Id+"|"+e.Config.Id+"|"+e.Config.Area;
    private static (uint Dr,uint Bdr) WireElection(Endpoint e)
    {
        var p=e.Neighbors.Values.Where(p=>p.State!="INIT").OrderByDescending(p=>p.Priority).ThenByDescending(p=>p.Id).FirstOrDefault(p=>p.Dr!=0);
        return p==null?(0,0):(p.Dr,p.Bdr);
    }
    private static void EnsureOrigin(NetworkTopologyData t,Runtime r,Endpoint e)
    {
        if(!e.Config.SyncPreview)return;
        if(!r.Origins.TryGetValue(OriginKey(e),out var origin))r.Origins[OriginKey(e)]=origin=new();e.Origin=origin;
        if(origin.Failed)return;
        var c=e.Config;var links=WireLinks(e).ToList();
        if(c.TopologyPreview&&e.ModelCurrent.TryGetValue(new(1,c.Id,c.Id),out var local))
            links.AddRange(ReadLinks(local));
        else
        foreach(var pair in c.Router.Cli.Running.Where(p=>p.Key.StartsWith("Loopback",StringComparison.OrdinalIgnoreCase)&&p.Value.AdminUp).OrderBy(p=>p.Key,StringComparer.Ordinal))
            if(TopologyOspfRouting.Active(c.Router,pair.Key,pair.Value.Address,out int area)&&area==c.Area&&TopologyStaticRouting.ParseIp(pair.Value.Address,out uint ip))links.Add((ip,uint.MaxValue,3,TopologyOspfRouting.Cost(c.Router,pair.Key)));
        if(links.Count>100){origin.Failed=true;LsaDrop(e,"Wire synchronization supports at most 100 local Router-LSA links");return;}
        uint sequence=origin.Lsa?.Header.Sequence??0x80000000;
        var candidate=TopologyOspfOriginWire.Router(c.Id,unchecked(sequence+1),links.ToArray());
        if(origin.Lsa!=null&&origin.Lsa.Bytes.AsSpan(20).SequenceEqual(candidate.Bytes.AsSpan(20))&&r.Clock()-origin.Born<1800)return;
        if(origin.Lsa!=null&&r.Clock()-origin.Born<5)return;
        if(sequence==0x7fffffff){origin.Failed=true;LsaDrop(e,"Wire LSA MaxSequence rollover is unsupported; synchronization stopped");return;}
        origin.Lsa=candidate;origin.Born=r.Clock();
        Event(t,e,$"Originated wire Router-LSA {TopologyStaticRouting.Format(c.Id)} sequence 0x{candidate.Header.Sequence:X8}; {links.Count} links; {RouteMode(e)}");
        SyncFlood(e,candidate,null);
    }
    private static Dictionary<OspfWireLsaKey,OspfWireLsa> WireDatabase(Runtime r,Endpoint e)
    {
        var db=new Dictionary<OspfWireLsaKey,OspfWireLsa>();
        foreach(var pair in e.WireCache.ToArray())
        {
            var aged=TopologyOspfOriginWire.Age(pair.Value.Lsa,(int)Math.Max(0,r.Clock()-pair.Value.Born));
            if(aged.Header.Age==3600){e.WireCache.Remove(pair.Key);continue;}
            db[pair.Key]=aged;
        }
        foreach(var pair in e.ModelExports)if(pair.Value.Lsa is OspfWireLsa export)db[pair.Key]=TopologyOspfOriginWire.Age(export,(int)Math.Max(0,r.Clock()-pair.Value.Born));
        if(e.Origin?.Lsa is OspfWireLsa own)db[own.Key]=TopologyOspfOriginWire.Age(own,(int)Math.Max(0,r.Clock()-e.Origin.Born));
        return db;
    }
    private static void SyncFlood(Endpoint e,OspfWireLsa lsa,Neighbor? except)
    {
        foreach(var p in e.Neighbors.Values.Where(p=>p!=except&&p.Description?.Sync!=null&&p.Description.Negotiated))
        {
            var s=p.Description!.Sync!;
            if(s.Retransmit.Count<257||s.Retransmit.ContainsKey(lsa.Key))s.Retransmit[lsa.Key]=(lsa,0,0);
        }
    }
    private static void SyncState(NetworkTopologyData t,Runtime r,Endpoint e,Neighbor peer)
    {
        var s=peer.Description;var x=s?.Lsas;if(s?.Sync is not SyncSession sync||!sync.ExchangeDone||x==null||x.Failed||e.Origin?.Failed==true)return;
        string state=x.Summaries.Keys.All(x.Bodies.ContainsKey)?"FULL":"LOADING";
        if(peer.State!=state){string old=peer.State;AdjacencyLog(t,e,peer,old,state,"Wire database synchronization");peer.State=state;Event(t,e,$"{TopologyStaticRouting.Format(peer.Id)} {old} -> {state}; wire database synchronization; {RouteMode(e)}");}
    }
    private static void SyncDone(NetworkTopologyData t,Runtime r,Endpoint e,Neighbor peer)
    {
        var s=peer.Description!;s.Sync!.ExchangeDone=true;s.Lsas??=new();s.Lsas.SummariesComplete=true;s.Paused=false;
        s.Detail="Bidirectional DD exchange complete; wire synchronization enabled; "+RouteMode(e);
        LsaPoll(t,r,e,peer);SyncState(t,r,e,peer);
        if(e.Origin?.Lsa is OspfWireLsa own)SyncFlood(e,own,null);
    }
    private static void SyncPrepare(Runtime r,Endpoint e,Neighbor peer,bool initialize=false)
    {
        var s=peer.Description!;
        if(initialize){s.Lsas??=new();s.Sync=new(){Summary=WireDatabase(r,e).Values.Select(l=>l.Header).OrderBy(h=>h.Type).ThenBy(h=>h.Identity).ThenBy(h=>h.AdvertisingRouter).ToArray()};}
        var sync=s.Sync!;var page=sync.Summary.Skip(sync.Cursor).Take(72).ToArray();sync.Cursor+=page.Length;sync.LastMore=sync.Cursor<sync.Summary.Length;
        byte flags=(byte)((s.Master?1:0)|(sync.LastMore?2:0));
        s.LastSent=TopologyOspfDescriptionWire.Frame(TopologyCloudDhcpWire.Mac(e.Config.Mac),peer.Mac,e.Config.Address,peer.Address,new(e.Config.Id,unchecked((uint)e.Config.Area),1500,2,flags,s.Sequence,page));
        s.Next=r.Clock()+5;s.Retries=0;
    }
    private static bool SyncCollect(NetworkTopologyData t,Runtime r,Endpoint e,Neighbor peer,OspfWireDescription dd)
    {
        var s=peer.Description!;var x=s.Lsas??=new();
        if(++x.Pages>64||dd.Headers.Select(TopologyOspfLsaWire.Key).Concat(x.Summaries.Keys).Distinct().Count()>256)
        {DescriptionRestart(t,r,e,peer,"Wire DD database limit exceeded");return false;}
        var db=WireDatabase(r,e);
        foreach(var h in dd.Headers)
        {
            var key=TopologyOspfLsaWire.Key(h);
            if(e.ModelExports.TryGetValue(key,out var modelOwn))
            {if(!ModelFightback(t,r,e,modelOwn,h))return false;continue;}
            if(h.AdvertisingRouter==e.Config.Id)
            {
                if(h.Type!=1||h.Identity!=e.Config.Id){DescriptionRestart(t,r,e,peer,"Unsupported self-originated LSA in peer database");return false;}
                if(!SyncFightback(t,r,e,h))return false;
                continue;
            }
            if(!x.Summaries.TryGetValue(key,out var old)||TopologyOspfLsaWire.Compare(h,old)>0)x.Summaries[key]=h;
            if(db.TryGetValue(key,out var known)&&TopologyOspfLsaWire.Compare(known.Header,h)>=0)
            {x.Bodies[key]=known;x.Born[key]=r.Clock();}
        }
        x.Bytes=x.Bodies.Values.Sum(l=>l.Bytes.Length);s.Headers=x.Summaries.Values.ToArray();return true;
    }
    private static bool SyncFightback(NetworkTopologyData t,Runtime r,Endpoint e,OspfWireLsaHeader h)
    {
        if(e.Origin?.Lsa is not OspfWireLsa own)return false;
        if(TopologyOspfLsaWire.Compare(h,own.Header)<=0)return true;
        if(h.Sequence==0x7fffffff){e.Origin.Failed=true;LsaDrop(e,"Self Router-LSA at MaxSequence; wire synchronization stopped");foreach(var p in e.Neighbors.Values)p.State="EXSTART";return false;}
        var bytes=(byte[])own.Bytes.Clone();CloudEthernetWire.W16(bytes,0,0);CloudEthernetWire.W32(bytes,12,unchecked(h.Sequence+1));TopologyOspfOriginWire.Fletcher(bytes);
        var next=new OspfWireLsa(TopologyOspfLsaWire.Header(bytes),bytes);e.Origin.Lsa=next;e.Origin.Born=r.Clock();SyncFlood(e,next,null);Event(t,e,"Wire self Router-LSA sequence recovery");return true;
    }
    private static bool SyncDescription(NetworkTopologyData t,Runtime r,Endpoint e,Neighbor peer,OspfWireDescription dd,bool negotiation)
    {
        var s=peer.Description!;
        if(negotiation)
        {
            if(s.Master&&!SyncCollect(t,r,e,peer,dd))return false;
            if(s.Master)s.Sequence=unchecked(s.Sequence+1);
            SyncPrepare(r,e,peer,true);DescriptionSend(t,r,e,peer);return true;
        }
        if(s.Sync?.ExchangeDone==true){DescriptionRestart(t,r,e,peer,"Unexpected DD after ExchangeDone");return false;}
        if(!SyncCollect(t,r,e,peer,dd))return false;
        var sync=s.Sync!;
        if(s.Master)
        {
            if(!sync.LastMore&&(dd.Flags&2)==0){SyncDone(t,r,e,peer);return true;}
            s.Sequence=unchecked(s.Sequence+1);SyncPrepare(r,e,peer);DescriptionSend(t,r,e,peer);
        }
        else
        {
            s.Sequence=dd.Sequence;SyncPrepare(r,e,peer);sync.FinalReply=!sync.LastMore&&(dd.Flags&2)==0;
            if(DescriptionSend(t,r,e,peer)&&sync.FinalReply)SyncDone(t,r,e,peer);
        }
        return true;
    }
    private static void SyncPoll(NetworkTopologyData t,Runtime r,Endpoint e,Neighbor peer)
    {
        var s=peer.Description;if(s?.Sync is not SyncSession sync)return;
        if(s.Lsas?.Failed==true||e.Origin?.Failed==true){DescriptionRestart(t,r,e,peer,"Wire synchronization failed; retry or resource limit");return;}
        var db=WireDatabase(r,e);int budget=8;
        if(sync.PendingAcks.Count>0&&r.Clock()>=sync.NextAck)
        {
            var ack=sync.PendingAcks.Values.Take(64).ToArray();sync.NextAck=r.Clock()+.25;
            if(LsaSend(t,e,peer,TopologyOspfLsaWire.Acknowledge(e.Config.Id,unchecked((uint)e.Config.Area),ack),"LSAck"))
            {foreach(var lsa in ack)sync.PendingAcks.Remove(lsa.Key);if(s.Lsas!=null)s.Lsas.Acks++;}
        }
        while(sync.Replies.Count>0&&budget-->0)
        {
            var key=sync.Replies.Dequeue();if(!db.TryGetValue(key,out var lsa))continue;
            if(LsaSend(t,e,peer,TopologyOspfOriginWire.Update(e.Config.Id,unchecked((uint)e.Config.Area),lsa),"LSR response"))sync.UpdatesSent++;
        }
        foreach(var pair in sync.Retransmit.ToArray())
        {
            if(r.Clock()<pair.Value.Next||budget--<=0)continue;
            if(pair.Value.Tries>=4){DescriptionRestart(t,r,e,peer,"Wire LSU acknowledgment retry limit");return;}
            var lsa=db.TryGetValue(pair.Key,out var current)&&current.Header.Sequence==pair.Value.Lsa.Header.Sequence&&current.Header.Checksum==pair.Value.Lsa.Header.Checksum?TopologyOspfOriginWire.Age(current,1):TopologyOspfOriginWire.Age(pair.Value.Lsa,1+5*pair.Value.Tries);
            if(LsaSend(t,e,peer,TopologyOspfOriginWire.Update(e.Config.Id,unchecked((uint)e.Config.Area),lsa),"wire LSU"))sync.UpdatesSent++;
            sync.Retransmit[pair.Key]=(pair.Value.Lsa,r.Clock()+5,pair.Value.Tries+1);
        }
        SyncState(t,r,e,peer);
    }
    private static void SyncControl(NetworkTopologyData t,Runtime r,Endpoint e,byte[] packet,uint source,byte[] mac)
    {
        byte type=packet[1];
        if(!TopologyOspfLsaWire.Envelope(packet,type,out string error)){LsaDrop(e,error);return;}
        uint id=CloudEthernetWire.R32(packet,4);
        if(!e.Config.SyncPreview||CloudEthernetWire.R32(packet,8)!=unchecked((uint)e.Config.Area)||!e.Neighbors.TryGetValue(id,out var peer)||peer.Address!=source||!mac.SequenceEqual(peer.Mac)||peer.Description?.Sync is not SyncSession sync||!peer.Description.Negotiated)
        {LsaDrop(e,"LSR/LSAck requires matching wire synchronization neighbor");return;}
        if(type==3)
        {
            if(packet.Length<36||(packet.Length-24)%12!=0){LsaDrop(e,"Malformed LSR identities");return;}
            if(r.Clock()-sync.LastRequest<.25)return;sync.LastRequest=r.Clock();var db=WireDatabase(r,e);var requested=new List<OspfWireLsaKey>();
            for(int at=24;at<packet.Length;at+=12)
            {
                uint kind=CloudEthernetWire.R32(packet,at);if(kind is <1 or >5){LsaDrop(e,"Unsupported LSR type");return;}
                var key=new OspfWireLsaKey((byte)kind,CloudEthernetWire.R32(packet,at+4),CloudEthernetWire.R32(packet,at+8));
                if(!db.ContainsKey(key)){DescriptionRestart(t,r,e,peer,"BadLSReq: requested LSA absent from wire database");return;}requested.Add(key);
            }
            foreach(var key in requested.Distinct())if(sync.Replies.Count<128&&!sync.Replies.Contains(key))sync.Replies.Enqueue(key);
            sync.RequestsReceived++;SyncPoll(t,r,e,peer);
        }
        else if(type==5)
        {
            if(packet.Length<44||(packet.Length-24)%20!=0){LsaDrop(e,"Malformed LSAck headers");return;}
            for(int at=24;at<packet.Length;at+=20)
            {
                var h=TopologyOspfLsaWire.Header(packet,at);var key=TopologyOspfLsaWire.Key(h);
                if(sync.Retransmit.TryGetValue(key,out var pending)&&h.Sequence==pending.Lsa.Header.Sequence&&h.Checksum==pending.Lsa.Header.Checksum)
                {sync.Retransmit.Remove(key);sync.AcksReceived++;}
            }
        }
    }
    private static void SyncFlush(NetworkTopologyData t,Endpoint e)
    {
        if(e.Origin?.Lsa is not OspfWireLsa own)return;
        var exports=e.ModelExports.Values.Select(o=>o.Lsa).Where(l=>l!=null).Cast<OspfWireLsa>().Append(own);
        foreach(var lsa in exports)
        foreach(var p in e.Neighbors.Values.Where(p=>p.Description?.Sync!=null))
            LsaSend(t,e,p,TopologyOspfOriginWire.Update(e.Config.Id,unchecked((uint)e.Config.Area),TopologyOspfOriginWire.Age(lsa,3600)),"wire LSA withdrawal");
    }
}
