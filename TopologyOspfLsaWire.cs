using System;
using System.Collections.Generic;
using System.Linq;

namespace CertExamStudio_V2._0;

internal readonly record struct OspfWireLsaKey(byte Type,uint Identity,uint AdvertisingRouter);
internal sealed record OspfWireLsa(OspfWireLsaHeader Header,byte[] Bytes)
{
    internal OspfWireLsaKey Key=>new(Header.Type,Header.Identity,Header.AdvertisingRouter);
}

// Bounded, receive-only wire database. Nothing here enters simulated SPF/RIB.
internal static class TopologyOspfLsaWire
{
    internal static OspfWireLsaKey Key(OspfWireLsaHeader h)=>new(h.Type,h.Identity,h.AdvertisingRouter);
    internal static OspfWireLsaHeader Header(byte[] b,int at=0)=>new((ushort)CloudEthernetWire.R16(b,at),b[at+2],b[at+3],CloudEthernetWire.R32(b,at+4),CloudEthernetWire.R32(b,at+8),CloudEthernetWire.R32(b,at+12),(ushort)CloudEthernetWire.R16(b,at+16),(ushort)CloudEthernetWire.R16(b,at+18));
    internal static byte[] Packet(byte type,uint id,uint area,byte[] payload)
    {
        if(payload.Length>1456)throw new ArgumentException("OSPF packet exceeds Ethernet IP MTU.");
        var b=new byte[24+payload.Length];b[0]=2;b[1]=type;CloudEthernetWire.W16(b,2,b.Length);
        CloudEthernetWire.W32(b,4,id);CloudEthernetWire.W32(b,8,area);payload.CopyTo(b,24);
        CloudEthernetWire.W16(b,12,TopologyCloudDhcpWire.Checksum(b));return b;
    }
    internal static bool Envelope(byte[] b,byte type,out string error)
    {
        error="Malformed OSPF type "+type+" packet";
        if(b.Length<24||b.Length>1480||b[0]!=2||b[1]!=type||CloudEthernetWire.R16(b,2)!=b.Length)return false;
        if(CloudEthernetWire.R16(b,14)!=0){error="OSPF LSA transfer authentication unsupported";return false;}
        var check=(byte[])b.Clone();Array.Clear(check,16,8);
        if(TopologyCloudDhcpWire.Checksum(check)!=0){error="Bad OSPF LSA transfer packet checksum";return false;}
        error="";return true;
    }
    internal static byte[] Frame(byte[] sourceMac,byte[] targetMac,uint source,uint target,byte[] packet)
    {
        if(packet.Length>1480)throw new ArgumentException("OSPF frame exceeds Ethernet IP MTU.");
        var f=new byte[34+packet.Length];var head=CloudEthernetWire.Packet(sourceMac,targetMac,source,target,89,Array.Empty<byte>());
        head.CopyTo(f,0);packet.CopyTo(f,34);CloudEthernetWire.W16(f,16,f.Length-14);f[15]=0xc0;f[22]=1;
        CloudEthernetWire.W16(f,24,0);CloudEthernetWire.W16(f,24,TopologyCloudDhcpWire.Checksum(f.AsSpan(14,20)));return f;
    }
    internal static byte[] Request(uint id,uint area,OspfWireLsaKey[] keys)
    {
        if(keys.Length is <1 or >16)throw new ArgumentException("LSR batch must contain 1-16 identities.");
        var payload=new byte[keys.Length*12];for(int i=0;i<keys.Length;i++)
        {int at=12*i;CloudEthernetWire.W32(payload,at,keys[i].Type);CloudEthernetWire.W32(payload,at+4,keys[i].Identity);CloudEthernetWire.W32(payload,at+8,keys[i].AdvertisingRouter);}
        return Packet(3,id,area,payload);
    }
    internal static byte[] Acknowledge(uint id,uint area,IEnumerable<OspfWireLsa> lsas)=>Packet(5,id,area,lsas.SelectMany(x=>x.Bytes.Take(20)).ToArray());
    internal static int Compare(OspfWireLsaHeader a,OspfWireLsaHeader b)
    {
        int sequence=unchecked((int)a.Sequence).CompareTo(unchecked((int)b.Sequence));if(sequence!=0)return sequence;
        int checksum=a.Checksum.CompareTo(b.Checksum);if(checksum!=0)return checksum;
        if(a.Age==3600&&b.Age!=3600)return 1;if(b.Age==3600&&a.Age!=3600)return -1;
        if(Math.Abs(a.Age-b.Age)>900)return b.Age.CompareTo(a.Age);return 0;
    }
    internal static bool Validate(byte[] bytes,out OspfWireLsa? lsa,out string error)
    {
        lsa=null;error="Invalid LSA length/header";if(bytes.Length<24)return false;
        var h=Header(bytes);
        if(h.Length!=bytes.Length||h.Age>3600||h.Type is <1 or >5||h.Sequence==0x80000000||h.Checksum==0||h.AdvertisingRouter==0||h.AdvertisingRouter>=0xe0000000)return false;
        int c0=0,c1=0;for(int i=2;i<bytes.Length;i++){c0=(c0+bytes[i])%255;c1=(c1+c0)%255;}
        if(c0!=0||c1!=0){error="Bad LSA Fletcher checksum";return false;}
        bool mask=Mask(CloudEthernetWire.R32(bytes,20));bool shape=false;
        switch(h.Type)
        {
            case 1:
                int count=CloudEthernetWire.R16(bytes,22),at=24;
                shape=h.Identity==h.AdvertisingRouter;
                for(int i=0;i<count&&shape;i++)
                {
                    if(at+12>bytes.Length||bytes[at+8] is <1 or >4){shape=false;break;}
                    at+=12+4*bytes[at+9];if(at>bytes.Length)shape=false;
                }
                shape&=at==bytes.Length;break;
            case 2:shape=mask&&bytes.Length>=28&&(bytes.Length-24)%4==0;break;
            case 3:case 4:shape=mask&&bytes.Length>=28&&(bytes.Length-28)%4==0;break;
            case 5:shape=mask&&bytes.Length>=36&&(bytes.Length-36)%12==0;break;
        }
        if(!shape){error="Malformed LSA type "+h.Type+" body";return false;}
        lsa=new(h,(byte[])bytes.Clone());error="";return true;
    }
    private static bool Mask(uint mask){uint inverse=~mask;return (inverse&unchecked(inverse+1))==0;}
    internal static bool Update(byte[] b,out OspfWireLsa[] lsas,out string error)
    {
        lsas=Array.Empty<OspfWireLsa>();if(!Envelope(b,4,out error))return false;
        error="Malformed LSU count or LSA lengths";if(b.Length<28)return false;
        uint count=CloudEthernetWire.R32(b,24);if(count is <1 or >64)return false;
        var result=new List<OspfWireLsa>();int at=28;
        for(int i=0;i<count;i++)
        {
            if(at+20>b.Length)return false;int length=CloudEthernetWire.R16(b,at+18);
            if(length<20||length>b.Length-at)return false;
            if(!Validate(b.AsSpan(at,length).ToArray(),out var lsa,out error))return false;
            result.Add(lsa!);at+=length;
        }
        if(at!=b.Length){error="Trailing bytes in LSU";return false;}
        lsas=result.ToArray();error="";return true;
    }
}

internal static partial class TopologyOspfWire
{
    private sealed class LsaReception
    {
        internal readonly Dictionary<OspfWireLsaKey,OspfWireLsaHeader> Summaries=new();
        internal readonly Dictionary<OspfWireLsaKey,OspfWireLsa> Bodies=new();
        internal readonly Dictionary<OspfWireLsaKey,double> Born=new();
        internal OspfWireLsaKey[] Outstanding=Array.Empty<OspfWireLsaKey>();
        internal byte[]? Request;
        internal bool SummariesComplete,Failed;
        internal int Pages,Tries,Bytes;
        internal long Requests,Updates,Acks;
        internal double Next,LastAck=double.NegativeInfinity;
        internal string Detail="Collecting peer DD summary pages";
    }
    private static void LsaDrop(Endpoint e,string error){e.Dropped++;e.Last=e.LastDrop=error;}
    private static bool CollectPage(NetworkTopologyData t,Runtime r,Endpoint e,Neighbor peer,OspfWireDescription dd)
    {
        var s=peer.Description!;var x=s.Lsas??=new();x.Pages++;
        if(x.Pages>64||dd.Headers.Select(TopologyOspfLsaWire.Key).Concat(x.Summaries.Keys).Distinct().Count()>256)
        {x.Failed=true;s.Paused=true;x.Detail="DD receive limit reached (64 pages / 256 LSA summaries); reconnect to retry";Event(t,e,x.Detail);return false;}
        foreach(var h in dd.Headers)
        {var key=TopologyOspfLsaWire.Key(h);if(!x.Summaries.TryGetValue(key,out var old)||TopologyOspfLsaWire.Compare(h,old)>0)x.Summaries[key]=h;}
        s.Headers=x.Summaries.Values.ToArray();
        if((dd.Flags&2)!=0){s.Detail=$"DD page {x.Pages} collected; {x.Summaries.Count} unique LSA summaries";return true;}
        x.SummariesComplete=true;s.Paused=true;s.Sequence=dd.Sequence;
        s.Detail=$"Peer DD summaries complete: {x.Pages} pages, {x.Summaries.Count} LSAs; final DD acknowledgment withheld; no FULL adjacency";
        x.Detail=x.Summaries.Count==0?"LSA validation checkpoint complete: empty peer summary set":"Requesting LSA bodies; no LSDB/RIB import";
        Event(t,e,s.Detail);LsaPoll(t,r,e,peer);return false;
    }
    private static bool LsaSend(NetworkTopologyData t,Endpoint e,Neighbor peer,byte[] packet,string operation)
    {
        var c=e.Config;
        if(!TopologyAccessLists.Permit(c.Router,c.Port,false,new(c.Address,peer.Address,"ospf")))
        {LsaDrop(e,"Outbound OSPF ACL denied "+operation);return false;}
        return TopologyCloudBridge.SendOspf(t,c.Cloud,c.Router,c.Port,TopologyOspfLsaWire.Frame(TopologyCloudDhcpWire.Mac(c.Mac),peer.Mac,c.Address,peer.Address,packet));
    }
    private static void LsaPoll(NetworkTopologyData t,Runtime r,Endpoint e,Neighbor peer)
    {
        var x=peer.Description?.Lsas;if(x==null||!x.SummariesComplete||x.Failed||r.Clock()<x.Next)return;
        if(x.Outstanding.Length==0)
        {
            x.Outstanding=x.Summaries.Keys.Where(k=>!x.Bodies.ContainsKey(k)).Take(16).ToArray();
            if(x.Outstanding.Length==0){SyncState(t,r,e,peer);return;}
            x.Request=TopologyOspfLsaWire.Request(e.Config.Id,unchecked((uint)e.Config.Area),x.Outstanding);x.Tries=0;
        }
        var remaining=x.Outstanding.Where(k=>!x.Bodies.ContainsKey(k)).ToArray();
        if(remaining.Length!=x.Outstanding.Length)
        {x.Outstanding=remaining;x.Request=TopologyOspfLsaWire.Request(e.Config.Id,unchecked((uint)e.Config.Area),remaining);}
        if(x.Tries>=4){x.Failed=true;x.Detail="LSR retry limit reached; reconnect bridge to retry";Event(t,e,x.Detail);return;}
        if(LsaSend(t,e,peer,x.Request!,"LSR"))x.Requests++;
        x.Tries++;x.Next=r.Clock()+5;
    }
    private static void LsaReceive(NetworkTopologyData t,Runtime r,Endpoint e,byte[] packet,uint source,byte[] mac)
    {
        if(!e.Config.LsaPreview){LsaDrop(e,"LSA body preview disabled; enable it in Cloud and reconnect");return;}
        if(!TopologyOspfLsaWire.Envelope(packet,4,out string error)){LsaDrop(e,error);return;}
        uint id=CloudEthernetWire.R32(packet,4);
        if(CloudEthernetWire.R32(packet,8)!=unchecked((uint)e.Config.Area)||!e.Neighbors.TryGetValue(id,out var peer)||peer.Address!=source||!mac.SequenceEqual(peer.Mac)||peer.Description?.Lsas is not LsaReception x||(!x.SummariesComplete&&!e.Config.SyncPreview)||x.Failed)
        {LsaDrop(e,"LSU requires matching on-link DD neighbor and completed peer summaries");return;}
        if(!TopologyOspfLsaWire.Update(packet,out var lsas,out error)){LsaDrop(e,error);return;}
        var accepted=new List<OspfWireLsa>();var echoes=new List<OspfWireLsa>();
        // Validate the entire packet before mutating receipt state or acknowledging.
        foreach(var lsa in lsas)
        {
            if(e.ModelExports.TryGetValue(lsa.Key,out var modelOwn))
            {
                if(!ModelFightback(t,r,e,modelOwn,lsa.Header))return;
                var pending=peer.Description!.Sync!.Retransmit;
                if(pending.TryGetValue(lsa.Key,out var retrans)&&retrans.Lsa.Header.Sequence==lsa.Header.Sequence&&retrans.Lsa.Header.Checksum==lsa.Header.Checksum)
                {pending.Remove(lsa.Key);peer.Description.Sync.AcksReceived++;}
                echoes.Add(lsa);continue;
            }
            if(e.Config.SyncPreview&&lsa.Header.AdvertisingRouter==e.Config.Id)
            {
                if(lsa.Header.Type!=1||lsa.Header.Identity!=e.Config.Id){LsaDrop(e,"Unsupported self-originated wire LSA");return;}
                if(!SyncFightback(t,r,e,lsa.Header))return;
                var pending=peer.Description!.Sync!.Retransmit;
                if(pending.TryGetValue(lsa.Key,out var retrans)&&retrans.Lsa.Header.Sequence==lsa.Header.Sequence&&retrans.Lsa.Header.Checksum==lsa.Header.Checksum)
                {pending.Remove(lsa.Key);peer.Description.Sync.AcksReceived++;}
                echoes.Add(lsa);continue;
            }
            if(!x.Summaries.TryGetValue(lsa.Key,out var expected))
            {
                if(!e.Config.SyncPreview)continue;
                if(x.Summaries.Count>=256){x.Failed=true;x.Detail="Wire LSA identity limit reached";return;}
                expected=lsa.Header;
            }
            if(TopologyOspfLsaWire.Compare(lsa.Header,expected)<0){LsaDrop(e,"LSU older than requested DD summary");return;}
            if(e.Config.SyncPreview&&e.WireCache.TryGetValue(lsa.Key,out var cached)&&TopologyOspfLsaWire.Compare(lsa.Header,cached.Lsa.Header)<0)
            {
                x.Summaries[lsa.Key]=cached.Lsa.Header;x.Bodies[lsa.Key]=cached.Lsa;x.Born[lsa.Key]=cached.Born;
                peer.Description!.Sync!.Retransmit[lsa.Key]=(cached.Lsa,0,0);continue;
            }
            if(x.Bodies.TryGetValue(lsa.Key,out var old)&&TopologyOspfLsaWire.Compare(lsa.Header,old.Header)<0)continue;
            accepted.Add(lsa);
        }
        accepted=accepted.GroupBy(v=>v.Key).Select(g=>g.Aggregate((a,b)=>TopologyOspfLsaWire.Compare(a.Header,b.Header)>=0?a:b)).ToList();
        if(e.Config.SyncPreview&&accepted.Select(l=>l.Key).Concat(x.Summaries.Keys).Distinct().Count()>256)
        {x.Failed=true;x.Detail="Wire LSA identity limit reached";return;}
        int additional=accepted.Sum(lsa=>lsa.Bytes.Length-(x.Bodies.TryGetValue(lsa.Key,out var old)?old.Bytes.Length:0));
        if(x.Bytes+additional>262144){x.Failed=true;x.Detail="LSA body memory limit reached (256 KiB per neighbor)";Event(t,e,x.Detail);return;}
        if(e.Config.SyncPreview)
        {
            var combined=e.WireCache.ToDictionary(p=>p.Key,p=>p.Value.Lsa);
            foreach(var lsa in accepted)if(!combined.TryGetValue(lsa.Key,out var old)||TopologyOspfLsaWire.Compare(lsa.Header,old.Header)>0)combined[lsa.Key]=lsa;
            if(combined.Count>256||combined.Values.Sum(l=>l.Bytes.Length)>262144){x.Failed=true;x.Detail="Shared wire database limit reached";return;}
        }
        foreach(var lsa in accepted)
        {
            x.Bodies[lsa.Key]=lsa;x.Born[lsa.Key]=r.Clock();
            if(e.Config.SyncPreview)
            {
                x.Summaries[lsa.Key]=lsa.Header;
                if(!e.WireCache.TryGetValue(lsa.Key,out var old)||TopologyOspfLsaWire.Compare(lsa.Header,old.Lsa.Header)>0)
                {e.WireCache[lsa.Key]=(lsa,r.Clock());SyncFlood(e,lsa,peer);}
            }
        }
        x.Bytes=x.Bodies.Values.Sum(l=>l.Bytes.Length);x.Updates++;
        if(e.Config.SyncPreview)
        {
            foreach(var lsa in accepted.Concat(echoes))if(peer.Description!.Sync!.PendingAcks.Count<257||peer.Description.Sync.PendingAcks.ContainsKey(lsa.Key))peer.Description.Sync.PendingAcks[lsa.Key]=lsa;
            SyncPoll(t,r,e,peer);
        }
        if(!e.Config.SyncPreview&&accepted.Count>0&&r.Clock()-x.LastAck>=.25)
        {
            if(LsaSend(t,e,peer,TopologyOspfLsaWire.Acknowledge(e.Config.Id,unchecked((uint)e.Config.Area),accepted),"LSAck")){x.Acks++;x.LastAck=r.Clock();}
        }
        if(x.Outstanding.Length>0&&x.Outstanding.All(x.Bodies.ContainsKey))
        {x.Outstanding=Array.Empty<OspfWireLsaKey>();x.Request=null;x.Tries=0;x.Next=r.Clock();}
        bool complete=x.Bodies.Count==x.Summaries.Count;
        string detail=complete?$"LSA validation checkpoint complete: {x.Bodies.Count} checksum-validated bodies; {(e.Config.RoutePreview?"wire SPF enabled; separate from simulated LSDB":"no LSDB/RIB import")}":$"LSA bodies validated {x.Bodies.Count}/{x.Summaries.Count}; requests pending";
        if(x.Detail!=detail){x.Detail=detail;Event(t,e,detail);}
        LsaPoll(t,r,e,peer);SyncState(t,r,e,peer);
    }
    private static string[] LsaDiagnostics(DescriptionSession s,bool routes=false)
    {
        var x=s.Lsas;if(x==null)return Array.Empty<string>();
        return new[]{$"    LSA receive preview: pages {x.Pages}, summaries {x.Summaries.Count}, validated {x.Bodies.Count}, pending {x.Summaries.Count-x.Bodies.Count}; LSR TX {x.Requests}, LSU RX {x.Updates}, LSAck TX {x.Acks}; {x.Detail}"}
            .Concat(x.Bodies.Values.OrderBy(v=>v.Header.Type).ThenBy(v=>v.Header.Identity).Select(v=>$"      Validated body: Type {v.Header.Type}, ID {TopologyStaticRouting.Format(v.Header.Identity)}, advertising router {TopologyStaticRouting.Format(v.Header.AdvertisingRouter)}, sequence 0x{v.Header.Sequence:X8}, bytes {v.Bytes.Length}; Fletcher checksum verified; {(v.Header.Age==3600?"MaxAge; ":"")}{(routes?"wire LSDB; prefixes considered by SPF":"not installed")}")).ToArray();
    }
}
