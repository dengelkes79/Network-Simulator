using System;
using System.Linq;

namespace CertExamStudio_V2._0;

internal sealed record OspfWireLsaHeader(ushort Age, byte Options, byte Type, uint Identity, uint AdvertisingRouter, uint Sequence, ushort Checksum, ushort Length);
internal sealed record OspfWireDescription(uint RouterId, uint Area, ushort Mtu, byte Options, byte Flags, uint Sequence, OspfWireLsaHeader[] Headers);

// DD negotiation checkpoint, RFC 2328 sections 10.6, 10.8 and A.3.3.
internal static class TopologyOspfDescriptionWire
{
    internal const ushort Mtu = 1500;
    internal static byte[] Encode(OspfWireDescription dd)
    {
        if(dd.Headers.Length>72)throw new ArgumentException("DD preview page exceeds Ethernet MTU.");
        var b=new byte[32+20*dd.Headers.Length];b[0]=2;b[1]=2;
        CloudEthernetWire.W16(b,2,b.Length);CloudEthernetWire.W32(b,4,dd.RouterId);CloudEthernetWire.W32(b,8,dd.Area);
        CloudEthernetWire.W16(b,24,dd.Mtu);b[26]=dd.Options;b[27]=dd.Flags;CloudEthernetWire.W32(b,28,dd.Sequence);
        for(int i=0;i<dd.Headers.Length;i++)
        {
            int n=32+20*i;var h=dd.Headers[i];CloudEthernetWire.W16(b,n,h.Age);b[n+2]=h.Options;b[n+3]=h.Type;
            CloudEthernetWire.W32(b,n+4,h.Identity);CloudEthernetWire.W32(b,n+8,h.AdvertisingRouter);CloudEthernetWire.W32(b,n+12,h.Sequence);
            CloudEthernetWire.W16(b,n+16,h.Checksum);CloudEthernetWire.W16(b,n+18,h.Length);
        }
        CloudEthernetWire.W16(b,12,TopologyCloudDhcpWire.Checksum(b));return b;
    }
    internal static OspfWireDescription? Decode(byte[] b,out string error)
    {
        error="Malformed OSPF Database Description";
        if(b.Length<32||b.Length>1480||b[0]!=2||b[1]!=2||CloudEthernetWire.R16(b,2)!=b.Length||(b.Length-32)%20!=0||(b[27]&~7)!=0)return null;
        if(CloudEthernetWire.R16(b,14)!=0){error="DD authentication unsupported";return null;}
        var check=(byte[])b.Clone();Array.Clear(check,16,8);
        if(TopologyCloudDhcpWire.Checksum(check)!=0){error="Bad DD OSPF checksum";return null;}
        uint id=CloudEthernetWire.R32(b,4);
        if(id==0||id>=0xe0000000){error="Invalid DD router ID";return null;}
        var headers=new OspfWireLsaHeader[(b.Length-32)/20];
        for(int i=0;i<headers.Length;i++)
        {
            int n=32+20*i;var h=new OspfWireLsaHeader((ushort)CloudEthernetWire.R16(b,n),b[n+2],b[n+3],CloudEthernetWire.R32(b,n+4),CloudEthernetWire.R32(b,n+8),CloudEthernetWire.R32(b,n+12),(ushort)CloudEthernetWire.R16(b,n+16),(ushort)CloudEthernetWire.R16(b,n+18));
            if(h.Age>3600||h.Type is <1 or >5||h.AdvertisingRouter==0||h.AdvertisingRouter>=0xe0000000||h.Sequence==0x80000000||h.Checksum==0||h.Length<20)
            {error="Invalid or unsupported LSA summary header";return null;}
            headers[i]=h;
        }
        error="";return new(id,CloudEthernetWire.R32(b,8),(ushort)CloudEthernetWire.R16(b,24),b[26],b[27],CloudEthernetWire.R32(b,28),headers);
    }
    internal static byte[] Frame(byte[] sourceMac,byte[] targetMac,uint source,uint target,OspfWireDescription dd)
    {
        return TopologyOspfLsaWire.Frame(sourceMac,targetMac,source,target,Encode(dd));
    }
}

internal static partial class TopologyOspfWire
{
    private sealed class DescriptionSession
    {
        internal uint Sequence;
        internal bool Master, Negotiated, Paused;
        internal byte Options;
        internal byte[]? LastSent, LastReceived;
        internal OspfWireDescription? LastDescription;
        internal LsaReception? Lsas;
        internal SyncSession? Sync;
        internal double Next, LastTransmit=double.NegativeInfinity;
        internal int Retries, Restarts;
        internal long Sent, Received;
        internal OspfWireLsaHeader[] Headers=Array.Empty<OspfWireLsaHeader>();
        internal string Detail="Negotiating DD master/slave; MTU 1500";
    }
    private static void DescriptionStart(Runtime r,Neighbor peer)
    {
        peer.Description=new(){Sequence=unchecked(++r.Sequence),Next=r.Clock()};peer.State="EXSTART";
    }
    private static void DescriptionPoll(NetworkTopologyData t,Runtime r,Endpoint e,Neighbor peer)
    {
        LsaPoll(t,r,e,peer);
        SyncPoll(t,r,e,peer);
        var s=peer.Description;if(s==null||s.Paused||s.Sync?.ExchangeDone==true||r.Clock()<s.Next)return;
        // Only ExStart and the negotiated master retransmit without a received DD.
        if(s.Negotiated&&!s.Master)return;
        if(s.Retries>=4){s.Paused=true;s.Detail="DD retry limit reached; reconnect bridge to retry";Event(t,e,TopologyStaticRouting.Format(peer.Id)+": "+s.Detail);return;}
        if(s.LastSent==null)DescriptionPrepare(e,peer,7);
        DescriptionSend(t,r,e,peer);s.Retries++; // ACL denial must not become a busy retry loop.
        s.Next=r.Clock()+5;
    }
    private static void DescriptionPrepare(Endpoint e,Neighbor peer,byte flags)
    {
        var c=e.Config;var s=peer.Description!;
        // M remains set: local database export is deliberately unfinished in this checkpoint.
        s.LastSent=TopologyOspfDescriptionWire.Frame(TopologyCloudDhcpWire.Mac(c.Mac),peer.Mac,c.Address,peer.Address,
            new(c.Id,unchecked((uint)c.Area),TopologyOspfDescriptionWire.Mtu,2,flags,s.Sequence,Array.Empty<OspfWireLsaHeader>()));
    }
    private static bool DescriptionSend(NetworkTopologyData t,Runtime r,Endpoint e,Neighbor peer)
    {
        var s=peer.Description!;var c=e.Config;
        s.LastTransmit=r.Clock();
        if(!TopologyAccessLists.Permit(c.Router,c.Port,false,new(c.Address,peer.Address,"ospf")))
        {e.Dropped++;s.Detail="Outbound OSPF ACL denied DD";return false;}
        if(!TopologyCloudBridge.SendOspf(t,c.Cloud,c.Router,c.Port,s.LastSent!))return false;
        s.Sent++;return true;
    }
    private static void DescriptionRestart(NetworkTopologyData t,Runtime r,Endpoint e,Neighbor peer,string why)
    {
        var s=peer.Description!;s.Restarts++;s.Sync=null;s.Lsas=null;s.LastDescription=null;s.Headers=Array.Empty<OspfWireLsaHeader>();s.Negotiated=false;s.LastReceived=null;s.LastSent=null;
        s.Sequence=unchecked(++r.Sequence);s.Retries=0;s.Next=r.Clock()+5;s.Paused=s.Restarts>=3;AdjacencyLog(t,e,peer,peer.State,"EXSTART",why);peer.State="EXSTART";
        s.Detail=why+(s.Paused?"; restart limit reached; reconnect bridge to retry":"; DD negotiation restarts in 5 seconds");
        Event(t,e,TopologyStaticRouting.Format(peer.Id)+": "+s.Detail);
    }
    private static void DescriptionReceive(NetworkTopologyData t,Runtime r,Endpoint e,byte[] body,uint source,byte[] mac)
    {
        void Drop(string why){e.Dropped++;e.Last=e.LastDrop=why;}
        if(!e.Config.DatabasePreview){Drop("DD preview disabled; enable it in Cloud and reconnect");return;}
        var dd=TopologyOspfDescriptionWire.Decode(body,out string error);
        if(dd==null){Drop(error);return;}
        if(dd.Area!=unchecked((uint)e.Config.Area)||!e.Neighbors.TryGetValue(dd.RouterId,out var peer)||peer.Address!=source||!mac.SequenceEqual(peer.Mac)||peer.Description==null)
        {Drop("DD requires an eligible two-way Hello neighbor with matching IP, MAC and area");return;}
        var s=peer.Description;
        if(dd.Mtu==0||dd.Mtu>TopologyOspfDescriptionWire.Mtu){Drop("DD MTU mismatch: peer "+dd.Mtu+", local 1500");s.Detail=e.Last;return;}
        if((dd.Options&2)==0||(dd.Options&8)!=0){Drop("DD area options mismatch");return;}
        if(s.Paused)return; // A deliberate checkpoint: no final ACK and no FULL claim.
        if(s.LastDescription is OspfWireDescription previous&&dd.Sequence==previous.Sequence&&dd.Flags==previous.Flags&&dd.Options==previous.Options)
        {
            if(s.Negotiated&&!s.Master&&r.Clock()-s.LastTransmit>=.25)
            {if(DescriptionSend(t,r,e,peer)&&s.Sync?.FinalReply==true&&!s.Sync.ExchangeDone)SyncDone(t,r,e,peer);}
            return;
        }
        if(!s.Negotiated)
        {
            if(dd.RouterId>e.Config.Id&&dd.Flags==7&&dd.Headers.Length==0)
            {s.Master=false;s.Sequence=dd.Sequence;}
            else if(dd.RouterId<e.Config.Id&&(dd.Flags&5)==0&&dd.Sequence==s.Sequence&&s.Sent>0)
            {s.Master=true;}
            else {Drop("DD master/slave negotiation mismatch");return;}
            s.Negotiated=true;s.Options=dd.Options;s.LastReceived=(byte[])body.Clone();s.LastDescription=dd;s.Received++;AdjacencyLog(t,e,peer,peer.State,"EXCHANGE","DD master/slave negotiation complete");peer.State="EXCHANGE";
            s.Detail="DD negotiated; local "+(s.Master?"master":"slave")+", waiting for first summary page";
            Event(t,e,TopologyStaticRouting.Format(peer.Id)+": "+s.Detail);
            if(e.Config.SyncPreview){SyncDescription(t,r,e,peer,dd,true);return;}
            if(s.Master&&e.Config.LsaPreview)
            {if(!CollectPage(t,r,e,peer,dd))return;}
            else if(s.Master&&dd.Headers.Length>0){DescriptionPause(t,e,peer,dd);return;}
            if(s.Master)s.Sequence=unchecked(s.Sequence+1);
            DescriptionPrepare(e,peer,s.Master?(byte)3:(byte)2);s.Retries=0;s.Next=r.Clock()+5;
            DescriptionSend(t,r,e,peer);return;
        }
        if((dd.Flags&4)!=0||(dd.Flags&1)!=(s.Master?0:1)||dd.Options!=s.Options||dd.Sequence!=(s.Master?s.Sequence:unchecked(s.Sequence+1)))
        {Drop("DD sequence, flags or options mismatch");DescriptionRestart(t,r,e,peer,e.Last);return;}
        s.LastReceived=(byte[])body.Clone();s.LastDescription=dd;s.Received++;
        if(e.Config.SyncPreview){SyncDescription(t,r,e,peer,dd,false);return;}
        if(e.Config.LsaPreview)
        {
            if(!CollectPage(t,r,e,peer,dd))return;
            s.Sequence=s.Master?unchecked(s.Sequence+1):dd.Sequence;
            DescriptionPrepare(e,peer,s.Master?(byte)3:(byte)2);s.Retries=0;s.Next=r.Clock()+5;
            DescriptionSend(t,r,e,peer);return;
        }
        DescriptionPause(t,e,peer,dd);
    }
    private static void DescriptionPause(NetworkTopologyData t,Endpoint e,Neighbor peer,OspfWireDescription dd)
    {
        var s=peer.Description!;s.Headers=dd.Headers;s.Paused=true;s.Sequence=dd.Sequence;
        s.Detail=$"DD first summary page received: {dd.Headers.Length} LSA headers, peer more={((dd.Flags&2)!=0?"yes":"no")}; paused before acknowledgment; no LSA requests or route exchange";
        Event(t,e,TopologyStaticRouting.Format(peer.Id)+": "+s.Detail);
    }
    private static string[] DescriptionDiagnostics(Endpoint e)
    {
        return e.Neighbors.Values.Where(p=>p.Description!=null).OrderBy(p=>p.Id).SelectMany(p=>
        {
            var s=p.Description!;
            return new[]{$"  {TopologyStaticRouting.Format(p.Id)}: {p.State}, DD TX {s.Sent}, RX {s.Received}, sequence 0x{s.Sequence:X8}; {(s.Negotiated?"local "+(s.Master?"master":"slave"):"role negotiating")}; {s.Detail}"}
                .Concat(s.Headers.Select(h=>$"    Summary only: Type {h.Type}, ID {TopologyStaticRouting.Format(h.Identity)}, advertising router {TopologyStaticRouting.Format(h.AdvertisingRouter)}, sequence 0x{h.Sequence:X8}, checksum 0x{h.Checksum:X4}, age {h.Age}, length {h.Length}")).Concat(LsaDiagnostics(s,e.Config.RoutePreview)).Concat(s.Sync==null?Array.Empty<string>():new[]{$"    Wire sync: DD complete {s.Sync.ExchangeDone}; LSR RX {s.Sync.RequestsReceived}, LSU TX {s.Sync.UpdatesSent}, matching LSAck RX {s.Sync.AcksReceived}, retransmissions pending {s.Sync.Retransmit.Count}; Router-LSA export active; {RouteMode(e)}"});
        }).ToArray();
    }
}
