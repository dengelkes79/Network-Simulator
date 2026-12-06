using System;
using System.Collections.Generic;
using System.Linq;

namespace CertExamStudio_V2._0;

internal sealed record EigrpWirePacket(byte Opcode,uint Flags,uint Sequence,uint Ack,ushort As,int RouteTlvs,byte[]? Weights,EigrpInternalWireRoute[] InternalRoutes);

// A bounded base-VRID/classic IPv4 transport codec. Route TLVs are validated and
// counted, never retained or installed; authentication and restart/CR are gated.
internal static class TopologyEigrpTransportPacket
{
    internal const uint Init=1, Eot=8;
    internal static byte[] Encode(byte opcode,ushort asn,uint sequence,uint ack,uint flags=0)
    {
        var b=new byte[20];b[0]=2;b[1]=opcode;CloudEthernetWire.W32(b,4,flags);CloudEthernetWire.W32(b,8,sequence);
        CloudEthernetWire.W32(b,12,ack);CloudEthernetWire.W16(b,18,asn);CloudEthernetWire.W16(b,2,TopologyCloudDhcpWire.Checksum(b));return b;
    }
    internal static EigrpWirePacket? Decode(byte[] b,out string error)
    {
        error="Invalid EIGRP transport header/checksum";
        if(b.Length<20||b.Length>1480||b[0]!=2||TopologyCloudDhcpWire.Checksum(b)!=0||CloudEthernetWire.R16(b,16)!=0||CloudEthernetWire.R16(b,18)==0)return null;
        byte opcode=b[1];uint flags=CloudEthernetWire.R32(b,4),seq=CloudEthernetWire.R32(b,8),ack=CloudEthernetWire.R32(b,12);
        if(opcode==5)
        {
            if(flags!=0||seq!=0||ack==0){error="Invalid EIGRP ACK";return null;}
        }
        else if(opcode is not (1 or 3 or 4 or 10 or 11)){error="Unsupported EIGRP opcode "+opcode+"; wire DUAL pending";return null;}
        else if(seq==0||(flags&~(Init|Eot))!=0||flags==(Init|Eot)||opcode!=1&&flags!=0)
        {error="Invalid Update sequence or unsupported INIT/EOT/restart/conditional flags";return null;}
        int routes=0;byte[]? weights=null;var internalRoutes=new List<EigrpInternalWireRoute>();
        for(int offset=20;offset<b.Length;)
        {
            error="Malformed EIGRP Update TLV";
            if(b.Length-offset<4)return null;
            int type=CloudEthernetWire.R16(b,offset),length=CloudEthernetWire.R16(b,offset+2);
            if(length<4||length>b.Length-offset)return null;
            if(type==2){error="Authenticated EIGRP transport unsupported";return null;}
            if(type is 3 or 5 or 7){error="Conditional/restart/termination TLVs unsupported by transport preview";return null;}
            if(type==1){if(length!=12||weights!=null)return null;weights=b.AsSpan(offset+4,6).ToArray();}
            if(type==4&&length!=8)return null;
            if(opcode==5&&type is not (1 or 4)){error="Unsupported TLV in EIGRP ACK";return null;}
            if(type is 0x0102 or 0x0103)
            {
                int minimum=type==0x0102?25:45;
                if(length<minimum)return null;int bits=b[offset+minimum-1];
                // FRR 10.2 encodes /0 with one zero destination octet;
                // RFC 7868 permits an absent destination for the default prefix.
                bool frrDefault=bits==0&&length==minimum+1&&b[offset+minimum]==0;
                if(bits>32||length!=minimum+(bits+7)/8&&!frrDefault)return null;
                routes++;
                if(type==0x0102)
                {
                    var route=TopologyEigrpRouteCodec.Decode(b.AsSpan(offset,length),out string routeError);
                    if(route==null){error=routeError;return null;}internalRoutes.Add(route);
                }
            }
            // RFC 7868 permits skipping unknown well-framed TLVs. They do not
            // acquire route semantics in this transport-only increment.
            if((flags&Init)!=0&&type is not (1 or 4)){error="INIT Update must contain no topology information";return null;}
            offset+=length;
        }
        error="";return new(opcode,flags,seq,ack,CloudEthernetWire.R16(b,18),routes,weights,internalRoutes.ToArray());
    }
    internal static byte[] Frame(byte[] mac,byte[] peer,uint source,uint destination,byte[] body)
    {
        var f=CloudEthernetWire.Packet(mac,peer,source,destination,88,body);f[15]=0xc0;f[22]=1;
        CloudEthernetWire.W16(f,24,0);CloudEthernetWire.W16(f,24,TopologyCloudDhcpWire.Checksum(f.AsSpan(14,20)));return f;
    }
}

internal static partial class TopologyEigrpWire
{
    private sealed class Pending(uint sequence,uint flags,byte opcode=1,byte[]? payload=null,EigrpInternalWireRoute[]? changes=null)
    {
        internal readonly uint Sequence=sequence,Flags=flags;
        internal readonly byte Opcode=opcode;
        internal readonly byte[] Payload=payload??Array.Empty<byte>();
        internal readonly EigrpInternalWireRoute[] Changes=changes??Array.Empty<EigrpInternalWireRoute>();
        internal int Attempts;
        internal double Due;
    }
    private sealed class Transport
    {
        internal bool Started,RemoteInit,InitAcked,EotAcked,RemoteEot,UpLogged,InitialQueued;
        internal readonly Queue<Pending> Outbound=new();
        internal readonly RouteState Routes=new();
        internal uint ReceivedSequence;
        internal double RetryAfter;
        internal Pending? Pending;
        // Bounded replay history across a peer's reinitializations. Gaps in the
        // router-global EIGRP sequence are legal; contiguous numbers aren't required.
        internal readonly Queue<uint> RecentOrder=new();
        internal readonly HashSet<uint> Recent=new();
        internal long Updates,RouteTlvs;
        internal string Last="Reliable transport disabled";
    }
    private static string TransportState(Peer p)=>p.Transport.UpLogged?"UP-TRANSPORT":p.Transport.Started?"PENDING":"HELLO";
    internal static bool HasReliable(NetworkTopologyData t,TopologyDevice router)=>States.TryGetValue(t,out var r)&&r.Endpoints.Values.Any(e=>e.Config.Router.Id==router.Id&&e.Config.Reliable);
    private static string TransportDiagnostics(Peer p,bool routes=false)
    {
        var s=p.Transport;
        return $"  {TopologyStaticRouting.Format(p.Address)} {TransportState(p)}: INIT received {s.RemoteInit}, INIT ACK {s.InitAcked}, EOT ACK {s.EotAcked}, remote EOT {s.RemoteEot}; queue {(s.Pending==null?0:1)}, pending seq {s.Pending?.Sequence??0}, attempts {s.Pending?.Attempts??0}; received seq {s.ReceivedSequence}, Updates {s.Updates}, {(routes?"route TLVs received":"route TLVs ignored")} {s.RouteTlvs}; {s.Last}";
    }
    private static void TransportLog(NetworkTopologyData t,Runtime r,Endpoint e,Peer p,string text)
    {
        string scope=e.Config.Routes?"internal leaf route preview; full transit DUAL pending":"transport preview; no route installation/export or wire DUAL";
        string message=$"%EIGRP-5-WIRE_TRANSPORT: AS {e.Config.As}, peer {TopologyStaticRouting.Format(p.Address)} on {e.Config.Port}: {text} ({scope})";
        string stamp=DateTime.Now.ToString("MMM d HH:mm:ss.fff",System.Globalization.CultureInfo.InvariantCulture);
        r.Logs.Add((++r.Sequence,e.Config.Router.Id,"*"+stamp+": "+message));if(r.Logs.Count>2000)r.Logs.RemoveRange(0,r.Logs.Count-2000);
        ProtocolEventJournal.Record(t,e.Config.Router,"EIGRP-WIRE",message);TopologySyslog.Emit(t,e.Config.Router,message);
    }
    private static void TransportDown(NetworkTopologyData t,Runtime r,Endpoint e,Peer p,string reason)
    {
        ClearRoutes(t,r,e,p,reason);
        if(p.Transport.Started||p.Transport.UpLogged)TransportLog(t,r,e,p,"DOWN: "+reason);
        var s=p.Transport;s.Started=s.RemoteInit=s.InitAcked=s.EotAcked=s.RemoteEot=s.UpLogged=false;s.Pending=null;s.Outbound.Clear();s.InitialQueued=false;s.ReceivedSequence=0;s.Last=reason;
    }
    private static void ResetTransport(NetworkTopologyData t,Runtime r,Endpoint e,Peer p,string reason,bool cooldown,bool preserveReplay=false)
    {
        TransportDown(t,r,e,p,reason);p.Transport.RetryAfter=r.Clock()+(cooldown?15:0);
        if(!preserveReplay){p.Transport.Recent.Clear();p.Transport.RecentOrder.Clear();}
    }
    private static uint NextWireSequence(Runtime r)
    {if(++r.WireSequence==0)r.WireSequence=1;return r.WireSequence;}
    private static bool SendTransport(NetworkTopologyData t,Endpoint e,Peer p,byte opcode,uint sequence,uint ack,uint flags=0,byte[]? payload=null)
    {
        var c=e.Config;
        if(!TopologyAccessLists.Permit(c.Router,c.Port,false,new(c.Address,p.Address,"eigrp")))
        {e.Dropped++;e.Last="Outbound EIGRP ACL denied unicast transport";return false;}
        var bytes=TopologyEigrpTransportPacket.Encode(opcode,c.As,sequence,ack,flags);
        if(payload is {Length:>0}){bytes=bytes.Concat(payload).ToArray();CloudEthernetWire.W16(bytes,2,0);CloudEthernetWire.W16(bytes,2,TopologyCloudDhcpWire.Checksum(bytes));}
        bool sent=TopologyCloudBridge.SendEigrp(t,c.Cloud,c.Router,c.Port,TopologyEigrpTransportPacket.Frame(TopologyCloudDhcpWire.Mac(c.Mac),p.Mac,c.Address,p.Address,bytes));
        if(sent){e.Sent++;if(opcode==5)e.Acks++;}return sent;
    }
    private static void TransmitPending(NetworkTopologyData t,Runtime r,Endpoint e,Peer p)
    {
        var pending=p.Transport.Pending;if(pending==null||pending.Attempts>=5)return;
        pending.Attempts++;pending.Due=r.Clock()+Math.Min(5,1<<Math.Min(3,pending.Attempts-1));
        if(pending.Attempts>1){e.Retries++;p.Transport.Last="Retransmitting seq "+pending.Sequence;}
        SendTransport(t,e,p,pending.Opcode,pending.Sequence,p.Transport.ReceivedSequence,pending.Flags,pending.Payload);
    }
    private static void StartTransport(NetworkTopologyData t,Runtime r,Endpoint e,Peer p)
    {
        var s=p.Transport;s.Started=true;s.Last="Waiting for bidirectional INIT/ACK";s.Pending=new(NextWireSequence(r),TopologyEigrpTransportPacket.Init);
        TransportLog(t,r,e,p,"PENDING: INIT exchange started");TransmitPending(t,r,e,p);
    }
    private static void AdvanceTransport(NetworkTopologyData t,Runtime r,Endpoint e,Peer p)
    {
        var s=p.Transport;
        if(!s.Started||!s.RemoteInit||!s.InitAcked)return;
        if(!s.InitialQueued)
        {QueueInitialRoutes(t,r,e,p);s.InitialQueued=true;s.Last="Waiting for local EOT acknowledgment";}
        if(s.Pending==null&&s.Outbound.TryDequeue(out var next))
        {s.Pending=next;TransmitPending(t,r,e,p);}
        if(s.EotAcked&&!s.UpLogged)
        {s.UpLogged=true;s.Last="Bidirectional INIT and local EOT acknowledged";TransportLog(t,r,e,p,"UP-TRANSPORT: bidirectional INIT and local EOT acknowledged");}
    }
    private static void TransportPoll(NetworkTopologyData t,Runtime r,Endpoint e,Peer p)
    {
        if(!e.Config.Reliable)return;
        var s=p.Transport;
        if(s.Pending==null)return;
        if(r.Clock()<s.Pending.Due)return;
        if(s.Pending.Attempts>=5){ResetTransport(t,r,e,p,"Reliable retry limit exceeded; waiting 15s and a fresh Hello",true);return;}
        TransmitPending(t,r,e,p);
    }
    private static void TransportReceive(NetworkTopologyData t,Runtime r,Endpoint e,uint source,byte[] mac,uint destination,byte[] body)
    {
        void Drop(string reason){e.Dropped++;e.Last=reason;}
        var packet=TopologyEigrpTransportPacket.Decode(body,out string error);if(packet==null){Drop(error);return;}
        if(packet.Opcode is not (1 or 5)&&!e.Config.Routes){Drop("Wire DUAL packets require the internal leaf route preview");return;}
        if(packet.As!=e.Config.As){Drop("EIGRP transport AS mismatch");return;}
        if(packet.Weights!=null&&string.Join(",",packet.Weights)!=e.Config.Weights){Drop("EIGRP transport K-value mismatch");return;}
        if(destination==TopologyEigrpHelloWire.Multicast&&(packet.Ack!=0||(packet.Flags&TopologyEigrpTransportPacket.Init)!=0||packet.Opcode==5))
        {Drop("INIT and ACK require unicast; multicast Updates cannot piggyback ACK");return;}
        Expire(t,r,e);
        if(!e.Peers.TryGetValue(source,out var p)||!p.Mac.AsSpan().SequenceEqual(mac))
        {Drop("EIGRP transport requires a matching live Hello peer and MAC");return;}
        var s=p.Transport;
        if(!s.Started){e.Ignored++;e.Last="Transport awaiting fresh Hello/cooldown";return;}
        bool duplicate=packet.Sequence!=0&&s.Recent.Contains(packet.Sequence);
        if(!duplicate&&!ValidateRoutePacket(t,r,e,p,packet,out string routeError)){Drop(routeError);return;}
        if(packet.Opcode!=5&&!duplicate)
        {
            if((packet.Flags&TopologyEigrpTransportPacket.Init)!=0)
            {
                if(s.RemoteInit)
                {
                    // A genuinely new INIT means a peer restart, even when its
                    // sequence is lower. Cancel our old generation before its ACK
                    // field can release any newly queued packet.
                    ResetTransport(t,r,e,p,"Peer INIT restart",false,true);s.RemoteInit=true;s.ReceivedSequence=packet.Sequence;
                    StartTransport(t,r,e,p);
                }
                else {s.RemoteInit=true;s.ReceivedSequence=packet.Sequence;}
            }
            else
            {
                if(!s.RemoteInit){Drop("EIGRP Update received before peer INIT");return;}
                if(unchecked((int)(packet.Sequence-s.ReceivedSequence))<=0){Drop("Stale EIGRP Update sequence");return;}
                s.ReceivedSequence=packet.Sequence;if((packet.Flags&TopologyEigrpTransportPacket.Eot)!=0)s.RemoteEot=true;
            }
            s.Recent.Add(packet.Sequence);s.RecentOrder.Enqueue(packet.Sequence);
            while(s.RecentOrder.Count>64)s.Recent.Remove(s.RecentOrder.Dequeue());
            if(packet.Opcode==1){ApplyReceivedRoutes(t,r,e,p,packet);s.Updates++;s.RouteTlvs+=packet.RouteTlvs;e.Updates++;}
            else if(packet.Opcode is 3 or 10)QueueLeafReply(t,r,e,p,packet);
        }
        // Validate the complete packet, live identity and restart generation
        // before letting either a standalone or piggybacked ACK advance the queue.
        if(packet.Ack!=0&&s.Pending!=null&&packet.Ack==s.Pending.Sequence)
        {
            if(s.Pending.Flags==TopologyEigrpTransportPacket.Init)s.InitAcked=true;
            else if(s.Pending.Flags==TopologyEigrpTransportPacket.Eot)s.EotAcked=true;
            ApplyExportAck(p,s.Pending);s.Pending=null;
        }
        if(packet.Opcode!=5)
        {
            if(duplicate)e.Duplicates++;
            if((packet.Flags&TopologyEigrpTransportPacket.Init)!=0&&!s.EotAcked)
            {
                // FRR 10.2 processes a standalone INIT ACK before its Update
                // handler and resets recv_sequence_number to that ACK's zero
                // sequence. Piggyback the ACK in our INIT/EOT instead, preserving
                // both peers' initialization sequence and avoiding a restart loop.
                if(s.Pending!=null)TransmitPending(t,r,e,p);
                // When INIT was just ACKed, AdvanceTransport queues an EOT carrying
                // this received INIT sequence as its piggyback acknowledgment.
            }
            else SendTransport(t,e,p,5,0,packet.Sequence);
            if(!e.Peers.ContainsKey(source))return; // Capture may have failed during ACK.
        }
        e.Received++;AdvanceTransport(t,r,e,p);
    }
}
