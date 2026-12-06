using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;

namespace CertExamStudio_V2._0;

internal static partial class TopologyCloudBridge
{
    internal sealed record RoutedReply(bool Handled,bool Reply,bool Reached,string Address,string Status,long Milliseconds=0,int Ttl=0,bool Terminal=false,string[]? Values=null);
    private sealed record NeighborKey(string Device,string Port,uint Ip);
    private sealed record QueuedIp(TopologyDevice Device,string Port,uint Hop,byte[] Ip,double Born,TopologyNat.Entry? Translation=null,string NatConfiguration="");
    private sealed class RoutedProbe
    {
        internal TopologyDevice Source=null!;
        internal byte[] Ip=Array.Empty<byte>(),Nonce=Array.Empty<byte>();
        internal uint Own,Remote;
        internal ushort Id,Sequence,Port;
        internal bool Udp;
        internal string DnsQuestion="";
        internal double Born;
        internal double Timeout = 3;
        internal bool ValidatePayload = true;
        internal CancellationTokenRegistration Cancellation;
        internal readonly TaskCompletionSource<RoutedReply> Result=new(TaskCreationOptions.RunContinuationsAsynchronously);
    }
    private sealed class RoutedState
    {
        internal readonly Dictionary<NeighborKey,(byte[] Mac,double Born)> Neighbors=new();
        internal readonly Dictionary<NeighborKey,double> ArpSent=new();
        internal readonly List<QueuedIp> Pending=new();
        internal readonly List<RoutedProbe> Probes=new();
        internal readonly List<(TopologyDevice Device,TopologyNatSettings Settings,TopologyNat.Entry Entry,string Signature)> Translations=new();
        internal int Depth;
        internal long Forwarded,Rejected;
        internal uint UdpSequence;
        internal double ErrorWindow;
        internal int ErrorCount;
    }
    private static double IpNow=>Stopwatch.GetTimestamp()/(double)Stopwatch.Frequency;
    private static bool IpUnicast(uint ip)=>ip>=0x01000000&&ip<0xe0000000&&(ip>>24)!=127;
    private static bool RoutedFlag(NetworkTopologyData t,Session s)=>Valid(t,s)&&TopologyLinkRuntime.IsOperational(t,s.Cloud,s.Port)&&s.Cloud.Cli.Cloud.RoutedIpv4Preview&&
        (s.Cloud.Cli.Cloud.OspfHelloPreview&&s.Cloud.Cli.Cloud.OspfDatabasePreview&&s.Cloud.Cli.Cloud.OspfLsaPreview&&s.Cloud.Cli.Cloud.OspfSyncPreview&&s.Cloud.Cli.Cloud.OspfRoutePreview&&s.Cloud.Cli.Cloud.OspfTopologyPreview||
         s.Cloud.Cli.Cloud.EigrpHelloPreview&&s.Cloud.Cli.Cloud.EigrpReliablePreview&&s.Cloud.Cli.Cloud.EigrpRoutePreview||
         s.Cloud.Cli.Cloud.IsisHelloPreview&&s.Cloud.Cli.Cloud.IsisLanAdjacencyPreview&&s.Cloud.Cli.Cloud.IsisDatabasePreview&&s.Cloud.Cli.Cloud.IsisLspPreview&&s.Cloud.Cli.Cloud.IsisRoutePreview);
    private static bool RoutedEnabled(NetworkTopologyData t,Session s)=>RoutedFlag(t,s)&&States.TryGetValue(t,out var state)&&state.Sessions.Values.Count(other=>RoutedFlag(t,other))==1;
    private static Session? RoutedSession(NetworkTopologyData t)
    {
        if(!States.TryGetValue(t,out var r))return null;
        var sessions=r.Sessions.Values.Where(s=>RoutedEnabled(t,s)).ToArray();return sessions.Length==1?sessions[0]:null;
    }
    // Forwarding is a live data-plane option; changing it must not restart capture or wire OSPF.
    internal static void SetRoutedIpv4Preview(NetworkTopologyData t,TopologyDevice cloud,bool enabled)
    {
        if(States.TryGetValue(t,out var runtime)&&runtime.Sessions.TryGetValue(cloud.Id,out var session))
        {
            lock(session.Routing)
            {
                cloud.Cli.Cloud.RoutedIpv4Preview=enabled;
                if(!enabled)RoutedStop(session,"Routed IPv4 preview disabled");
            }
        }
        else cloud.Cli.Cloud.RoutedIpv4Preview=enabled;
    }
    internal static bool RoutingConfigured(NetworkTopologyData t)=>RoutedSession(t)!=null||States.TryGetValue(t,out var runtime)&&runtime.Sessions.Values.Any(s=>Valid(t,s)&&(s.Cloud.Cli.Cloud.InboundSsh||s.Cloud.Cli.Cloud.InboundTelnet));
    private static bool OwnIp(NetworkTopologyData t,TopologyDevice d,uint ip)=>TopologyDevicePower.Ready(d)&&d.Cli.Running.Any(p=>
        p.Value.AdminUp&&(p.Key.StartsWith("Loopback",StringComparison.OrdinalIgnoreCase)||TopologyLinkRuntime.IsOperational(t,d,p.Key))&&TopologyStaticRouting.ParseIp(p.Value.Address,out uint own)&&own==ip);
    private static bool SupportedIpDevice(TopologyDevice d)=>d.Kind!="Firewall"&&d.Cli.RoutingFeatures.Nat.Statics.Count==0&&d.Cli.RoutingFeatures.Nat.Rules.All(r=>r.Overload&&r.Interface.Length>0&&r.Pool.Length==0&&r.AccessList.Length>0);
    private static bool IpHeader(byte[] ip,bool complete=true)
    {
        if(ip.Length<20||ip[0]!=0x45||CloudEthernetWire.R16(ip,2)<20||complete&&CloudEthernetWire.R16(ip,2)!=ip.Length||
            (CloudEthernetWire.R16(ip,6)&0xbfff)!=0||complete&&ip[8]==0||TopologyCloudDhcpWire.Checksum(ip.AsSpan(0,20))!=0)return false;
        return IpUnicast(CloudEthernetWire.R32(ip,12))&&IpUnicast(CloudEthernetWire.R32(ip,16));
    }
    private static TopologyAccessLists.Packet IpPolicy(byte[] ip)
    {
        byte protocol=ip[9];int source=0,dest=0;string kind="";
        if(protocol is 6 or 17&&ip.Length>=24){source=CloudEthernetWire.R16(ip,20);dest=CloudEthernetWire.R16(ip,22);}
        if(protocol==1&&ip.Length>=28)
        {
            kind=ip[20] switch{8=>"echo",0=>"echo-reply",11=>"time-exceeded",3=>"unreachable",_=>""};
            if(ip[20]==8)source=CloudEthernetWire.R16(ip,24);
            if(ip[20]==0)dest=CloudEthernetWire.R16(ip,24);
        }
        TopologyAccessLists.QuotedFlow? quote=null;
        if(protocol==1&&ip.Length>=56&&ip[20] is 3 or 11&&ip[28]==0x45)
        {
            byte q=ip[37];quote=new(CloudEthernetWire.R32(ip,40),CloudEthernetWire.R32(ip,44),q==17?"udp":q==6?"tcp":"icmp",q==1?CloudEthernetWire.R16(ip,52):CloudEthernetWire.R16(ip,48),q==1?0:CloudEthernetWire.R16(ip,50));
        }
        return new(CloudEthernetWire.R32(ip,12),CloudEthernetWire.R32(ip,16),protocol==1?"icmp":protocol==6?"tcp":protocol==17?"udp":"ip",source,dest,kind,quote);
    }
    private static byte[] IpPacket(uint from,uint to,byte protocol,byte[] payload,byte ttl=64, byte tos=0, bool dontFragment=false)
    {
        if(payload.Length>1480)throw new ArgumentException("Routed IPv4 payload exceeds the 1500-byte MTU.");
        var ip=new byte[20+payload.Length];ip[0]=0x45;ip[1]=tos;CloudEthernetWire.W16(ip,2,ip.Length);
        if(dontFragment)CloudEthernetWire.W16(ip,6,0x4000);
        CloudEthernetWire.W16(ip,4,RandomNumberGenerator.GetInt32(65536));ip[8]=ttl;ip[9]=protocol;
        CloudEthernetWire.W32(ip,12,from);CloudEthernetWire.W32(ip,16,to);payload.CopyTo(ip,20);
        CloudEthernetWire.W16(ip,10,TopologyCloudDhcpWire.Checksum(ip.AsSpan(0,20)));return ip;
    }
    private static byte[] IpFrame(TopologyDevice d,string port,byte[] mac,byte[] ip)
    {
        var frame=new byte[14+ip.Length];mac.CopyTo(frame,0);TopologyCloudDhcpWire.Mac(d.MacAddressFor(port)).CopyTo(frame,6);CloudEthernetWire.W16(frame,12,0x800);ip.CopyTo(frame,14);return frame;
    }
    private static void RoutedEmit(NetworkTopologyData t,Session s,TopologyDevice d,string port,byte[] frame)
    {
        if(!RoutedEnabled(t,s)||s.Routing.Depth>=32)return;
        s.Routing.Depth++;
        try
        {
            TopologyEthernetFrames.Transmit(t,d,port,frame,delivery=>
            {
                var peer=delivery.Device;
                if(frame.Length>=34&&CloudEthernetWire.R16(frame,12)==0x800)
                    SimulatedSpanJournal.Observe(t,d,port,peer,delivery.Port,frame[23]==1?"ICMP":frame[23]==17?"UDP":frame[23]==6?"TCP":"IPv4",
                        TopologyStaticRouting.Format(CloudEthernetWire.R32(frame,26)),TopologyStaticRouting.Format(CloudEthernetWire.R32(frame,30)),"routed IPv4 packet; TTL "+frame[22]);
                if(peer.Kind=="Cloud")Deliver(t,s,delivery);
                else if(!TopologyVlans.Switch(peer)||delivery.Port.StartsWith("Vlan",StringComparison.OrdinalIgnoreCase))Deliver(t,s,delivery);
            });
        }
        finally{s.Routing.Depth--;}
    }
    private static bool RouteIp(NetworkTopologyData t,Session s,TopologyDevice d,byte[] ip,bool local,string ingress="")
    {
        if(!RoutedEnabled(t,s)||!TopologyDevicePower.Ready(d)||!SupportedIpDevice(d))return false;
        uint target=CloudEthernetWire.R32(ip,16);
        if(OwnIp(t,d,target))return LocalIp(t,s,d,"",ip);
        var route=TopologyStaticRouting.Best(d,t,target);
        if(route==null||!TopologyLinkRuntime.IsOperational(t,d,route.Port))return false;
        if(!RoutedNatOutgoing(s,d,ingress,route.Port,ref ip,out var translation)||!TopologyAccessLists.Permit(d,route.Port,false,IpPolicy(ip),true,local))return false;
        uint hop=route.NextHop!=0?route.NextHop:target;
        foreach(var peer in t.Devices.Where(p=>p!=d&&TopologyDevicePower.Ready(p)))
        foreach(var nic in peer.Cli.Running.Where(p=>TopologyLinkRuntime.IsOperational(t,peer,p.Key)))
        if(TopologyStaticRouting.ParseIp(nic.Value.Address,out uint address)&&address==hop&&TopologyVlans.Path(t,d,route.Port,peer,nic.Key)!=null)
        {s.Routing.Forwarded++;RoutedEmit(t,s,d,route.Port,IpFrame(d,route.Port,TopologyCloudDhcpWire.Mac(peer.MacAddressFor(nic.Key)),ip));return true;}
        if(!OnLan(t,d,route.Port,s.Cloud)||!d.Cli.Running.TryGetValue(route.Port,out var cfg)||
            !TopologyStaticRouting.ParseIp(cfg.Address,out uint own)||!TopologyStaticRouting.ParseMask(cfg.Mask,out uint mask)||mask==0||
            !IpUnicast(hop)||(hop&mask)!=(own&mask)||mask<0xfffffffe&&((hop&~mask)==0||(hop&~mask)==~mask)||hop==own)return false;
        var key=new NeighborKey(d.Id,route.Port,hop);
        if(s.Routing.Neighbors.TryGetValue(key,out var known)&&IpNow-known.Born<60)
        {s.Routing.Forwarded++;RoutedEmit(t,s,d,route.Port,IpFrame(d,route.Port,known.Mac,ip));return true;}
        if(s.Routing.Pending.Count>=128)return false;
        s.Routing.Pending.Add(new(d,route.Port,hop,ip,IpNow,translation,RoutedNatSignature(d)));RoutedArp(t,s,d,route.Port,own,hop);return true;
    }
    private static void RoutedArp(NetworkTopologyData t,Session s,TopologyDevice d,string port,uint own,uint hop)
    {
        var key=new NeighborKey(d.Id,port,hop);
        if(s.Routing.ArpSent.TryGetValue(key,out double last)&&IpNow-last<.4)return;
        if(s.Routing.ArpSent.Count>=256&&!s.Routing.ArpSent.ContainsKey(key))return;
        s.Routing.ArpSent[key]=IpNow;RoutedEmit(t,s,d,port,CloudEthernetWire.Arp(TopologyCloudDhcpWire.Mac(d.MacAddressFor(port)),own,hop));
    }
    private static void RoutedError(NetworkTopologyData t,Session s,TopologyDevice d,string ingress,byte[] original,byte type,byte code)
    {
        if(original[9]==1&&original.Length>20&&original[20] is 3 or 4 or 5 or 11 or 12)return;
        if(IpNow-s.Routing.ErrorWindow>=1){s.Routing.ErrorWindow=IpNow;s.Routing.ErrorCount=0;}
        if(s.Routing.ErrorCount++>=20)return;
        var route=TopologyStaticRouting.Best(d,t,CloudEthernetWire.R32(original,12));string port=route?.Port??ingress;
        if(!d.Cli.Running.TryGetValue(port,out var nic)||!TopologyStaticRouting.ParseIp(nic.Address,out uint own))return;
        if(type==3&&code==3&&OwnIp(t,d,CloudEthernetWire.R32(original,16)))own=CloudEthernetWire.R32(original,16);
        var body=new byte[8+Math.Min(original.Length,28)];body[0]=type;body[1]=code;
        original.AsSpan(0,body.Length-8).CopyTo(body.AsSpan(8));
        CloudEthernetWire.W16(body,2,TopologyCloudDhcpWire.Checksum(body));RouteIp(t,s,d,IpPacket(own,CloudEthernetWire.R32(original,12),1,body),true);
    }
    private static bool ProbeReply(Session s,TopologyDevice d,byte[] ip)
    {
        if(ip[9]!=1||ip.Length<28||TopologyCloudDhcpWire.Checksum(ip.AsSpan(20))!=0)return false;
        uint from=CloudEthernetWire.R32(ip,12),to=CloudEthernetWire.R32(ip,16);var body=ip[20..];
        foreach(var p in s.Routing.Probes.Where(p=>p.Source==d&&p.Own==to&&!p.Result.Task.IsCompleted&&IpNow-p.Born<p.Timeout))
        {
            bool reached=false,match=false,terminal=false;
            if(!p.Udp&&from==p.Remote&&body[0]==0&&body[1]==0)
            {
                match = p.ValidatePayload ? CloudEthernetWire.EchoReply(body, p.Id, p.Sequence, p.Nonce) :
                    CloudEthernetWire.R16(body, 4) == p.Id && CloudEthernetWire.R16(body, 6) == p.Sequence;
                reached = match;
            }
            else if(body.Length>=36&&body[0] is 3 or 11&&body[8]==0x45&&CloudEthernetWire.R32(body,20)==p.Own&&CloudEthernetWire.R32(body,24)==p.Remote&&
                CloudEthernetWire.R16(body,12)==CloudEthernetWire.R16(p.Ip,4)&&body[17]==(p.Udp?17:1))
            {
                match=body.AsSpan(28,8).SequenceEqual(p.Ip.AsSpan(20,8));
                reached=match&&p.Udp&&p.DnsQuestion.Length==0&&body[0]==3&&body[1]==3;
                terminal=body[0]==3&&!reached;
            }
            if(match){p.Result.TrySetResult(new(true,true,reached,TopologyStaticRouting.Format(from),reached?"Success":body[0]==11?"Time exceeded":"Destination unreachable (code "+body[1]+")",(long)((IpNow-p.Born)*1000),ip[8],terminal));return true;}
        }
        return false;
    }
    private static bool LocalUdp(byte[] ip)
    {
        if(ip.Length<28||CloudEthernetWire.R16(ip,24)!=ip.Length-20)return false;
        if(CloudEthernetWire.R16(ip,26)==0)return true;
        var pseudo=new byte[12+ip.Length-20];ip.AsSpan(12,8).CopyTo(pseudo);pseudo[9]=17;
        CloudEthernetWire.W16(pseudo,10,ip.Length-20);ip.AsSpan(20).CopyTo(pseudo.AsSpan(12));
        return TopologyCloudDhcpWire.Checksum(pseudo)==0;
    }
    private static bool RoutedDnsReply(Session s,TopologyDevice d,byte[] ip)
    {
        if(ip[9]!=17||ip.Length<28||CloudEthernetWire.R16(ip,20)!=53)return false;
        uint from=CloudEthernetWire.R32(ip,12),to=CloudEthernetWire.R32(ip,16);
        ushort port=CloudEthernetWire.R16(ip,22);
        var probe=s.Routing.Probes.FirstOrDefault(p=>p.DnsQuestion.Length>0&&p.Source==d&&
            p.Own==to&&p.Remote==from&&p.Port==port&&!p.Result.Task.IsCompleted&&IpNow-p.Born<p.Timeout);
        if(probe==null)return false;
        var response=CloudEthernetWire.DnsReply(ip[20..],port,from,to);
        if(response==null)return true;
        try
        {
            var parsed=TopologyCloudDnsWire.Parse(probe.Nonce,response,probe.DnsQuestion,false);
            var addresses=parsed.Values.Where(TopologyHostResolver.Address).ToArray();
            probe.Result.TrySetResult(new(true,true,addresses.Length>0,"",parsed.Status,Values:addresses));
        }
        catch(FormatException)
        {
            // Unmatched or malformed replies must not complete the lookup.
        }
        return true;
    }
    private static bool LocalIp(NetworkTopologyData t,Session s,TopologyDevice d,string ingress,byte[] ip,bool inspectDns=true)
    {
        if(inspectDns&&RoutedDnsReply(s,d,ip))return true;
        if(ProbeReply(s,d,ip))return true;
        if(ip[9]==1&&ip.Length>=28&&ip[20]==8&&ip[21]==0&&TopologyCloudDhcpWire.Checksum(ip.AsSpan(20))==0)
        {
            var payload=ip[20..];payload[0]=0;CloudEthernetWire.W16(payload,2,0);CloudEthernetWire.W16(payload,2,TopologyCloudDhcpWire.Checksum(payload));
            RouteIp(t,s,d,IpPacket(CloudEthernetWire.R32(ip,16),CloudEthernetWire.R32(ip,12),1,payload),true);return true;
        }
        if(ip[9]==17&&LocalUdp(ip))
        {RoutedError(t,s,d,ingress,ip,3,3);return true;}
        return false; // Existing TCP/client endpoints still receive their own traffic.
    }
    private static bool RoutedReceive(NetworkTopologyData t,Session s,TopologyEthernetFrames.Delivery delivery,byte[] mac)
    {lock(s.Routing){return RoutedReceiveCore(t,s,delivery,mac);}}
    private static bool RoutedReceiveCore(NetworkTopologyData t,Session s,TopologyEthernetFrames.Delivery delivery,byte[] mac)
    {
        if(!RoutedEnabled(t,s))return false;
        var d=delivery.Device;var f=delivery.Frame;
        if(!TopologyDevicePower.Ready(d)||!TopologyLinkRuntime.IsOperational(t,d,delivery.Port))return false;
        if(CloudEthernetWire.ReadArp(f,out var op,out uint sender,out uint target,out var senderMac))
        {
            if(d.Cli.Running.TryGetValue(delivery.Port,out var cfg)&&TopologyStaticRouting.ParseIp(cfg.Address,out uint own)&&
                TopologyStaticRouting.ParseMask(cfg.Mask,out uint mask)&&target==own&&sender!=own&&IpUnicast(sender)&&(sender&mask)==(own&mask)&&
                (mask>=0xfffffffe||((sender&~mask)!=0&&(sender&~mask)!=~mask))&&f.AsSpan(6,6).SequenceEqual(senderMac)&&senderMac.Length==6&&(senderMac[0]&1)==0&&senderMac.Any(b=>b!=0)&&
                (op==1||op==2&&f.AsSpan(0,6).SequenceEqual(mac)&&f.AsSpan(32,6).SequenceEqual(mac)))
            {
                var key=new NeighborKey(d.Id,delivery.Port,sender);
                if(s.Routing.Neighbors.Count<256||s.Routing.Neighbors.ContainsKey(key))s.Routing.Neighbors[key]=(senderMac,IpNow);
            }
            return false;
        }
        if(f.Length<34||CloudEthernetWire.R16(f,12)!=0x800||f[23] is 88 or 89||!f.AsSpan(0,6).SequenceEqual(mac))return false;
        TraceIcmp(t, s, d, delivery.Port, "routed-delivery", f);
        int length=CloudEthernetWire.R16(f,16);
        if(length<20||length>1500||length>f.Length-14){s.Routing.Rejected++;return true;}
        var ip=f.AsSpan(14,length).ToArray();
        if(!IpHeader(ip)||!SupportedIpDevice(d)||!TopologyAccessLists.Permit(d,delivery.Port,true,IpPolicy(ip),true)){s.Routing.Rejected++;return true;}
        if(!RoutedNatIncoming(s,d,delivery.Port,ref ip)){s.Routing.Rejected++;return true;}
        uint targetIp=CloudEthernetWire.R32(ip,16);
        if(d.Cli.Running.TryGetValue(delivery.Port,out var ingressCfg)&&TopologyStaticRouting.ParseIp(ingressCfg.Address,out uint ingressIp)&&
            TopologyStaticRouting.ParseMask(ingressCfg.Mask,out uint ingressMask)&&ingressMask<0xfffffffe&&(targetIp&ingressMask)==(ingressIp&ingressMask)&&
            ((targetIp&~ingressMask)==0||(targetIp&~ingressMask)==~ingressMask)){s.Routing.Rejected++;return true;}
        if(OwnIp(t,d,CloudEthernetWire.R32(ip,16)))
        {
            if(RoutedDnsReply(s,d,ip))return true;
            // Existing external DNS operations own their UDP response endpoint.
            if(ip[9]==17&&ip.Length>=28&&CloudEthernetWire.R16(ip,20)==53&&s.Clients.Keys.Any(c=>!c.Tcp&&c.Mac.SequenceEqual(mac)))return false;
            return LocalIp(t,s,d,delivery.Port,ip,inspectDns:false);
        }
        if(d.Kind is not ("Router" or "Layer3Switch")||d.Kind=="Layer3Switch"&&!d.Cli.IpRouting){s.Routing.Rejected++;return true;}
        if(ip[8]<=1){RoutedError(t,s,d,delivery.Port,ip,11,0);return true;}
        var forwarded=(byte[])ip.Clone();forwarded[8]--;CloudEthernetWire.W16(forwarded,10,0);CloudEthernetWire.W16(forwarded,10,TopologyCloudDhcpWire.Checksum(forwarded.AsSpan(0,20)));
        if(!RouteIp(t,s,d,forwarded,false,delivery.Port)){s.Routing.Rejected++;RoutedError(t,s,d,delivery.Port,ip,3,0);}
        return true;
    }
    private static void RoutedPoll(NetworkTopologyData t,Session s)
    {lock(s.Routing){RoutedPollCore(t,s);}}
    private static void RoutedPollCore(NetworkTopologyData t,Session s)
    {
        if(!RoutedEnabled(t,s)){RoutedStop(s,"Routed bridge disabled or disconnected");return;}
        RoutedNatPrune(s);
        foreach(var p in s.Routing.Probes.ToArray())
        {
            if(!p.Result.Task.IsCompleted&&(!OwnIp(t,p.Source,p.Own)||IpNow-p.Born>=p.Timeout))p.Result.TrySetResult(new(true,false,false,"","No matching reply before the routed probe timeout."));
            if(p.Result.Task.IsCompleted){p.Cancellation.Dispose();s.Routing.Probes.Remove(p);}
        }
        foreach(var pair in s.Routing.Neighbors.Where(x=>IpNow-x.Value.Born>=60).ToArray())s.Routing.Neighbors.Remove(pair.Key);
        foreach(var pair in s.Routing.ArpSent.Where(x=>IpNow-x.Value>=3).ToArray())s.Routing.ArpSent.Remove(pair.Key);
        foreach(var pending in s.Routing.Pending.ToArray())
        {
            var route=TopologyStaticRouting.Best(pending.Device,t,CloudEthernetWire.R32(pending.Ip,16));
            if(pending.NatConfiguration!=RoutedNatSignature(pending.Device)||pending.Translation!=null&&!pending.Device.Cli.RoutingFeatures.Nat.State.Entries.Any(e=>ReferenceEquals(e,pending.Translation))||IpNow-pending.Born>2||!TopologyDevicePower.Ready(pending.Device)||!SupportedIpDevice(pending.Device)||route?.Port!=pending.Port||
                (route.NextHop!=0?route.NextHop:CloudEthernetWire.R32(pending.Ip,16))!=pending.Hop||!TopologyLinkRuntime.IsOperational(t,pending.Device,pending.Port)||!OnLan(t,pending.Device,pending.Port,s.Cloud))
            {s.Routing.Pending.Remove(pending);continue;}
            var key=new NeighborKey(pending.Device.Id,pending.Port,pending.Hop);
            if(s.Routing.Neighbors.TryGetValue(key,out var known))
            {
                s.Routing.Pending.Remove(pending);
                if(TopologyAccessLists.Permit(pending.Device,pending.Port,false,IpPolicy(pending.Ip),false)){s.Routing.Forwarded++;RoutedEmit(t,s,pending.Device,pending.Port,IpFrame(pending.Device,pending.Port,known.Mac,pending.Ip));}
            }
            else if(TopologyStaticRouting.ParseIp(pending.Device.Cli.Running[pending.Port].Address,out uint own))RoutedArp(t,s,pending.Device,pending.Port,own,pending.Hop);
        }
    }
    private static void RoutedStop(Session s,string reason)
    {lock(s.Routing){RoutedStopCore(s,reason);}}
    private static void RoutedStopCore(Session s,string reason)
    {
        foreach(var p in s.Routing.Probes){p.Result.TrySetResult(new(true,false,false,"",reason,Terminal:true));p.Cancellation.Dispose();}
        foreach(var entry in s.Routing.Translations)entry.Settings.State.Entries.RemoveAll(e=>ReferenceEquals(e,entry.Entry));
        s.Routing.Translations.Clear();
        s.Routing.Probes.Clear();s.Routing.Pending.Clear();s.Routing.Neighbors.Clear();s.Routing.ArpSent.Clear();
    }
    internal static Task<RoutedReply> RoutedProbeAsync(NetworkTopologyData t,TopologyDevice source,string address,int ttl,bool udp,CancellationToken token, TopologyPingOptions? options = null, int? traceTimeout = null)
    {
        var s=RoutedSession(t);
        if(s==null)return Task.FromResult(new RoutedReply(false,false,false,"","Routed Ethernet bridge is not enabled.",Terminal:true));
        lock(s.Routing)
        {
        Task<RoutedReply> Fail(string text)=>Task.FromResult(new RoutedReply(true,false,false,"",text,Terminal:true));
        if(!TopologyHostResolver.TryResolve(source,address,out address,out string error,t)||!TopologyDhcpServer.Unicast(address,out uint remote))return Fail(error.Length>0?error:"Invalid IPv4 destination.");
        if((remote>>24)==127)return Task.FromResult(new RoutedReply(false,false,false,"","Local loopback uses the simulated stack.",Terminal:true));
        var route=TopologyStaticRouting.Best(source,t,remote);
        if(route==null||!source.Cli.Running.TryGetValue(route.Port,out var nic)||!TopologyDhcpServer.Unicast(nic.Address,out uint own))return Fail("No active source route to this destination.");
        if (options != null)
        {
            if (!options.TrySource(source, t, out _, out string selected))
                return Fail("Ping source must be an operational local IPv4 address or interface.");
            if (TopologyStaticRouting.ParseIp(selected, out uint explicitIp)) own = explicitIp;
        }
        if(!SupportedIpDevice(source)||s.Routing.Probes.Count>=64)return Fail("Routed probes unavailable for this device or probe limit reached.");
        var p=new RoutedProbe{Source=source,Own=own,Remote=remote,Udp=udp,Born=IpNow,Id=(ushort)RandomNumberGenerator.GetInt32(1,65536),Sequence=udp?(ushort)((Math.Clamp(ttl,1,255)-1)*3+s.Routing.UdpSequence++%3):(ushort)RandomNumberGenerator.GetInt32(1,10000),Port=(ushort)RandomNumberGenerator.GetInt32(49152,65536),Nonce=RandomNumberGenerator.GetBytes(24)};
        if (options != null)
        {
            p.Timeout = options.Timeout ?? 2;
            p.Nonce = RandomNumberGenerator.GetBytes(options.Size - 28);
            if (options.Pattern is ushort pattern)
            {
                p.ValidatePayload = options.Validate;
                for (int i = 0; i < p.Nonce.Length; i++)
                    p.Nonce[i] = (byte)(i % 2 == 0 ? pattern >> 8 : pattern);
            }
        }
        if (traceTimeout.HasValue) p.Timeout = traceTimeout.Value / 1000.0;
        var payload=udp?new byte[8+p.Nonce.Length]:CloudEthernetWire.Echo(p.Id,p.Sequence,p.Nonce);
        if(udp){CloudEthernetWire.W16(payload,0,p.Port);CloudEthernetWire.W16(payload,2,33434+p.Sequence);CloudEthernetWire.W16(payload,4,payload.Length);p.Nonce.CopyTo(payload,8);}
        p.Ip=IpPacket(own,remote,udp?(byte)17:(byte)1,payload,(byte)Math.Clamp(ttl,1,255), options?.Tos ?? 0, options?.DontFragment ?? false);s.Routing.Probes.Add(p);
        p.Cancellation=token.Register(()=>p.Result.TrySetResult(new(true,false,false,"","Routed probe cancelled.",Terminal:true)));
        if(!token.IsCancellationRequested&&!RouteIp(t,s,source,p.Ip,true))p.Result.TrySetResult(new(true,false,false,"","No usable routed path or interface policy denied this probe.",Terminal:true));
        return p.Result.Task;
        }
    }
    internal static async Task<TopologyCloudResult> RoutedDnsAsync(NetworkTopologyData t,TopologyDevice source,
        string name,string server,CancellationToken token)
    {
        const string origin="routed Ethernet bridge";
        var s=RoutedSession(t);
        if(s==null||!TopologyCloudHost.External(t,server))return new(false,false,"");
        if(!TopologyHostResolver.Name(name,out _))return new(true,false,"Invalid DNS name.",Origin:origin);
        byte[] query=TopologyCloudDnsWire.Query(name,false,out string question);
        Task<RoutedReply> pending;
        lock(s.Routing)
        {
            if(token.IsCancellationRequested)return new(true,false,"DNS lookup cancelled.",Origin:origin);
            if(!RoutedEnabled(t,s)||!SupportedIpDevice(source)||s.Routing.Probes.Count>=64)
                return new(true,false,"Routed DNS unavailable or probe limit reached.",Origin:origin);
            TopologyStaticRouting.ParseIp(server,out uint remote);
            var route=TopologyStaticRouting.Best(source,t,remote);
            if(route==null||!source.Cli.Running.TryGetValue(route.Port,out var nic)||!TopologyDhcpServer.Unicast(nic.Address,out uint own))
                return new(true,false,"No active source route to the DNS server.",Origin:origin);

            ushort port;
            do { port=(ushort)RandomNumberGenerator.GetInt32(49152,65536); }
            while(s.Routing.Probes.Any(p=>p.Udp&&p.Port==port));
            var probe=new RoutedProbe{Source=source,Own=own,Remote=remote,Udp=true,Port=port,
                Born=IpNow,Nonce=query,DnsQuestion=question,Ip=IpPacket(own,remote,17,CloudEthernetWire.Udp(port,query))};
            s.Routing.Probes.Add(probe);
            probe.Cancellation=token.Register(()=>probe.Result.TrySetResult(new(true,false,false,"","DNS lookup cancelled.",Terminal:true)));
            if(!token.IsCancellationRequested&&!RouteIp(t,s,source,probe.Ip,true))
                probe.Result.TrySetResult(new(true,false,false,"","No usable route or interface policy denied the DNS query.",Terminal:true));
            pending=probe.Result.Task;
        }
        var reply=await pending;
        return new(true,reply.Reached,reply.Status,Values:reply.Values,Origin:origin);
    }
    internal static async Task<TopologyCloudResult> RoutedPingAsync(NetworkTopologyData t,TopologyDevice source,string address,CancellationToken token, TopologyPingOptions? options = null)
    {
        var reply=await RoutedProbeAsync(t,source,address,64,false,token,options);
        return new(reply.Handled,reply.Reply&&reply.Reached,reply.Status,reply.Milliseconds,reply.Ttl,Origin:"routed Ethernet bridge");
    }
    internal static async Task<string> RoutedTraceAsync(NetworkTopologyData t,TopologyDevice source,string address,bool icmp,CancellationToken token,Action<string>? line=null,WindowsTrace? windows=null)
    {
        var rows=new List<string>();void Write(string text){rows.Add(text);line?.Invoke(text);}
        Write(windows?.Header(address) ?? "Tracing route to "+address+" (routed Ethernet bridge; "+(icmp?"ICMP":"UDP")+" probes)");
        for(int ttl=1;ttl<=(windows?.MaximumHops ?? 16);ttl++)
        {
            token.ThrowIfCancellationRequested();var hops=new List<string>();bool reached=false,terminal=false;
            string? responder = null;
            string? failure = null;
            for(int i=0;i<3;i++)
            {
                var reply=await RoutedProbeAsync(t,source,address,ttl,!icmp,token,traceTimeout: windows?.Timeout);
                token.ThrowIfCancellationRequested();
                hops.Add(reply.Reply?reply.Address+"  "+reply.Milliseconds+" ms":reply.Terminal?reply.Status:"*");
                if (windows != null)
                {
                    hops[^1] = reply.Reply ? WindowsTrace.Timing(reply.Milliseconds) : "*";
                    if (reply.Reply && (responder == null || reply.Reached)) responder = reply.Address;
                    if (reply.Terminal) failure = reply.Status;
                }
                reached|=reply.Reached;terminal|=reply.Terminal;
                await Task.Delay(20,token);
            }
            Write(windows == null ? ttl+"  "+string.Join("   ",hops) :
                WindowsTrace.Row(ttl, hops, responder == null ? failure : windows.HopName(t, source, responder)));
            if(reached){Write("Trace complete.");return string.Join("\n",rows);}
            if(terminal){Write("Trace stopped: destination unreachable or routed operation unavailable.");return string.Join("\n",rows);}
        }
        Write(windows == null ? "Maximum hop count exceeded (16)." : "Trace complete.");return string.Join("\n",rows);
    }
}
