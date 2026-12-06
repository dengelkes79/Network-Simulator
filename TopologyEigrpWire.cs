using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.Runtime.CompilerServices;

namespace CertExamStudio_V2._0;

internal sealed record EigrpWireHello(ushort As, ushort Hold, byte[] Weights);

// RFC 7868 IPv4 Hello codec. The optional physical transport is implemented
// separately from the simulator's logical EIGRP graph and route computation.
internal static class TopologyEigrpHelloWire
{
    internal const uint Multicast = 0xe000000a;
    internal static readonly byte[] MulticastMac = {1,0,0x5e,0,0,10};
    internal static byte[] Encode(EigrpWireHello hello)
    {
        if(hello.As==0||hello.Hold==0||hello.Weights.Length!=6)throw new ArgumentException("AS, hold time and six K values required.");
        var b=new byte[40];b[0]=2;b[1]=5;CloudEthernetWire.W16(b,18,hello.As);
        CloudEthernetWire.W16(b,20,1);CloudEthernetWire.W16(b,22,12);hello.Weights.CopyTo(b,24);CloudEthernetWire.W16(b,30,hello.Hold);
        // Software 0.1, classic TLV version 1.2. Eight-byte software TLV includes its header.
        CloudEthernetWire.W16(b,32,4);CloudEthernetWire.W16(b,34,8);b[37]=1;b[38]=1;b[39]=2;
        CloudEthernetWire.W16(b,2,TopologyCloudDhcpWire.Checksum(b));return b;
    }
    internal static EigrpWireHello? Decode(byte[] b,out string error)
    {
        error="Malformed EIGRP Hello";
        if(b.Length<20||b.Length>1400||b[0]!=2||b[1]!=5)return null;
        if(TopologyCloudDhcpWire.Checksum(b)!=0){error="Bad EIGRP checksum";return null;}
        if(CloudEthernetWire.R32(b,4)!=0||CloudEthernetWire.R32(b,8)!=0||CloudEthernetWire.R32(b,12)!=0||CloudEthernetWire.R16(b,16)!=0)
        {error="Only ordinary Hellos in the base virtual router are supported";return null;}
        ushort asn=CloudEthernetWire.R16(b,18),hold=0;byte[]? weights=null;
        for(int offset=20;offset<b.Length;)
        {
            if(b.Length-offset<4)return null;
            int type=CloudEthernetWire.R16(b,offset),length=CloudEthernetWire.R16(b,offset+2);
            if(length<4||length>b.Length-offset)return null;
            if(type==1)
            {
                if(length!=12||weights!=null)return null;
                weights=b.AsSpan(offset+4,6).ToArray();hold=CloudEthernetWire.R16(b,offset+10);
            }
            else if(type==4){if(length!=8)return null;}
            else {error=type==2?"Authenticated EIGRP Hellos unsupported":"Unsupported EIGRP Hello TLV "+type;return null;}
            offset+=length;
        }
        if(asn==0||hold==0||weights==null)return null;
        error="";return new(asn,hold,weights);
    }
    internal static byte[] Frame(byte[] mac,uint source,EigrpWireHello hello)
    {
        var f=CloudEthernetWire.Packet(mac,MulticastMac,source,Multicast,88,Encode(hello));
        f[15]=0xc0;f[22]=1;CloudEthernetWire.W16(f,24,0);CloudEthernetWire.W16(f,24,TopologyCloudDhcpWire.Checksum(f.AsSpan(14,20)));return f;
    }
}

internal static partial class TopologyEigrpWire
{
    private sealed record Config(TopologyDevice Cloud,TopologyDevice Router,string Port,uint Address,uint Mask,ushort As,string Weights,string Mac,bool Reliable,bool Routes);
    private sealed class Peer
    {
        internal uint Address;internal double Last;internal ushort Hold;internal byte[] Mac=Array.Empty<byte>();
        internal readonly Transport Transport=new();
    }
    private sealed class Endpoint(Config config)
    {
        internal readonly Config Config=config;
        internal readonly Dictionary<uint,Peer> Peers=new();
        internal double Next;
        internal long Sent,Received,Dropped,Ignored,Updates,Duplicates,Acks,Retries;
        internal string Last="Waiting for a physical Hello";
    }
    private sealed class Runtime
    {
        internal Func<double> Clock=()=>Stopwatch.GetTimestamp()/(double)Stopwatch.Frequency;
        internal readonly Dictionary<string,Endpoint> Endpoints=new();
        internal string[] Blocked=Array.Empty<string>();
        internal long Sequence;
        internal uint WireSequence=unchecked((uint)Environment.TickCount)|1;
        internal readonly List<(long Sequence,string Device,string Message)> Logs=new();
    }
    private static readonly ConditionalWeakTable<NetworkTopologyData,Runtime> States=new();
    internal static void SetClock(NetworkTopologyData t,Func<double> clock)=>States.GetOrCreateValue(t).Clock=clock;
    private static string Key(Config c)=>Key(c.Cloud,c.Router,c.Port);
    private static string Key(TopologyDevice cloud,TopologyDevice router,string port)=>cloud.Id+"|"+router.Id+"|"+port;
    private static IEnumerable<Config> Configs(NetworkTopologyData t,List<string> blocked)
    {
        foreach(var cloud in TopologyCloudBridge.EigrpClouds(t))
        foreach(var router in t.Devices.Where(d=>d.Kind is "Router" or "Layer3Switch"))
        foreach(var pair in router.Cli.Running.ToArray())
        {
            var nic=pair.Value;string port=pair.Key;
            if(port.StartsWith("Loopback",StringComparison.OrdinalIgnoreCase)||!TopologyEigrpRouting.Match(router,port,nic.Address)||!TopologyCloudBridge.OnLan(t,router,port,cloud))continue;
            string label=cloud.Name+"/"+router.Name+"/"+port+": ";
            if(!TopologyLinkRuntime.IsOperational(t,router,port)||TopologyEigrpControls.IsPassive(router,port)){blocked.Add(label+"interface down or passive");continue;}
            var auth=router.Cli.RoutingFeatures.Authentication.EigrpInterfaces;
            var settings=auth.GetValueOrDefault(port)?.GetValueOrDefault(router.Cli.EigrpAs)??auth.GetValueOrDefault("default")?.GetValueOrDefault(router.Cli.EigrpAs);
            if(settings!=null&&(settings.Md5||settings.Sha256Secret!="")){blocked.Add(label+"authentication unsupported; no unprotected Hello sent");continue;}
            var weights=router.Cli.RoutingFeatures.EigrpControls.Weights;
            if(router.Cli.EigrpAs is <1 or >65535||weights.Length!=5||weights.Any(k=>k<0||k>255)||weights.All(k=>k==0)||
                !TopologyDhcpServer.Unicast(nic.Address,out uint address)||!TopologyStaticRouting.ParseMask(nic.Mask,out uint mask)||mask==0)
            {blocked.Add(label+"invalid AS, K values or IPv4 addressing");continue;}
            yield return new(cloud,router,port,address,mask,(ushort)router.Cli.EigrpAs,string.Join(",",weights)+",0",router.MacAddressFor(port),cloud.Cli.Cloud.EigrpReliablePreview,cloud.Cli.Cloud.EigrpRoutePreview);
        }
    }
    private static void Log(NetworkTopologyData t,Runtime r,Endpoint e,uint address,string reason)
    {
        string scope=e.Config.Reliable?"wire Hello observation; transport preview; route exchange pending":"wire discovery only; adjacency and route exchange pending";
        string message=$"%EIGRP-5-HELLO_PEER: AS {e.Config.As}, peer {TopologyStaticRouting.Format(address)} on {e.Config.Port}: {reason} ({scope})";
        string stamp=DateTime.Now.ToString("MMM d HH:mm:ss.fff",System.Globalization.CultureInfo.InvariantCulture);
        r.Logs.Add((++r.Sequence,e.Config.Router.Id,"*"+stamp+": "+message));
        if(r.Logs.Count>2000)r.Logs.RemoveRange(0,r.Logs.Count-2000);
        ProtocolEventJournal.Record(t,e.Config.Router,"EIGRP-WIRE",message);TopologySyslog.Emit(t,e.Config.Router,message);
    }
    private static void Clear(NetworkTopologyData t,Runtime r,Endpoint e,string reason)
    {foreach(var p in e.Peers.Values.ToArray()){TransportDown(t,r,e,p,reason);Log(t,r,e,p.Address,"lost: "+reason);}e.Peers.Clear();}
    private static void Expire(NetworkTopologyData t,Runtime r,Endpoint e)
    {
        foreach(var p in e.Peers.Values.Where(p=>r.Clock()-p.Last>=p.Hold).ToArray())
        {TransportDown(t,r,e,p,"Hold timer expired");e.Peers.Remove(p.Address);e.Last="Hold timer expired";Log(t,r,e,p.Address,"lost: Hold timer expired");}
    }
    internal static void Poll(NetworkTopologyData t)
    {
        var blocked=new List<string>();var configs=Configs(t,blocked).ToArray();
        if(configs.Length==0&&blocked.Count==0&&!States.TryGetValue(t,out _))return;
        var r=States.GetOrCreateValue(t);r.Blocked=blocked.ToArray();var active=configs.ToDictionary(Key);
        foreach(var item in r.Endpoints.ToArray())
            if(!active.TryGetValue(item.Key,out var current)||current!=item.Value.Config)
            {Clear(t,r,item.Value,"interface, bridge or EIGRP configuration changed");r.Endpoints.Remove(item.Key);}
        foreach(var c in configs)
        {
            if(!r.Endpoints.TryGetValue(Key(c),out var e))r.Endpoints[Key(c)]=e=new(c);
            Expire(t,r,e);
            foreach(var peer in e.Peers.Values.ToArray()){TransportPoll(t,r,e,peer);PollRoutes(t,r,e,peer);AdvanceTransport(t,r,e,peer);}
            if(r.Clock()<e.Next)continue;e.Next=r.Clock()+5;
            if(!TopologyAccessLists.Permit(c.Router,c.Port,false,new(c.Address,TopologyEigrpHelloWire.Multicast,"eigrp")))
            {e.Dropped++;e.Last="Outbound EIGRP ACL denied Hello";continue;}
            var hello=new EigrpWireHello(c.As,15,c.Weights.Split(',').Select(byte.Parse).ToArray());
            if(TopologyCloudBridge.SendEigrp(t,c.Cloud,c.Router,c.Port,TopologyEigrpHelloWire.Frame(TopologyCloudDhcpWire.Mac(c.Mac),c.Address,hello)))e.Sent++;
        }
    }
    internal static void Receive(NetworkTopologyData t,TopologyDevice cloud,TopologyEthernetFrames.Delivery delivery)
    {
        if(!cloud.Cli.Cloud.EigrpHelloPreview||!States.TryGetValue(t,out var r)||!r.Endpoints.TryGetValue(Key(cloud,delivery.Device,delivery.Port),out var e))return;
        var f=delivery.Frame;var c=e.Config;
        if(f.Length<34||CloudEthernetWire.R16(f,12)!=0x800||f[23]!=88)return;
        void Drop(string reason){e.Dropped++;e.Last=reason;}
        uint source=CloudEthernetWire.R32(f,26),destination=CloudEthernetWire.R32(f,30);
        if(destination!=TopologyEigrpHelloWire.Multicast&&destination!=c.Address){e.Ignored++;return;}
        if(source==c.Address||source==0||source>=0xe0000000||(source&c.Mask)!=(c.Address&c.Mask)||
            c.Mask<0xfffffffe&&((source&~c.Mask)==0||(source&~c.Mask)==~c.Mask)||(f[6]&1)!=0||f.AsSpan(6,6).SequenceEqual(new byte[6]))
        {Drop("Invalid, local or off-subnet EIGRP source");return;}
        var mac=destination==TopologyEigrpHelloWire.Multicast?TopologyEigrpHelloWire.MulticastMac:TopologyCloudDhcpWire.Mac(c.Mac);
        var body=CloudEthernetWire.Payload(f,mac,source,destination,88,out int ttl);
        if(body==null||ttl!=1){Drop("Invalid EIGRP IPv4 envelope, checksum, destination MAC or TTL");return;}
        if(t.Devices.Any(d=>d.Cli.Running.Any(p=>p.Value.Address==TopologyStaticRouting.Format(source)&&TopologyCloudDhcpWire.Mac(d.MacAddressFor(p.Key)).AsSpan().SequenceEqual(f.AsSpan(6,6)))))return;
        if(!TopologyAccessLists.Permit(c.Router,c.Port,true,new(source,destination,"eigrp"))){Drop("Inbound EIGRP ACL denied packet");return;}
        // Reliable packets require a previously validated Hello peer. They never
        // refresh the Hello hold timer or enter the simulator's logical EIGRP RIB.
        if(body.Length>=20&&(body[1]!=5||CloudEthernetWire.R32(body,12)!=0))
        {
            if(c.Reliable)TransportReceive(t,r,e,source,f.AsSpan(6,6).ToArray(),destination,body);
            else e.Ignored++;
            return;
        }
        var hello=TopologyEigrpHelloWire.Decode(body,out string error);if(hello==null){Drop(error);return;}
        if(hello.As!=c.As){Drop("EIGRP AS mismatch");return;}
        if(hello.Weights.Take(5).All(k=>k==255)&&hello.Weights[5] is 0 or 255)
        {
            if(e.Peers.TryGetValue(source,out var goodbye)&&goodbye.Mac.AsSpan().SequenceEqual(f.AsSpan(6,6)))
            {TransportDown(t,r,e,goodbye,"Goodbye received");e.Peers.Remove(source);Log(t,r,e,source,"lost: Goodbye received");}return;
        }
        if(string.Join(",",hello.Weights)!=c.Weights){Drop("EIGRP K-value mismatch");return;}
        Expire(t,r,e);
        if(!e.Peers.TryGetValue(source,out var peer))
        {
            if(e.Peers.Count>=64){Drop("EIGRP discovery peer limit 64 reached");return;}
            e.Peers[source]=peer=new(){Address=source};Log(t,r,e,source,"discovered");
        }
        var peerMac=f.AsSpan(6,6).ToArray();
        if(peer.Mac.Length>0&&!peer.Mac.AsSpan().SequenceEqual(peerMac))ResetTransport(t,r,e,peer,"peer MAC changed",false);
        peer.Last=r.Clock();peer.Hold=hello.Hold;peer.Mac=peerMac;e.Received++;e.Last="Compatible Hello received";
        if(c.Reliable&&peer.Transport.Pending==null&&!peer.Transport.Started&&r.Clock()>=peer.Transport.RetryAfter)StartTransport(t,r,e,peer);
    }
    internal static int ClearNeighbors(NetworkTopologyData topology, TopologyDevice router)
    {
        if (!States.TryGetValue(topology, out var runtime)) return 0;
        int count = 0;
        foreach (var endpoint in runtime.Endpoints.Values.Where(e => e.Config.Router.Id == router.Id).ToArray())
        {
            if (endpoint.Peers.Count == 0) continue;
            count += endpoint.Peers.Count;
            Clear(topology, runtime, endpoint, "Neighbor cleared by operator");
            endpoint.Last = "Neighbors cleared; waiting for a fresh Hello";
            endpoint.Next = runtime.Clock();

            var config = endpoint.Config;
            if (TopologyAccessLists.Permit(router, config.Port, false,
                new(config.Address, TopologyEigrpHelloWire.Multicast, "eigrp")))
            {
                var goodbye = new EigrpWireHello(config.As, 15, new byte[] { 255, 255, 255, 255, 255, 0 });
                var frame = TopologyEigrpHelloWire.Frame(TopologyCloudDhcpWire.Mac(config.Mac), config.Address, goodbye);
                if (TopologyCloudBridge.SendEigrp(topology, config.Cloud, router, config.Port, frame)) endpoint.Sent++;
            }
        }
        return count;
    }

    internal static void Disconnect(NetworkTopologyData t,TopologyDevice cloud)
    {
        if(!States.TryGetValue(t,out var r))return;
        foreach(var e in r.Endpoints.Values.Where(e=>e.Config.Cloud.Id==cloud.Id).ToArray())
        {Clear(t,r,e,"bridge disconnected");r.Endpoints.Remove(Key(e.Config));}
    }
    internal static string[] Neighbors(NetworkTopologyData t,TopologyDevice router)
    {
        if(!States.TryGetValue(t,out var r))return Array.Empty<string>();
        var lines=new List<string>();
        foreach(var e in r.Endpoints.Values.Where(e=>e.Config.Router.Id==router.Id))
        {Expire(t,r,e);foreach(var p in e.Peers.Values.OrderBy(p=>p.Address))lines.Add($"{TopologyStaticRouting.Format(p.Address),-16} {(e.Config.Reliable?TransportState(p):"HELLO"),-13} {e.Config.Port,-25} hold {Math.Max(0,(int)Math.Ceiling(p.Hold-(r.Clock()-p.Last)))}s");}
        return lines.ToArray();
    }
    internal static string Diagnostics(NetworkTopologyData t,TopologyDevice? router=null)
    {
        var lines=new List<string>{"EIGRP wire: Hello discovery with optional reliable Update/ACK transport and internal leaf IPv4 routes. Full transit DUAL and external routes pending. Hello 5s; advertised hold 15s; maximum 64 peers per interface. UP-TRANSPORT requires bidirectional INIT and local EOT acknowledgment; remote EOT is reported separately."};
        if(!States.TryGetValue(t,out var r)){lines.Add("Discovery disabled or bridge not connected.");return string.Join("\n",lines);}
        lines.AddRange(r.Blocked);
        foreach(var e in r.Endpoints.Values.Where(e=>router==null||e.Config.Router.Id==router.Id))
        {Expire(t,r,e);lines.Add($"{e.Config.Cloud.Name}/{e.Config.Router.Name}/{e.Config.Port}: AS {e.Config.As}, K {e.Config.Weights}, reliable {(e.Config.Reliable?"enabled":"disabled")}, peers {e.Peers.Count}; sent {e.Sent}, received {e.Received}, dropped {e.Dropped}, ignored {e.Ignored}; Updates {e.Updates}, ACKs {e.Acks}, duplicates {e.Duplicates}, retries {e.Retries}; {e.Last}");
         foreach(var p in e.Peers.Values.OrderBy(p=>p.Address)){lines.Add(TransportDiagnostics(p,e.Config.Routes));lines.Add(RouteDiagnostics(t,r,e,p));}}
        if(r.Endpoints.Count==0)lines.Add("No active EIGRP discovery interfaces. Enable EIGRP Hello discovery on a connected Ethernet bridge and configure a matching, non-passive router interface.");
        return string.Join("\n",lines);
    }
    internal static long SyslogCursor(NetworkTopologyData t)=>States.TryGetValue(t,out var r)?r.Sequence:0;
    internal static string[] SyslogHistory(NetworkTopologyData t,TopologyDevice router)=>States.TryGetValue(t,out var r)?r.Logs.Where(l=>l.Device==router.Id).Select(l=>l.Message).ToArray():Array.Empty<string>();
    internal static string SyslogSince(NetworkTopologyData t,TopologyDevice router,ref long cursor)
    {if(!States.TryGetValue(t,out var r))return "";long after=cursor;cursor=r.Sequence;return string.Join("\n",r.Logs.Where(l=>l.Device==router.Id&&l.Sequence>after).Select(l=>l.Message));}
}
