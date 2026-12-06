using System;
using System.Collections.Generic;
using System.Linq;
using System.Numerics;

namespace CertExamStudio_V2._0;

internal sealed record EigrpInternalWireRoute(uint Network,uint Mask,uint NextHop,uint Delay,uint Bandwidth,int Mtu,byte Hop,byte Reliability,byte Load,byte Tag,byte Flags)
{
    internal bool Unreachable=>Delay==uint.MaxValue||Bandwidth==uint.MaxValue||Hop>=100;
    internal string Prefix=>TopologyStaticRouting.Format(Network)+"/"+BitOperations.PopCount(Mask);
}
internal static class TopologyEigrpRouteCodec
{
    internal static EigrpInternalWireRoute? Decode(ReadOnlySpan<byte> b,out string error)
    {
        error="Invalid classic internal IPv4 route TLV";
        if(b.Length<25||CloudEthernetWire.R16(b.ToArray(),0)!=0x0102)return null;
        int bits=b[24],octets=(bits+7)/8;if(bits>32||b.Length!=25+octets&&!(bits==0&&b.Length==26&&b[25]==0))return null;
        uint network=0;for(int i=0;i<octets;i++)network|=(uint)b[25+i]<<(24-8*i);
        uint mask=bits==0?0:uint.MaxValue<<(32-bits);
        if((network&mask)!=network||network>=0xe0000000||(network>>24)==127)return null;
        var bytes=b.ToArray();error="";
        return new(network,mask,CloudEthernetWire.R32(bytes,4),CloudEthernetWire.R32(bytes,8),CloudEthernetWire.R32(bytes,12),(b[16]<<16)|(b[17]<<8)|b[18],b[19],b[20],b[21],b[22],b[23]);
    }
    internal static byte[] Encode(EigrpInternalWireRoute route)
    {
        int bits=BitOperations.PopCount(route.Mask),octets=(bits+7)/8;
        // FRR 10.2's classic decoder reads one destination byte even for /0.
        var b=new byte[25+Math.Max(1,octets)];CloudEthernetWire.W16(b,0,0x0102);CloudEthernetWire.W16(b,2,b.Length);
        CloudEthernetWire.W32(b,4,route.NextHop);CloudEthernetWire.W32(b,8,route.Delay);CloudEthernetWire.W32(b,12,route.Bandwidth);
        b[16]=(byte)(route.Mtu>>16);b[17]=(byte)(route.Mtu>>8);b[18]=(byte)route.Mtu;b[19]=route.Hop;b[20]=route.Reliability;b[21]=route.Load;b[22]=route.Tag;b[23]=route.Flags;b[24]=(byte)bits;
        for(int i=0;i<octets;i++)b[25+i]=(byte)(route.Network>>(24-8*i));return b;
    }
}

internal static partial class TopologyEigrpWire
{
    private const int RouteLimit=512,QueueLimit=64,RoutesPerPacket=40;
    private sealed class RouteState
    {
        internal readonly Dictionary<(uint,uint),EigrpInternalWireRoute> Received=new(),Exported=new();
        internal readonly HashSet<string> Candidates=new();
        internal long Accepted,Queries;
        internal string Last="Internal route preview disabled";
    }
    private static bool RouteMode(NetworkTopologyData t,Runtime r,Endpoint e,out string reason)
    {
        reason="Internal leaf route exchange enabled";
        if(!e.Config.Routes||!e.Config.Reliable){reason="Internal route preview disabled";return false;}
        if(e.Config.Weights!="1,0,1,0,0,0"||e.Config.Router.Cli.RoutingFeatures.EigrpVariance!=1)
        {reason="Internal route preview requires default K values and variance 1";return false;}
        if(e.Peers.Count!=1||r.Endpoints.Values.Count(x=>x.Config.Router==e.Config.Router&&x.Config.Routes)!=1)
        {reason="Internal leaf route preview requires one physical peer and one route-enabled interface per router";return false;}
        if(e.Config.Router.Cli.RoutingFeatures.EigrpSummaries.Count>0)
        {reason="Wire summaries are unsupported by internal leaf route preview";return false;}
        if(e.Config.Router.Kind=="Layer3Switch"&&!e.Config.Router.Cli.IpRouting){reason="Layer 3 switch IP routing is disabled";return false;}
        if(!TopologyDevicePower.Ready(e.Config.Router)||!TopologyLinkRuntime.IsOperational(t,e.Config.Router,e.Config.Port))
        {reason="Route interface unavailable";return false;}
        return true;
    }
    private static uint LinkBandwidth(TopologyCliInterface nic)=>(uint)Math.Min(uint.MaxValue-1,256L*(10000000L/Math.Max(1,nic.EigrpBandwidthKbps??1000000)));
    private static uint LinkDelay(TopologyCliInterface nic)=>(uint)Math.Min(uint.MaxValue-1,256L*Math.Max(1,nic.EigrpDelayTensUsec??10));
    private static int? RouteMetric(TopologyCliInterface nic,EigrpInternalWireRoute route)
    {
        ulong metric=Math.Max(LinkBandwidth(nic),route.Bandwidth)+(ulong)LinkDelay(nic)+route.Delay;
        return route.Unreachable||metric>int.MaxValue?null:(int)metric;
    }
    private static EigrpInternalWireRoute[] LocalExports(NetworkTopologyData t,Runtime r,Endpoint e)
    {
        if(!RouteMode(t,r,e,out _))return Array.Empty<EigrpInternalWireRoute>();
        var d=e.Config.Router;var output=new List<EigrpInternalWireRoute>();
        foreach(var item in d.Cli.Running.ToArray())
        {
            var nic=item.Value;
            if(!nic.AdminUp||!TopologyEigrpRouting.Match(d,item.Key,nic.Address)||
                !item.Key.StartsWith("Loopback",StringComparison.OrdinalIgnoreCase)&&!TopologyLinkRuntime.IsOperational(t,d,item.Key)||
                !TopologyStaticRouting.ParseIp(nic.Address,out uint address)||!TopologyStaticRouting.ParseMask(nic.Mask,out uint mask))continue;
            uint network=address&mask;
            // The physical link is already connected at the peer. Never reflect
            // imported routes or other learned/static/redistributed routes.
            if(network==(e.Config.Address&e.Config.Mask)&&mask==e.Config.Mask||
                !TopologyEigrpControls.Permits(d,e.Config.Port,"out",network,mask))continue;
            output.Add(new(network,mask,0,LinkDelay(nic),LinkBandwidth(nic),1500,0,255,1,0,0));
        }
        var routes=output.GroupBy(x=>(x.Network,x.Mask)).Select(g=>g.OrderBy(x=>(ulong)x.Delay+x.Bandwidth).First()).OrderBy(x=>x.Network).ThenBy(x=>x.Mask).ToArray();
        // Fail closed instead of advertising an arbitrary partial topology.
        if(routes.Length>RouteLimit){e.Last="Local connected export limit 512 exceeded; exports suppressed";return Array.Empty<EigrpInternalWireRoute>();}
        return routes;
    }
    private static void QueueRoutes(Runtime r,Peer p,byte opcode,EigrpInternalWireRoute[] changes,bool eot)
    {
        int count=Math.Max(1,(changes.Length+RoutesPerPacket-1)/RoutesPerPacket);
        for(int i=0;i<count;i++)
        {
            var batch=changes.Skip(i*RoutesPerPacket).Take(RoutesPerPacket).ToArray();
            var payload=batch.SelectMany(TopologyEigrpRouteCodec.Encode).ToArray();
            p.Transport.Outbound.Enqueue(new(NextWireSequence(r),eot&&i==count-1?TopologyEigrpTransportPacket.Eot:0,opcode,payload,opcode==1?batch:null));
        }
    }
    private static void QueueInitialRoutes(NetworkTopologyData t,Runtime r,Endpoint e,Peer p)
    {QueueRoutes(r,p,1,LocalExports(t,r,e),true);}
    private static void ApplyExportAck(Peer p,Pending pending)
    {
        foreach(var route in pending.Changes)
        {var key=(route.Network,route.Mask);if(route.Unreachable)p.Transport.Routes.Exported.Remove(key);else p.Transport.Routes.Exported[key]=route;}
    }
    private static bool ValidateRoutePacket(NetworkTopologyData t,Runtime r,Endpoint e,Peer p,EigrpWirePacket packet,out string error)
    {
        error="";if(!e.Config.Routes)return true;
        if(packet.InternalRoutes.Any(route=>route.NextHop!=0&&route.NextHop!=p.Address||route.Flags!=0))
        {error="Unsupported third-party next hop or internal metric flags";return false;}
        if(packet.Opcode is 3 or 10)
        {
            if(!p.Transport.UpLogged||!p.Transport.RemoteEot){error="Leaf Query received before route synchronization";return false;}
            int chunks=Math.Max(1,(packet.InternalRoutes.Length+RoutesPerPacket-1)/RoutesPerPacket);
            if(packet.RouteTlvs!=packet.InternalRoutes.Length||p.Transport.Outbound.Count+chunks>QueueLimit)
            {error="Unsupported leaf Query payload or reply queue limit 64";ResetTransport(t,r,e,p,error,true);return false;}
        }
        if(packet.Opcode==1)
        {
            var keys=p.Transport.Routes.Received.Keys.ToHashSet();
            foreach(var route in packet.InternalRoutes){if(route.Unreachable)keys.Remove((route.Network,route.Mask));else keys.Add((route.Network,route.Mask));}
            if(keys.Count>RouteLimit){error="Internal route cache limit 512 exceeded";ResetTransport(t,r,e,p,error,true);return false;}
        }
        return true;
    }
    private static void ApplyReceivedRoutes(NetworkTopologyData t,Runtime r,Endpoint e,Peer p,EigrpWirePacket packet)
    {
        if(!e.Config.Routes)return;
        foreach(var route in packet.InternalRoutes)
        {
            var key=(route.Network,route.Mask);
            if(route.Unreachable)p.Transport.Routes.Received.Remove(key);else p.Transport.Routes.Received[key]=route;
            p.Transport.Routes.Accepted++;
        }
        p.Transport.Routes.Last="Classic internal Update accepted";
    }
    private static void QueueLeafReply(NetworkTopologyData t,Runtime r,Endpoint e,Peer p,EigrpWirePacket packet)
    {
        // This endpoint is a leaf, not a transit DUAL node. A queried route is
        // reachable only if we independently own and currently advertise it.
        // We never reply with a path back through the querying physical peer.
        foreach(var route in packet.InternalRoutes)p.Transport.Routes.Received.Remove((route.Network,route.Mask));
        var local=LocalExports(t,r,e).ToDictionary(x=>(x.Network,x.Mask));
        var replies=packet.InternalRoutes.Select(route=>local.GetValueOrDefault((route.Network,route.Mask))??route with{NextHop=0,Delay=uint.MaxValue}).ToArray();
        QueueRoutes(r,p,packet.Opcode==10?(byte)11:(byte)4,replies,false);p.Transport.Routes.Queries++;
    }
    private static IEnumerable<TopologyStaticRouting.RouteEntry> RouteCandidates(NetworkTopologyData t,Runtime r,Endpoint e,Peer p)
    {
        if(!RouteMode(t,r,e,out _)||!p.Transport.UpLogged||!p.Transport.RemoteEot||r.Clock()-p.Last>=p.Hold)return Array.Empty<TopologyStaticRouting.RouteEntry>();
        var nic=e.Config.Router.Cli.Running.GetValueOrDefault(e.Config.Port);if(nic==null)return Array.Empty<TopologyStaticRouting.RouteEntry>();
        if(!TopologyAccessLists.Permit(e.Config.Router,e.Config.Port,true,new(p.Address,e.Config.Address,"eigrp"),false)||
           !TopologyAccessLists.Permit(e.Config.Router,e.Config.Port,false,new(e.Config.Address,p.Address,"eigrp"),false)||
           !TopologyAccessLists.Permit(e.Config.Router,e.Config.Port,true,new(p.Address,TopologyEigrpHelloWire.Multicast,"eigrp"),false)||
           !TopologyAccessLists.Permit(e.Config.Router,e.Config.Port,false,new(e.Config.Address,TopologyEigrpHelloWire.Multicast,"eigrp"),false))return Array.Empty<TopologyStaticRouting.RouteEntry>();
        return p.Transport.Routes.Received.Values.Select(route=>(Route:route,Metric:RouteMetric(nic,route)))
            .Where(x=>x.Metric.HasValue&&TopologyEigrpControls.Permits(e.Config.Router,e.Config.Port,"in",x.Route.Network,x.Route.Mask))
            .Select(x=>new TopologyStaticRouting.RouteEntry{Network=x.Route.Network,Mask=x.Route.Mask,NextHop=p.Address,Port=e.Config.Port,Distance=90,Metric=x.Metric!.Value,Code='D',Wire=true}).ToArray();
    }
    internal static TopologyStaticRouting.RouteEntry[] WireRoutes(NetworkTopologyData t,TopologyDevice router)
    {
        if(!States.TryGetValue(t,out var r))return Array.Empty<TopologyStaticRouting.RouteEntry>();
        var valid=Configs(t,new List<string>()).ToHashSet();
        return r.Endpoints.Values.Where(e=>e.Config.Router==router&&valid.Contains(e.Config)).SelectMany(e=>e.Peers.Values.SelectMany(p=>RouteCandidates(t,r,e,p))).ToArray();
    }
    private static void RouteEvent(NetworkTopologyData t,Endpoint e,Peer p,string text)=>ProtocolEventJournal.Record(t,e.Config.Router,"EIGRP-WIRE",$"{e.Config.Port}, peer {TopologyStaticRouting.Format(p.Address)}: {text} (internal leaf route preview; common RIB preference applies)");
    private static void PollRoutes(NetworkTopologyData t,Runtime r,Endpoint e,Peer p)
    {
        var state=p.Transport.Routes;
        var candidates=RouteCandidates(t,r,e,p).Select(x=>$"{TopologyStaticRouting.Format(x.Network)}/{BitOperations.PopCount(x.Mask)} [90/{x.Metric}] via {TopologyStaticRouting.Format(x.NextHop)}").ToHashSet();
        foreach(var added in candidates.Except(state.Candidates))RouteEvent(t,e,p,"Wire route candidate added: "+added);
        foreach(var removed in state.Candidates.Except(candidates))RouteEvent(t,e,p,"Wire route candidate withdrawn: "+removed);
        state.Candidates.Clear();state.Candidates.UnionWith(candidates);
        if(!p.Transport.UpLogged||!p.Transport.EotAcked||p.Transport.Pending!=null||p.Transport.Outbound.Count!=0)return;
        var current=LocalExports(t,r,e).ToDictionary(x=>(x.Network,x.Mask));
        var delta=current.Where(x=>!state.Exported.TryGetValue(x.Key,out var old)||old!=x.Value).Select(x=>x.Value)
            .Concat(state.Exported.Where(x=>!current.ContainsKey(x.Key)).Select(x=>x.Value with{Delay=uint.MaxValue})).ToArray();
        if(delta.Length>0)QueueRoutes(r,p,1,delta,false);
    }
    private static void ClearRoutes(NetworkTopologyData t,Runtime r,Endpoint e,Peer p,string reason)
    {
        var state=p.Transport.Routes;var removed=state.Candidates.ToArray();state.Candidates.Clear();state.Received.Clear();state.Exported.Clear();
        foreach(var route in removed)RouteEvent(t,e,p,"Wire route candidate withdrawn: "+route+"; "+reason);
        state.Last=reason;
    }
    private static string RouteDiagnostics(NetworkTopologyData t,Runtime r,Endpoint e,Peer p)
    {
        bool enabled=RouteMode(t,r,e,out string reason);
        return $"  Routes: {reason}; cache {p.Transport.Routes.Received.Count}/{RouteLimit}, exported/ACKed {p.Transport.Routes.Exported.Count}, queued {p.Transport.Outbound.Count}/{QueueLimit}, candidates {(enabled?RouteCandidates(t,r,e,p).Count():0)}, leaf queries {p.Transport.Routes.Queries}; {p.Transport.Routes.Last}";
    }
    internal static bool HasRoutes(NetworkTopologyData t,TopologyDevice router)=>States.TryGetValue(t,out var r)&&r.Endpoints.Values.Any(e=>e.Config.Router==router&&e.Config.Routes);
    internal static string RouteTopology(NetworkTopologyData t,TopologyDevice router)
    {
        var routes=WireRoutes(t,router);return routes.Length==0?"":"\nPhysical EIGRP internal leaf route candidates (wire)\n"+string.Join("\n",routes.Select(x=>$"{TopologyStaticRouting.Format(x.Network)}/{BitOperations.PopCount(x.Mask)} metric {x.Metric} via {TopologyStaticRouting.Format(x.NextHop)}, {x.Port}"));
    }
}
