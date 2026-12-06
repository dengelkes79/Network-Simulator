using System;
using System.Linq;
using System.Collections.Generic;
using System.Runtime.CompilerServices;

namespace CertExamStudio_V2._0;

// Broadcast-domain discovery reuses the VLAN-aware forwarding model. No wire LSAs.
internal static class TopologyOspfBroadcast
{
    internal sealed record Endpoint(TopologyDevice Device,string Port);
    private sealed class Election { internal string Dr="",Bdr=""; }
    private static readonly ConditionalWeakTable<NetworkTopologyData,Dictionary<string,Election>> Elections=new();
    internal static string Type(TopologyDevice d,string p)=>d.Cli.RoutingFeatures.OspfNetworkTypes.GetValueOrDefault(p,"broadcast");
    internal static int Priority(TopologyDevice d,string p)=>d.Cli.RoutingFeatures.OspfPriorities.GetValueOrDefault(p,1);
    // A synchronous observer repeatedly asks for the same physical domain while
    // evaluating roles, adjacency keys and routes. Reuse discovery only within that
    // call; never retain it across commands, timer ticks or topology mutations.
    [ThreadStatic] private static DiscoveryPass? _discoveryPass;
    private sealed class DiscoveryPass : IDisposable
    {
        internal readonly NetworkTopologyData? Topology;
        internal readonly Dictionary<(TopologyDevice Device,string Port),Endpoint[]> Peers = new();
        private readonly DiscoveryPass? _previous;
        private TopologyVlans.ForwardingSnapshot? _forwarding;
        internal TopologyVlans.ForwardingSnapshot Forwarding => _forwarding ??= new(Topology!);
        internal DiscoveryPass(NetworkTopologyData? topology)
        { Topology=topology; _previous=_discoveryPass; _discoveryPass=this; }
        public void Dispose() { Peers.Clear(); _discoveryPass=_previous; }
    }
    internal static IDisposable BeginDiscoveryPass(NetworkTopologyData? topology) => new DiscoveryPass(topology);
    internal static IDisposable? BeginDiscoveryPassIfNeeded(NetworkTopologyData? topology) =>
        _discoveryPass != null && ReferenceEquals(_discoveryPass.Topology, topology) ? null : BeginDiscoveryPass(topology);
    internal static IEnumerable<Endpoint> Layer2Peers(TopologyDevice d,string port,NetworkTopologyData t)
    {
        var pass=_discoveryPass;
        if(pass==null || !ReferenceEquals(pass.Topology,t))return DiscoverLayer2Peers(d,port,t);
        var key=(d,port);
        if(!pass.Peers.TryGetValue(key,out var peers)) pass.Peers[key]=peers=DiscoverLayer2Peers(d,port,t,pass.Forwarding).ToArray();
        return peers;
    }
    private static IEnumerable<Endpoint> DiscoverLayer2Peers(TopologyDevice d,string port,NetworkTopologyData t,TopologyVlans.ForwardingSnapshot? forwarding=null)
    {
        if(d.Cli.IsBooting || !d.Cli.Running.TryGetValue(port,out var cfg) || !cfg.AdminUp || port.StartsWith("Loopback",StringComparison.OrdinalIgnoreCase))yield break;
        forwarding ??= new(t);
        bool routedBundle = TopologyEtherChannel.GroupNumber(port, out _);
        var reachable = routedBundle ? null : TopologyVlans.ReachablePorts(t, d, port, forwarding);
        foreach (var peer in t.Devices.Where(x => x.Id != d.Id && !x.Cli.IsBooting))
            foreach (var (peerPort, config) in peer.Cli.Running)
            {
                if (!config.AdminUp || peerPort.StartsWith("Loopback", StringComparison.OrdinalIgnoreCase)) continue;
                bool connected = routedBundle || TopologyEtherChannel.GroupNumber(peerPort, out _)
                    ? TopologyVlans.Path(t, d, port, peer, peerPort, forwarding: forwarding) != null
                    : reachable!.Contains(TopologyVlans.ReachabilityKey(peer, peerPort)) &&
                      TopologyLinkRuntime.AdministrativeUp(peer, peerPort);
                if (connected) yield return new(peer, peerPort);
            }
    }
    private static bool Compatible(Endpoint a,Endpoint b)
    {
        if(!a.Device.Cli.OspfEnabled || !b.Device.Cli.OspfEnabled)return false;
        var ac=a.Device.Cli.Running[a.Port];var bc=b.Device.Cli.Running[b.Port];
        if(a.Device.Cli.OspfPassiveInterfaces.Contains(a.Port,StringComparer.OrdinalIgnoreCase)||b.Device.Cli.OspfPassiveInterfaces.Contains(b.Port,StringComparer.OrdinalIgnoreCase)||
           !TopologyOspfRouting.Active(a.Device,a.Port,ac.Address,out int aa)||!TopologyOspfRouting.Active(b.Device,b.Port,bc.Address,out int ba)||aa!=ba ||
           TopologyOspfRouting.Hello(a.Device,a.Port)!=TopologyOspfRouting.Hello(b.Device,b.Port)||TopologyOspfRouting.Dead(a.Device,a.Port)!=TopologyOspfRouting.Dead(b.Device,b.Port)||
           Type(a.Device,a.Port)!=Type(b.Device,b.Port)||
           (Type(a.Device,a.Port)=="non-broadcast"&&!a.Device.Cli.RoutingFeatures.OspfExtensions.NbmaNeighbors.ContainsKey(bc.Address)&&!b.Device.Cli.RoutingFeatures.OspfExtensions.NbmaNeighbors.ContainsKey(ac.Address))||
           !TopologyRoutingAuthentication.OspfMatches(a.Device,a.Port,aa,b.Device,b.Port)||
           TopologyOspfAreaPolicy.Kind(a.Device,aa)!=TopologyOspfAreaPolicy.Kind(b.Device,ba))return false;
        return TopologyStaticRouting.ParseIp(ac.Address,out uint ai)&&TopologyStaticRouting.ParseIp(bc.Address,out uint bi)&&TopologyStaticRouting.ParseMask(ac.Mask,out uint am)&&TopologyStaticRouting.ParseMask(bc.Mask,out uint bm)&&am==bm&&(ai&am)==(bi&bm)&&ai!=bi&&TopologyOspfRouting.RouterId(a.Device)!=TopologyOspfRouting.RouterId(b.Device);
    }
    internal static IEnumerable<Endpoint> Peers(TopologyDevice d,string p,NetworkTopologyData t)=>Layer2Peers(d,p,t).Where(x=>Compatible(new(d,p),x)&&TopologyAccessLists.ControlPair(d,p,x.Device,x.Port,"ospf",Type(d,p)=="non-broadcast"?x.Device.Cli.Running[x.Port].Address:"224.0.0.5")&&
        (Type(d,p) is "point-to-point" or "non-broadcast"||TopologyAccessLists.ControlPair(d,p,x.Device,x.Port,"ospf","224.0.0.6")));
    private static string Id(Endpoint e)=>e.Device.Id+"@"+e.Port;
    private static string Segment(TopologyDevice d,string p,NetworkTopologyData t)
    {
        var bridgePorts=Layer2Peers(d,p,t).Append(new(d,p)).Where(x=>x.Device.Kind is "Switch" or "Layer3Switch").ToList();
        int vlan=bridgePorts.Select(x=>x.Port.StartsWith("Vlan",StringComparison.OrdinalIgnoreCase)&&int.TryParse(x.Port[4..],out int n)?n:x.Device.Cli.Running[x.Port].AccessVlan).FirstOrDefault(1);
        var switches=bridgePorts.Select(x=>x.Device.Id).Distinct().OrderBy(x=>x).ToArray();
        if(switches.Length>0)return "lan|"+vlan+"|"+string.Join(";",switches);
        var links=t.Links.Where(l=>l.FromId==d.Id&&l.FromInterface==p||l.ToId==d.Id&&l.ToInterface==p)
            .Select(l=>string.Join(";",new[]{l.FromId+"@"+l.FromInterface,l.ToId+"@"+l.ToInterface}.OrderBy(x=>x)));
        return "wire|"+string.Join(";",links.OrderBy(x=>x));
    }
    private static (Election Election,List<Endpoint> Members) Get(TopologyDevice d,string p,NetworkTopologyData t)
    {
        var self=new Endpoint(d,p);var members=Peers(d,p,t).Append(self).Where(x=>Priority(x.Device,x.Port)>0).ToList();
        string area=TopologyOspfRouting.Active(d,p,d.Cli.Running[p].Address,out int a)?a.ToString():"-";
        var map=Elections.GetValue(t,_=>new());string key=Segment(d,p,t)+"|"+area;
        if(!map.TryGetValue(key,out var election))map[key]=election=new();
        bool Live(string id)=>members.Any(x=>Id(x)==id);
        var ranked=members.OrderByDescending(x=>Priority(x.Device,x.Port)).ThenByDescending(x=>{TopologyStaticRouting.ParseIp(TopologyOspfRouting.RouterId(x.Device),out uint ip);return ip;}).ThenBy(Id).ToList();
        // Existing eligible DR/BDR survive higher-priority arrivals. A live BDR
        // succeeds a failed DR before a replacement BDR is elected.
        if(!Live(election.Dr))election.Dr=Live(election.Bdr)?election.Bdr:ranked.FirstOrDefault() is Endpoint first?Id(first):"";
        if(!Live(election.Bdr)||election.Bdr==election.Dr)election.Bdr=ranked.Where(x=>Id(x)!=election.Dr).Select(Id).FirstOrDefault()??"";
        return(election,members);
    }
    internal static string Role(TopologyDevice d,string p,NetworkTopologyData t)
    {
        if(p.StartsWith("Loopback",StringComparison.OrdinalIgnoreCase))return "LOOPBACK";
        if(!d.Cli.Running.TryGetValue(p,out var cfg)||!cfg.AdminUp||!TopologyLinkRuntime.IsOperational(t,d,p))return "DOWN";
        if(Type(d,p)=="point-to-point")return "-";
        var e=Get(d,p,t).Election;string id=Id(new(d,p));return e.Dr==id?"DR":e.Bdr==id?"BDR":"DROTHER";
    }
    internal static bool FullRequired(TopologyDevice a,string ap,TopologyDevice b,string bp,NetworkTopologyData t)=>Type(a,ap)=="point-to-point"||Role(a,ap,t)!="DROTHER"||Role(b,bp,t)!="DROTHER";
    internal static Endpoint? Designated(TopologyDevice d,string p,NetworkTopologyData t)
    {var (e,m)=Get(d,p,t);return m.FirstOrDefault(x=>Id(x)==e.Dr);}
    internal static void Reset(TopologyDevice d,NetworkTopologyData t)
    {if(Elections.TryGetValue(t,out var e))foreach(var election in e.Values)
        {
            if(election.Dr.StartsWith(d.Id+"@",StringComparison.Ordinal)){election.Dr=election.Bdr;election.Bdr="";}
            else if(election.Bdr.StartsWith(d.Id+"@",StringComparison.Ordinal))election.Bdr="";
        }}
}

