using System;
using System.Collections.Generic;
using System.Linq;

namespace CertExamStudio_V2._0;

/// <summary>Integrated IPv4 IS-IS model, with an opt-in bounded internal encoded-PDU runtime. No native transport is used by packet simulation.</summary>
internal static partial class TopologyIsisRouting
{
    internal sealed class LearnedRoute
    {
        internal uint Network, Mask, NextHop;
        internal string Port = "", Level = "L1";
        internal int Metric;
        internal bool Down, Native, External;
    }
    internal sealed class Adjacency
    {
        internal TopologyDevice Peer = null!;
        internal string Local = "", Remote = "", Level = "L1", PeerSystem = "";
        internal uint NextHop;
    }
    private sealed class RouterInfo
    {
        internal string Area = "", SystemId = "";
        internal bool Level1, Level2;
    }
    private sealed class Edge
    {
        internal TopologyDevice Peer = null!;
        internal string Local = "", Remote = "";
        internal uint NextHop;
        internal int Cost;
    }
    private sealed class Path
    {
        internal int Cost;
        internal uint NextHop;
        internal string Port = "";
    }

    private sealed class Observations
    {
        internal Dictionary<string,Adjacency> Neighbors=new();
        internal Dictionary<string,bool> Attached=new();
        internal Dictionary<string,bool> AuthenticationBlocked=new();
        internal Dictionary<string,(string Device,string Prefix)> Leaks=new();
        internal List<(long Sequence,string Device,string Message)> Logs=new();
        internal long Sequence;
    }
    private static readonly System.Runtime.CompilerServices.ConditionalWeakTable<NetworkTopologyData,Observations> Observed=new();
    internal static long SyslogCursor(NetworkTopologyData topology)=>Observed.GetValue(topology,_=>new()).Sequence;
    internal static void ClearConsoleLogs(NetworkTopologyData topology,TopologyDevice device)
    {
        // A reboot discards this device's pending terminal output, not peer events
        // or the analyzer's topology history.
        Observed.GetValue(topology,_=>new()).Logs.RemoveAll(x=>x.Device==device.Id);
        var ar=Advanced.GetOrCreateValue(topology);foreach(var key in ar.Hellos.Keys.Where(k=>k.StartsWith(device.Id+"|",StringComparison.Ordinal)||k.Contains("|"+device.Id+"|",StringComparison.Ordinal)).ToArray())ar.Hellos.Remove(key);
    }
    internal static void Observe(NetworkTopologyData topology)
    {
        if(PacketEnabled(topology)){PacketTick(topology);return;}
        var state=Observed.GetValue(topology,_=>new());
        ObserveAdvanced(topology);
        ObserveLan(topology);
        ObserveEqualCost(topology);
        ObserveInterlevelPolicies(topology);
        var current=new Dictionary<string,Adjacency>();
        foreach(var device in topology.Devices)
        foreach(var neighbor in Neighbors(device,topology))
            current[device.Id+"|"+neighbor.Peer.Id+"|"+neighbor.Local+"|"+neighbor.Level]=neighbor;
        foreach(var key in state.Neighbors.Keys.Union(current.Keys).ToArray())
        {
            bool up=current.ContainsKey(key);
            if(up==state.Neighbors.ContainsKey(key))continue;
            var adjacency=up?current[key]:state.Neighbors[key];
            var source=topology.Devices.FirstOrDefault(d=>key.StartsWith(d.Id+"|",StringComparison.Ordinal));
            if(source==null)continue;
            string reason=up?"new adjacency":"link or adjacency eligibility changed";
            string helloKey=source.Id+"|"+adjacency.Local+"|"+adjacency.Peer.Id+"|"+adjacency.Remote+"|"+adjacency.Level;
            if(!up&&Advanced.GetOrCreateValue(topology).Hellos.TryGetValue(helloKey,out var expiredHello)&&expiredHello.Expired)reason="Hello hold time expired";
            if(!up && source.PoweredOn && !source.Cli.IsBooting && source.Cli.RoutingFeatures.Isis.Enabled &&
                adjacency.Peer.PoweredOn && !adjacency.Peer.Cli.IsBooting && adjacency.Peer.Cli.RoutingFeatures.Isis.Enabled &&
                !TopologyIsisAuthentication.Matches(source,adjacency.Local,adjacency.Peer,adjacency.Remote,adjacency.Level))
                reason="Hello authentication failed";
            string detail=$"adjacency {adjacency.Peer.DisplayHostname} on {adjacency.Local} {adjacency.Level} {(up?"UP":"DOWN")}; {reason}; simulated SPF recalculation";
            ProtocolEventJournal.Record(topology,source,"IS-IS",detail);
            if(source.PoweredOn && !source.Cli.IsBooting && source.Cli.RoutingFeatures.Isis.LogAdjacency)
            {
                string stamp=DateTime.Now.ToString("MMM d HH:mm:ss.fff",System.Globalization.CultureInfo.InvariantCulture);
                TopologySyslog.Emit(topology,source,$"%CLNS-5-ADJCHANGE: ISIS: Adjacency to {adjacency.Peer.DisplayHostname} ({adjacency.Local}) {(up?"Up":"Down")}, {reason} (simulated)");
                state.Logs.Add((++state.Sequence,source.Id,$"*{stamp}: %CLNS-5-ADJCHANGE: ISIS: Adjacency to {adjacency.Peer.DisplayHostname} ({adjacency.Local}) {(up?"Up":"Down")}, {reason} (simulated)"));
            }
        }
        state.Neighbors=current;
        var authCurrent=new Dictionary<string,bool>();
        foreach(var device in topology.Devices)
        foreach(string level in new[]{"L1","L2"})
        foreach(var edge in Edges(device,topology,level,false))
        foreach(bool lsp in new[]{false,true})
        {
            string key=device.Id+"|"+edge.Local+"|"+edge.Peer.Id+"|"+edge.Remote+"|"+level+"|"+lsp;
            bool blocked=!TopologyIsisAuthentication.Matches(device,edge.Local,edge.Peer,edge.Remote,level,lsp);
            authCurrent[key]=blocked;
            bool previous=state.AuthenticationBlocked.GetValueOrDefault(key);
            if(previous!=blocked)
                ProtocolEventJournal.Record(topology,device,"IS-IS",$"{(lsp?"LSP":"Hello")} authentication {(blocked?"BLOCKED":"RESTORED")} with {edge.Peer.DisplayHostname} on {edge.Local} {level}; simulated eligibility, no wire digest");
        }
        state.AuthenticationBlocked=authCurrent;
        foreach(var device in topology.Devices)
        {
            bool attached=IsAttached(device,topology);
            if(state.Attached.TryGetValue(device.Id,out bool previous) ? previous!=attached : attached)
                ProtocolEventJournal.Record(topology,device,"IS-IS",$"attached bit {(attached?"SET":"CLEARED")}; simulated inter-area reachability recalculation");
            state.Attached[device.Id]=attached;
        }
        var leaks=new Dictionary<string,(string Device,string Prefix)>();
        foreach(var device in topology.Devices)
        foreach(var route in Learned(device,topology).Where(r=>r.Level=="ia").GroupBy(r=>(r.Network,r.Mask)).Select(g=>g.OrderBy(r=>r.Metric).First()))
        {
            string prefix=TopologyStaticRouting.Format(route.Network)+"/"+System.Numerics.BitOperations.PopCount(route.Mask);
            leaks[device.Id+"|"+prefix+"|"+route.NextHop+"|"+route.Metric]=(device.Id,prefix);
        }
        foreach(var key in state.Leaks.Keys.Union(leaks.Keys))
        {
            bool added=leaks.ContainsKey(key);if(added==state.Leaks.ContainsKey(key))continue;
            var entry=added?leaks[key]:state.Leaks[key];var device=topology.Devices.FirstOrDefault(d=>d.Id==entry.Device);
            if(device!=null)ProtocolEventJournal.Record(topology,device,"IS-IS",$"L2-to-L1 leaked route {entry.Prefix} {(added?"ADDED":"WITHDRAWN")}; down-bit set; simulated advertisement");
        }
        state.Leaks=leaks;
        if(state.Logs.Count>2000)state.Logs.RemoveRange(0,state.Logs.Count-2000);
    }
    internal static string Drain(NetworkTopologyData topology,TopologyDevice device,ref long cursor)
    {
        var state=Observed.GetValue(topology,_=>new());
        if(!device.PoweredOn || device.Cli.IsBooting){cursor=state.Sequence;return "";}
        long previous=cursor;
        string result=string.Join("\n",state.Logs.Where(x=>x.Sequence>previous && x.Device==device.Id).Select(x=>x.Message));
        cursor=state.Sequence;return result;
    }
    internal static void ObserveHellos(TopologyDevice source,NetworkTopologyData topology)
    {
        if(PacketEnabled(topology)){PacketTick(topology);return;}
        foreach(var n in Neighbors(source,topology))
            SimulatedSpanJournal.Observe(topology,source,n.Local,n.Peer,n.Remote,"IS-IS",
                source.Cli.Running[n.Local].Address,n.Peer.Cli.Running[n.Remote].Address,
                $"synthetic {n.Level} {(source.Cli.Running[n.Local].IsisPointToPoint?"point-to-point":"LAN")} IIH observation; Hello authentication {(TopologyIsisAuthentication.Settings(source,n.Local,n.Level,false).Chain.Length>0?"eligible":"not configured")}; not a wire PDU or digest");
        foreach(var view in LanViews(source,topology).Where(v=>v.Dis.Device==source))
        foreach(var member in view.Members.Where(m=>m.Device!=source))
            SimulatedSpanJournal.Observe(topology,source,view.Port,member.Device,member.Port,"IS-IS",
                source.Cli.Running[view.Port].Address,member.Device.Cli.Running[member.Port].Address,
                $"synthetic {view.Level} DIS CSNP summary observation; pseudonode {view.Pseudonode}; not a wire PDU, sequence database, or synchronization exchange");
    }

    internal static bool ValidNet(string value, out string area, out string systemId)
    {
        area = systemId = "";
        string hex = new(value.Where(c => c != '.').ToArray());
        if (hex.Length < 16 || hex.Length > 40 || hex.Length % 2 != 0 ||
            hex.Any(c => !Uri.IsHexDigit(c))) return false;
        int areaLength = hex.Length - 14; // six-byte system ID plus one-byte NSEL
        if (areaLength < 2 || areaLength > 26 || !hex.EndsWith("00", StringComparison.Ordinal)) return false;
        area = hex[..areaLength].ToUpperInvariant();
        systemId = hex.Substring(areaLength, 12).ToUpperInvariant();
        return true;
    }

    private static bool Info(TopologyDevice device, out RouterInfo info, TopologyIsisSettings? process=null)
    {
        info = new();
        var settings = process ?? device.Cli?.RoutingFeatures?.Isis;
        if (device.Kind is not ("Router" or "Layer3Switch") || !device.PoweredOn ||
            device.Cli == null || device.Cli.IsBooting || settings?.Enabled != true ||
            !ValidNet(settings.Net, out string area, out string systemId)) return false;
        info = new RouterInfo { Area = area, SystemId = systemId,
            Level1 = settings.Level is "level-1" or "level-1-2",
            Level2 = settings.Level is "level-2-only" or "level-1-2" };
        return true;
    }
    private static bool PortUp(TopologyDevice d, string port, NetworkTopologyData topology, out TopologyCliInterface cfg)
    {
        cfg = null!;
        if (d.Cli == null || d.Cli.IsBooting || !d.Cli.Running.TryGetValue(port, out cfg!) || !cfg.AdminUp) return false;
        if ((d.Kind == "Switch" || d.Kind == "Layer3Switch") && port.StartsWith("Vlan", StringComparison.OrdinalIgnoreCase) &&
            int.TryParse(port[4..], out _)) return TopologyVlans.SviUp(topology, d, port);
        return port.StartsWith("Loopback", StringComparison.OrdinalIgnoreCase) ||
            TopologyLinkRuntime.IsOperational(topology, d, port);
    }
    private static (bool L1, bool L2) PortLevels(TopologyDevice d, TopologyCliInterface cfg)
    {
        var settings = d.Cli.RoutingFeatures.FindIsisProcess(cfg.IsisProcessTag) ?? d.Cli.RoutingFeatures.Isis;
        string level = string.IsNullOrWhiteSpace(cfg.IsisCircuitType) ? settings.Level : cfg.IsisCircuitType;
        return (level is "level-1" or "level-1-2", level is "level-2-only" or "level-1-2");
    }
    private static IEnumerable<Edge> Edges(TopologyDevice router, NetworkTopologyData topology, string level,bool authenticate=true)
    {
        if (!Info(router, out var localInfo)) yield break;
        foreach (var local in router.Cli.Running)
        {
            if (!local.Value.IsisEnabled || local.Value.Vrf.Length!=0 || !router.Cli.RoutingFeatures.BoundIsisTag(local.Value.IsisProcessTag).Equals(router.Cli.RoutingFeatures.Isis.Tag,StringComparison.OrdinalIgnoreCase) || !PortUp(router, local.Key, topology, out var localCfg) ||
                !TopologyStaticRouting.ParseIp(localCfg.Address, out _)) continue;
            var localLevels = PortLevels(router, localCfg);
            if (level == "L1" && (!localInfo.Level1 || !localLevels.L1)) continue;
            if (level == "L2" && (!localInfo.Level2 || !localLevels.L2)) continue;
            foreach (var endpoint in TopologyOspfBroadcast.Layer2Peers(router, local.Key, topology))
            {
                var peer = endpoint.Device;
                if (!Info(peer, out var peerInfo) || peerInfo.SystemId == localInfo.SystemId ||
                    !peer.Cli.Running.TryGetValue(endpoint.Port, out var remoteCfg) ||
                    !remoteCfg.IsisEnabled || remoteCfg.Vrf.Length!=0 || !peer.Cli.RoutingFeatures.BoundIsisTag(remoteCfg.IsisProcessTag).Equals(peer.Cli.RoutingFeatures.Isis.Tag,StringComparison.OrdinalIgnoreCase) || !PortUp(peer, endpoint.Port, topology, out _) ||
                    !TopologyStaticRouting.ParseIp(remoteCfg.Address, out uint nextHop) || nextHop == 0) continue;
                if(localCfg.IsisPointToPoint != remoteCfg.IsisPointToPoint) continue;
                var remoteLevels = PortLevels(peer, remoteCfg);
                if (level == "L1" && (!peerInfo.Level1 || !remoteLevels.L1 || localInfo.Area != peerInfo.Area)) continue;
                if (level == "L2" && (!peerInfo.Level2 || !remoteLevels.L2)) continue;
                if(authenticate&&!TopologyIsisAuthentication.Matches(router,local.Key,peer,endpoint.Port,level))continue;
                if(authenticate&&!HelloEligible(router,local.Key,peer,endpoint.Port,level,topology))continue;
                if (!TopologyStaticRouting.ParseIp(localCfg.Address, out uint localIp) || localIp == nextHop ||
                    !TopologyStaticRouting.ParseMask(localCfg.Mask, out uint localMask) ||
                    !TopologyStaticRouting.ParseMask(remoteCfg.Mask, out uint remoteMask) || localMask != remoteMask ||
                    (localIp & localMask) != (nextHop & remoteMask)) continue;
                int defaultMetric = router.ComponentModel == "CiscoNexus" ? 40 : 10;
                int cost = InterfaceMetric(router,local.Key,level);
                yield return new Edge { Peer = peer, Local = local.Key, Remote = endpoint.Port, NextHop = nextHop, Cost = cost };
            }
        }
    }

    internal static List<Adjacency> Neighbors(TopologyDevice source, NetworkTopologyData topology)
    {
        if(PacketEnabled(topology))return PacketNeighbors(source,topology);
        var result = new List<Adjacency>();
        foreach (string level in new[] { "L1", "L2" })
            foreach (var edge in Edges(source, topology, level))
                result.Add(new Adjacency { Peer = edge.Peer, Local = edge.Local, Remote = edge.Remote,
                    NextHop = edge.NextHop, Level = level });
        return result.GroupBy(x => x.Peer.Id + "|" + x.Local + "|" + x.Remote + "|" + x.Level,
            StringComparer.OrdinalIgnoreCase).Select(x => x.First()).ToList();
    }

    // Keep each distinct first hop independently, including parallel links and
    // alternatives that merge before the advertising router. Never revisit source.
    private static Dictionary<string, List<Path>> EqualPaths(TopologyDevice source, NetworkTopologyData topology, string level)
    {
        var result=new Dictionary<string,List<Path>>(StringComparer.OrdinalIgnoreCase){[source.Id]=new(){new Path()}};
        bool Eligible(TopologyDevice d,Edge e)=>e.Cost<16777215&&TopologyIsisAuthentication.Matches(d,e.Local,e.Peer,e.Remote,level,true);
        foreach(var first in Edges(source,topology,level).Where(e=>Eligible(source,e)))
        {
            var costs=new Dictionary<string,int>(StringComparer.OrdinalIgnoreCase){[first.Peer.Id]=first.Cost};
            var pending=new HashSet<string>(topology.Devices.Where(d=>d.Id!=source.Id).Select(d=>d.Id),StringComparer.OrdinalIgnoreCase);
            while(pending.Count>0)
            {
                var id=pending.Where(costs.ContainsKey).OrderBy(x=>costs[x]).ThenBy(x=>x,StringComparer.Ordinal).FirstOrDefault();
                if(id==null)break;pending.Remove(id);
                var current=topology.Devices.First(d=>d.Id==id);
                if(current.Cli.RoutingFeatures.Isis.Overload)continue;
                foreach(var edge in Edges(current,topology,level).Where(e=>pending.Contains(e.Peer.Id)&&Eligible(current,e)))
                {
                    long cost=(long)costs[id]+edge.Cost;
                    if(cost<=int.MaxValue&&(!costs.TryGetValue(edge.Peer.Id,out int old)||cost<old))costs[edge.Peer.Id]=(int)cost;
                }
            }
            foreach(var pair in costs)
            {
                var path=new Path{Cost=pair.Value,NextHop=first.NextHop,Port=first.Local};
                if(!result.TryGetValue(pair.Key,out var paths)||pair.Value<paths[0].Cost)result[pair.Key]=new(){path};
                else if(pair.Value==paths[0].Cost&&!paths.Any(p=>p.NextHop==path.NextHop&&p.Port==path.Port))paths.Add(path);
            }
        }
        foreach(var paths in result.Values)paths.Sort((a,b)=>a.NextHop!=b.NextHop?a.NextHop.CompareTo(b.NextHop):StringComparer.Ordinal.Compare(a.Port,b.Port));
        return result;
    }
    private static Dictionary<string,Path> ShortestPaths(TopologyDevice source,NetworkTopologyData topology,string level)=>
        EqualPaths(source,topology,level).ToDictionary(p=>p.Key,p=>p.Value[0],StringComparer.OrdinalIgnoreCase);
    internal static int MaximumPaths(TopologyDevice device)=>device.Cli.RoutingFeatures.Isis.MaximumPaths??(device.ComponentModel=="CiscoNexus"?8:4);

    // ATT reflects reachable foreign-area systems in this router's L2 component.
    // A same-area L2 adjacency by itself does not establish attachment.
    internal static bool IsAttached(TopologyDevice source,NetworkTopologyData topology)
    {
        if(!Info(source,out var info)||!info.Level1||!info.Level2)return false;
        var reachable=ShortestPaths(source,topology,"L2");
        return topology.Devices.Any(d=>reachable.ContainsKey(d.Id)&&Info(d,out var peer)&&peer.Area!=info.Area);
    }

    private static IEnumerable<(uint Network,uint Mask,int Metric)> Prefixes(TopologyDevice origin,NetworkTopologyData topology,string level,string? processTag=null,string vrf="")
    {
        foreach(var item in origin.Cli.Running)
        {
            if(!item.Value.IsisEnabled||!item.Value.Vrf.Equals(vrf,StringComparison.OrdinalIgnoreCase)||!origin.Cli.RoutingFeatures.BoundIsisTag(item.Value.IsisProcessTag).Equals(processTag??origin.Cli.RoutingFeatures.Isis.Tag,StringComparison.OrdinalIgnoreCase)||!PortUp(origin,item.Key,topology,out var cfg)||
                !TopologyStaticRouting.ParseIp(cfg.Address,out uint ip)||!TopologyStaticRouting.ParseMask(cfg.Mask,out uint mask))continue;
            var allowed=PortLevels(origin,cfg);
            if(level=="L1"?!allowed.L1:!allowed.L2)continue;
            int metric=InterfaceMetric(origin,item.Key,level,true);
            yield return (ip&mask,mask,metric);
        }
    }

    internal static IEnumerable<LearnedRoute> NativeRedistributionSources(TopologyDevice source,NetworkTopologyData topology,string tag, bool includeBgp=true, bool includeRip=true)
    {
        var features=source.Cli.RoutingFeatures;
        var comparison=source.ComponentModel=="CiscoNexus"?StringComparison.Ordinal:StringComparison.OrdinalIgnoreCase;
        var process=features.IsisProcesses().FirstOrDefault(p=>p.Vrf.Length==0&&p.Tag.Equals(tag,comparison));
        if(process==null)yield break;

        var routes=PacketEnabled(topology)?PacketRoutes(source,topology,"",process):
            process==features.Isis?LearnedCandidates(source,topology,includeBgp,includeRip):Enumerable.Empty<LearnedRoute>();
        foreach(var group in routes.Where(r=>r.Mask!=0).GroupBy(r=>(r.Network,r.Mask)))
        {
            var best=group.OrderBy(PacketPreference).ThenBy(r=>r.Metric).First();
            if(best.Native&&!TopologyRedistribution.ConnectedOrStaticWins(source,topology,best.Network,best.Mask,115))
                yield return best;
        }
    }

    internal static IEnumerable<LearnedRoute> Learned(TopologyDevice source, NetworkTopologyData topology,string vrf="")=>
        PacketEnabled(topology)?PacketRoutes(source,topology,vrf):vrf.Length>0?Array.Empty<LearnedRoute>():LearnedCandidates(source,topology).Concat(LeakedCandidates(source,topology)).Concat(SummaryDiscards(source,topology)).GroupBy(r=>(r.Network,r.Mask,r.NextHop,r.Port,r.Metric,r.Level)).Select(g=>g.First());

    internal static TopologyRedistribution.Decision InterlevelPolicy(TopologyDevice border,string policy,uint network,uint mask)
    {
        // Prefix selection and absolute metric rewrite only. Other requested
        // actions remain fail closed, including unsupported matches in a map.
        if(policy.Length>0&&border.Cli.RouteMaps.Where(m=>m.Name.Equals(policy,StringComparison.OrdinalIgnoreCase)).Any(m=>
            m.MatchTags.Count>0||m.MatchCommunityList.Length>0||m.SetTag!=null||m.SetMetricType!=null||m.SetEigrpMetric!=null||
            m.SetLocalPreference!=null||m.SetWeight!=null||m.PrependAs.Count>0||m.SetCommunities!=null))return new(false);
        var decision=TopologyRedistribution.Evaluate(border.Cli,policy,network,System.Numerics.BitOperations.PopCount(mask));
        int max=border.Cli.RoutingFeatures.Isis.WideMetrics?16777214:63;
        return decision.Metric is int metric&&(metric<1||metric>max)?new(false):decision;
    }

    private sealed class PolicyObservations { internal Dictionary<string,(TopologyDevice Device,string Description)> Decisions=new(); }
    private static readonly System.Runtime.CompilerServices.ConditionalWeakTable<NetworkTopologyData,PolicyObservations> PolicyHistory=new();
    private static void ObserveInterlevelPolicies(NetworkTopologyData topology)
    {
        var history=PolicyHistory.GetValue(topology,_=>new());
        var current=new Dictionary<string,(TopologyDevice Device,string Description)>();
        foreach(var border in topology.Devices)
        {
            if(!Info(border,out var info)||!info.Level1||!info.Level2)continue;
            var settings=border.Cli.RoutingFeatures.Isis;
            foreach(bool upward in new[]{true,false})
            {
                string map=upward?settings.UpRouteMap:settings.LeakRouteMap;
                if(upward?border.ComponentModel=="CiscoNexus"?!settings.NxosL1ToL2:!settings.UpPolicyConfigured:!settings.LeakL2ToL1)continue;
                var inputs=upward?LearnedCandidates(border,topology).Where(r=>r.Level=="L1"):
                    LearnedCandidates(border,topology).Where(r=>r.Level=="L2"&&r.Mask!=0);
                foreach(var group in inputs.GroupBy(r=>(r.Network,r.Mask)))
                {
                    var route=group.OrderBy(r=>r.Metric).First();var decision=InterlevelPolicy(border,map,route.Network,route.Mask);
                    string direction=upward?"L1-to-L2":"L2-to-L1";
                    string prefix=TopologyStaticRouting.Format(route.Network)+"/"+System.Numerics.BitOperations.PopCount(route.Mask);
                    string description=$"interlevel policy {direction} {prefix}: {(decision.Permit?"PERMIT":"DENY")}; map {(map.Length==0?"all":map)}; "+
                        (decision.Permit?$"advertised metric {decision.Metric??route.Metric}":"denied, missing or unsupported policy")+"; simulated";
                    string key=border.Id+"|"+direction+"|"+prefix;current[key]=(border,description);
                    if(!history.Decisions.TryGetValue(key,out var old)||old.Description!=description)ProtocolEventJournal.Record(topology,border,"IS-IS",description);
                }
            }
        }
        foreach(var old in history.Decisions.Where(p=>!current.ContainsKey(p.Key)))ProtocolEventJournal.Record(topology,old.Value.Device,"IS-IS","interlevel policy observation WITHDRAWN: "+old.Value.Description);
        history.Decisions=current;
    }

    private static IEnumerable<LearnedRoute> LeakedCandidates(TopologyDevice source,NetworkTopologyData topology)
    {
        if(!Info(source,out var info)||!info.Level1||info.Level2)yield break;
        var local=LearnedCandidates(source,topology).Where(r=>r.Level=="L1").Select(r=>(r.Network,r.Mask)).Concat(Prefixes(source,topology,"L1").Select(p=>(p.Network,p.Mask))).ToHashSet();
        var paths=EqualPaths(source,topology,"L1");
        foreach(var border in topology.Devices)
        {
            if(border.Id==source.Id||!paths.TryGetValue(border.Id,out var borderPaths)||!Info(border,out var bi)||!bi.Level1||!bi.Level2||!border.Cli.RoutingFeatures.Isis.LeakL2ToL1)continue;
            if(border.Cli.RoutingFeatures.Isis.Overload)continue;
            foreach(var path in borderPaths)
            foreach(var r in Summarize(border,DownAdvertisements(border,topology),"L1"))
            {
                if(local.Contains((r.Network,r.Mask)))continue;
                long metric=(long)path.Cost+r.Metric;if(metric>int.MaxValue)continue;
                yield return new LearnedRoute{Network=r.Network,Mask=r.Mask,NextHop=path.NextHop,Port=path.Port,Metric=(int)metric,Level="ia"};
            }
        }
    }

    private static IEnumerable<LearnedRoute> LearnedCandidates(TopologyDevice source, NetworkTopologyData topology, bool includeBgp=true, bool includeRip=true)
    {
        if (!Info(source, out var sourceInfo)) yield break;
        foreach (string level in new[] { "L1", "L2" })
        {
            bool sourceLevel = level == "L1" ? sourceInfo.Level1 : sourceInfo.Level2;
            if (!sourceLevel) continue;
            var paths = EqualPaths(source, topology, level);
            foreach (var origin in topology.Devices)
            {
                if (!paths.TryGetValue(origin.Id, out var originPaths) || origin.Id == source.Id || !Info(origin, out var originInfo)) continue;
                if (level == "L1" && originInfo.Area != sourceInfo.Area) continue;
                foreach(var path in originPaths)
                foreach (var prefix in Prefixes(origin,topology,level))
                    if((long)path.Cost+prefix.Metric<=int.MaxValue)
                    yield return new LearnedRoute { Network = prefix.Network, Mask = prefix.Mask,
                        NextHop = path.NextHop, Port = path.Port, Metric = path.Cost+prefix.Metric, Level = level, Native = true };
                foreach(var path in originPaths)
                foreach(var prefix in Imported(origin,topology,level,includeBgp:includeBgp,includeRip:includeRip))
                    if((long)path.Cost+prefix.Metric<=int.MaxValue)
                    yield return new LearnedRoute{Network=prefix.Network,Mask=prefix.Mask,NextHop=path.NextHop,Port=path.Port,Metric=path.Cost+prefix.Metric,Level=level,External=true};
            }
            if(level=="L1"&&!sourceInfo.Level2)
                foreach(var border in topology.Devices.Where(d=>d.Id!=source.Id&&paths.ContainsKey(d.Id)&&!d.Cli.RoutingFeatures.Isis.Overload&&IsAttached(d,topology)))
                {
                    foreach(var path in paths[border.Id])
                    yield return new LearnedRoute {Network=0,Mask=0,NextHop=path.NextHop,Port=path.Port,Metric=path.Cost,Level="L1"};
                }
            if(level!="L2")continue;
            // Only native L1 advertisements feed this export. Down-bit routes never return upward.
            foreach(var border in topology.Devices)
            {
                if(!paths.TryGetValue(border.Id,out var borderPaths)||!Info(border,out var bi)||!bi.Level1||!bi.Level2||border.Cli.RoutingFeatures.Isis.Overload)continue;
                foreach(var p in Summarize(border,UpAdvertisements(border,topology),"L2"))
                foreach(var path in borderPaths)
                {
                    if(border.Id==source.Id)continue; // local L1 route already wins
                    long metric=(long)path.Cost+p.Metric;if(metric>int.MaxValue)continue;
                    yield return new(){Network=p.Network,Mask=p.Mask,NextHop=path.NextHop,Port=path.Port,Metric=(int)metric,Level="L2"};
                }
            }
        }
    }

    internal static string ShowNeighbors(TopologyDevice source, NetworkTopologyData topology)
    {
        if (source.Cli?.RoutingFeatures.Isis.Enabled != true) return "IS-IS is not configured.";
        var neighbors = TopologyIsisWire.DisplayNeighbors(topology, source)
            .Concat(Neighbors(source, topology).Select(n =>
            {
                ValidNet(n.Peer.Cli.RoutingFeatures.Isis.Net, out _, out string id);
                if(n.PeerSystem.Length>0)id=n.PeerSystem;
                return (Id: id, n.Level, Port: n.Local, Address: n.NextHop, State: "UP");
            }))
            .DistinctBy(n => (n.Id, n.Level, n.Port))
            .OrderBy(n => n.Id, StringComparer.Ordinal).ThenBy(n => n.Port, StringComparer.OrdinalIgnoreCase)
            .ThenBy(n => n.Level, StringComparer.Ordinal).ToArray();
        if (neighbors.Length == 0) return "No IS-IS neighbors.";
        return "System Id        Type Interface           IP Address      State\n" + string.Join("\n", neighbors.Select(n =>
            $"{n.Id,-16} {n.Level,-4} {n.Port,-19} {(n.Address == 0 ? "-" : TopologyStaticRouting.Format(n.Address)),-15} {n.State}"));
    }

    internal static string ShowDatabase(TopologyDevice source, NetworkTopologyData topology)
    {
        if (!Info(source, out var local)) return "IS-IS is not configured or NET is invalid.";
        var received = TopologyIsisWire.DisplayDatabase(topology, source).ToArray();
        var lsps = received.Select(row => (row.Level, row.Entry, row.Flags)).ToList();
        bool packetMode = PacketEnabled(topology);
        if (packetMode)
        {
            PacketTick(topology);
            var runtime = PacketStates.GetOrCreateValue(topology);
            double now = runtime.Clock();
            foreach (var node in runtime.Nodes.Values.Where(n => n.Device == source))
                lsps.AddRange(node.Db.Values.Select(e => (node.LevelName, e.At(now), e.Pdu[26])));
        }

        var actual = lsps.GroupBy(row => (row.Level, row.Entry.Id)).Select(group => group
            .OrderByDescending(row => row.Entry.Sequence).ThenByDescending(row => row.Entry.Checksum)
            .ThenBy(row => row.Entry.Lifetime != 0).First()).ToDictionary(row => (row.Level, row.Entry.Id));
        var rows = new SortedDictionary<(string Level, string Id), string>();
        foreach (var (level, entry, flags) in actual.Values)
            rows[(level, entry.Id)] = DatabaseRow(entry.Id, level, entry, (flags & 0x10) != 0, (flags & 4) != 0);

        var lines = new List<string> { "IS-IS link-state database", "LSP ID               Level Sequence   Checksum Holdtime ATT OL" };
        if (!packetMode)
        {
            var l1 = local.Level1 ? ShortestPaths(source, topology, "L1").Keys.ToHashSet(StringComparer.OrdinalIgnoreCase) : new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var l2 = local.Level2 ? ShortestPaths(source, topology, "L2").Keys.ToHashSet(StringComparer.OrdinalIgnoreCase) : new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var peer in topology.Devices.Where(d => Info(d, out _)))
            {
                Info(peer, out var info);
                string id = info.SystemId + "0000";
                bool overload = peer.Cli.RoutingFeatures.Isis.Overload;
                if (l1.Contains(peer.Id) || peer.Id == source.Id && info.Level1)
                    rows.TryAdd(("L1", id), DatabaseRow(id, "L1", null, IsAttached(peer, topology), overload));
                if (l2.Contains(peer.Id) || peer.Id == source.Id && info.Level2)
                    rows.TryAdd(("L2", id), DatabaseRow(id, "L2", null, false, overload));
            }
            var liveLans = received.Where(row => row.LanPseudonode).Select(row => (row.Port, row.Level)).ToHashSet();
            foreach (var (level, id) in PseudonodeDatabase(source, topology, l1, l2, liveLans))
                rows.TryAdd((level, id), DatabaseRow(id, level, null, false, false));
        }
        lines.AddRange(rows.Values);
        return string.Join("\n", lines);
    }

    private static string DatabaseRow(string id, string level, IsisLspEntry? entry, bool attached, bool overload) =>
        $"{id[..12]}.{id[12..14]}-{id[14..],-2} {level,-5} {entry?.Sequence.ToString("X8") ?? "-",-10} " +
        $"{entry?.Checksum.ToString("X4") ?? "-",-8} {entry?.Lifetime.ToString() ?? "-",-8} {(attached ? 1 : 0)}   {(overload ? 1 : 0)}";

    internal static string ShowRoutes(TopologyDevice source, NetworkTopologyData topology,string vrf="")
    {
        var routes = TopologyStaticRouting.Routes(source, topology,vrf).Where(r => r.Code == 'i').ToArray();
        return routes.Length == 0 ? "No IS-IS routes in routing table." : string.Join("\n", routes
            .OrderBy(r => r.Network).ThenBy(r => r.IsisLevel, StringComparer.Ordinal)
            .Select(r => $"i {r.IsisLevel,-2} {TopologyStaticRouting.Format(r.Network)}/{System.Numerics.BitOperations.PopCount(r.Mask)} [{r.Distance}/{r.Metric}] via {TopologyStaticRouting.Format(r.NextHop)}, {r.Port}{(r.Wire?" (wire)":"")}"+(r.IsisLevel=="ia"?" (down-bit set; simulated)":"")));
    }
}
