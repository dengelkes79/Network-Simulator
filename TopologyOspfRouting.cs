// CERTEXAM_R64_OSPF_INTERAREA
// CERTEXAM_R54_OSPF_FULL_GATED_SPF
// CERTEXAM_R50_CONSOLE_OSPF_TABLE
// CERTEXAM_R48_OSPF_HELLO_DEAD
// CERTEXAM_R47_OSPF_ECMP_OPEN_ALL
// CERTEXAM_R44_OSPF_COST_SPF
// CERTEXAM_R38_OSPF_ROUTER_ID_ADJ_LOG
// CERTEXAM_R37_OSPF_INTERFACE_COMMAND
using System;
using System.Linq;
using System.Collections.Generic;
namespace CertExamStudio_V2._0
{
    // Installed unicast routes use TopologyOspfLsdb. Legacy graph branches remain
    // for local origination policy eligibility and compatibility observations.
    internal static class TopologyOspfRouting
    {
        internal sealed class LearnedRoute
        {
            internal uint Network, Mask, NextHop;
            internal string Port = "";
            internal int Cost;
        }
        internal static string RouterId(TopologyDevice device)
        {
            if(device.Cli==null) return "0.0.0.0";
            if(!string.IsNullOrWhiteSpace(device.Cli.OspfRouterId))return device.Cli.OspfRouterId;
            uint loop=0,physical=0;
            foreach(var entry in device.Cli.Running)
            {
                if(entry.Value.Vrf.Length > 0 || !TopologyStaticRouting.ParseIp(entry.Value.Address,out uint ip))continue;
                if(entry.Key.StartsWith("Loopback",StringComparison.OrdinalIgnoreCase)) loop=Math.Max(loop,ip);
                else physical=Math.Max(physical,ip);
            }
            return TopologyStaticRouting.Format(loop!=0?loop:physical);
        }
        internal static IEnumerable<string> NeighborIds(TopologyDevice device,NetworkTopologyData topology) =>
            Nearest(device,topology,null).Select(p=>RouterId(p.Peer));
        internal static bool Active(TopologyDevice d, string iface, string address, out int area)
        {
            area=0;
            if(d.Cli?.OspfEnabled!=true ||
               d.Cli.Running.GetValueOrDefault(iface)?.Vrf.Length > 0 ||
               !TopologyStaticRouting.ParseIp(address,out uint ip)) return false;
            if(d.Cli.Running.TryGetValue(iface,out var configured) &&
               configured.OspfProcess.HasValue && configured.OspfArea.HasValue)
            {
                // Explicit interface OSPF binding takes precedence over network statements.
                // A mismatched process must not silently join through the network fallback.
                if(configured.OspfProcess.Value!=d.Cli.OspfProcessId)return false;
                area=configured.OspfArea.Value;return true;
            }
            foreach(var n in d.Cli.OspfNetworks)
            {
                if(!TopologyStaticRouting.ParseIp(n.Network,out uint net) ||
                   !TopologyStaticRouting.ParseIp(n.Wildcard,out uint wild)) continue;
                if((ip & ~wild)!=(net & ~wild))continue;
                area=n.Area;return true;
            }
            return false;
        }
        internal static int Hello(TopologyDevice router,string port) =>
            router.Cli?.Running.TryGetValue(port,out var cfg)==true ? (cfg.OspfHelloInterval ?? (TopologyOspfBroadcast.Type(router,port)=="non-broadcast"?30:10)) : 10;
        internal static int Dead(TopologyDevice router,string port) =>
            router.Cli?.Running.TryGetValue(port,out var cfg)==true ? (cfg.OspfDeadInterval ?? (TopologyOspfBroadcast.Type(router,port)=="non-broadcast"?120:40)) : 40;
        // R54: A physical/Hello-compatible neighbor is not necessarily usable
        // for SPF until both routers have completed simulated adjacency formation.
        // One adjacency per physical endpoint pair and OSPF configuration.
        // A second link to the same router must never inherit the first link's state.
        private static string AdjacencyKey(TopologyDevice a,string local,TopologyDevice b,string remote,int area,NetworkTopologyData topology)
        {
            var lc=a.Cli!.Running[local]; var rc=b.Cli!.Running[remote];
            return string.Join("|",a.Id,local,b.Id,remote,RouterId(a),RouterId(b),area,
                a.Cli.OspfProcessId,b.Cli.OspfProcessId,lc.Address,lc.Mask,rc.Address,rc.Mask,
                Hello(a,local),Dead(a,local),VirtualSignature(a,b,local,area),VirtualSignature(b,a,remote,area),TopologyOspfBroadcast.Role(a,local,topology),TopologyOspfBroadcast.Role(b,remote,topology));
        }
        private static string VirtualSignature(TopologyDevice a,TopologyDevice b,string port,int area)
        {
            if(!IsVirtual(a,port,area))return "";
            var v=a.Cli.RoutingFeatures.OspfExtensions.VirtualLinks.FirstOrDefault(x=>x.Peer==RouterId(b));
            return v==null?"":$"{v.Area}:{v.Hello}:{v.Dead}:{TopologyOspfVirtual.AuthMode(a,v)}:{v.Key}:"+string.Join(",",v.DigestKeys.OrderBy(k=>k.Key).Select(k=>k.Key+"="+k.Value));
        }
        internal static Dictionary<string,(string RouterId,string Local)> Adjacencies(
            TopologyDevice source,NetworkTopologyData topology) =>
            Nearest(source,topology,null).GroupBy(p=>AdjacencyKey(source,p.Local,p.Peer,p.Remote,p.Area,topology),StringComparer.OrdinalIgnoreCase)
                .ToDictionary(g=>g.Key,g=>(RouterId(g.First().Peer),g.First().Local),StringComparer.OrdinalIgnoreCase);
        private static bool FullOnBothEnds(TopologyDevice a,string local,TopologyDevice b,string remote,int area,NetworkTopologyData topology)
        {
            if(!IsVirtual(a,local,area)&&!TopologyOspfBroadcast.FullRequired(a,local,b,remote,topology))
            {
                var dr=TopologyOspfBroadcast.Designated(a,local,topology);
                return dr!=null && FullOnBothEnds(a,local,dr.Device,dr.Port,area,topology) &&
                    FullOnBothEnds(b,remote,dr.Device,dr.Port,area,topology);
            }
            var left=a.Cli?.OspfRuntime;
            var right=b.Cli?.OspfRuntime;
            if(left==null || right==null || !left.Initialized || !right.Initialized) return false;
            const int fullStage=5; // R49: INIT, 2-WAY, EXSTART, EXCHANGE, LOADING, FULL
            return left.FormationStage.TryGetValue(AdjacencyKey(a,local,b,remote,area,topology),out int aStage) && aStage==fullStage &&
                   right.FormationStage.TryGetValue(AdjacencyKey(b,remote,a,local,area,topology),out int bStage) && bStage==fullStage;
        }
        internal static IEnumerable<(TopologyDevice Peer,string Local,string Remote,uint NextHop,int Area)>
            Nearest(TopologyDevice current,NetworkTopologyData topology,int? wantedArea,
                    bool requireFull=false,bool includeVirtual=true)
        {
            foreach(var (local,lc) in current.Cli.Running.ToArray())
            {
                if(local.StartsWith("Loopback",StringComparison.OrdinalIgnoreCase) ||
                   current.Cli.OspfPassiveInterfaces.Contains(local,StringComparer.OrdinalIgnoreCase) ||
                   !Active(current,local,lc.Address,out int area) || (wantedArea.HasValue&&wantedArea.Value!=area)) continue;
                foreach(var endpoint in TopologyOspfBroadcast.Peers(current,local,topology))
                {
                    var peer=endpoint.Device;string remote=endpoint.Port;
                    var rc=peer.Cli.Running[remote];
                    if(!TopologyStaticRouting.ParseIp(rc.Address,out uint rip)) continue;
                    if (((!lc.OspfBfdDisabled && (lc.OspfBfd || current.Cli.RoutingFeatures.OspfBfdAllInterfaces)) ||
                         (!rc.OspfBfdDisabled && (rc.OspfBfd || peer.Cli.RoutingFeatures.OspfBfdAllInterfaces))) && TopologyBfd.Failed(topology, current, local, peer, remote))
                        continue;
                    if(requireFull && !FullOnBothEnds(current,local,peer,remote,area,topology))continue;
                    yield return(peer,local,remote,rip,area);
                }
            }
            if(includeVirtual&&(!wantedArea.HasValue||wantedArea==0))
                foreach(var edge in TopologyOspfVirtual.Eligible(current,topology))
                    if(!requireFull||FullOnBothEnds(current,edge.Local,edge.Peer,edge.Remote,0,topology))
                        yield return(edge.Peer,edge.Local,edge.Remote,edge.Hop,0);
        }
        internal static bool IsVirtual(TopologyDevice d,string port,int area)=>area==0&&d.Cli.Running.TryGetValue(port,out var c)&&Active(d,port,c.Address,out int physical)&&physical!=0;
        internal static int EdgeCost(TopologyDevice d,(TopologyDevice Peer,string Local,string Remote,uint NextHop,int Area) edge,NetworkTopologyData t)=>
            IsVirtual(d,edge.Local,edge.Area)?TopologyOspfVirtual.Eligible(d,t).FirstOrDefault(p=>p.Peer.Id==edge.Peer.Id&&p.Local==edge.Local)?.Cost??65535:Cost(d,edge.Local);

        internal static int TargetStage(TopologyDevice source,NetworkTopologyData topology,string key)
        {
            foreach(var p in Nearest(source,topology,null))
                if(AdjacencyKey(source,p.Local,p.Peer,p.Remote,p.Area,topology)==key)
                    return IsVirtual(source,p.Local,p.Area)||TopologyOspfBroadcast.FullRequired(source,p.Local,p.Peer,p.Remote,topology)?(TopologyOspfDatabase.Synchronized(topology,source,key)?5:3):1;
            return 0;
        }
        internal static string NeighborRole(TopologyDevice source,NetworkTopologyData topology,string key)
        {
            foreach(var p in Nearest(source,topology,null))
                if(AdjacencyKey(source,p.Local,p.Peer,p.Remote,p.Area,topology)==key)return TopologyOspfBroadcast.Role(p.Peer,p.Remote,topology);
            return "-";
        }
        internal static Dictionary<string,string> NeighborInterfaces(TopologyDevice source, NetworkTopologyData topology)
        {
            return Nearest(source, topology, null)
                .GroupBy(p => RouterId(p.Peer), StringComparer.OrdinalIgnoreCase)
                .ToDictionary(g => g.Key, g => g.First().Local, StringComparer.OrdinalIgnoreCase);
        }
        internal static string Neighbors(TopologyDevice source,NetworkTopologyData topology)
        {
            var lines=Nearest(source,topology,null)
                .Select(p=>p.Peer.Name+" ("+RouterId(p.Peer)+") FULL (simulated), via "+p.Local+", area "+p.Area)
                .ToList();
            return lines.Count>0 ? string.Join("\n",lines) : "No OSPF neighbors.";
        }
        // Default interface bandwidth is assumed 1Gbps until hardware profiles expose speed.
        internal static int Cost(TopologyDevice router, string port)
        {
            if(router.Cli?.Running.TryGetValue(port,out var cfg)!=true)return 1;
            if(cfg.OspfCost.HasValue)return cfg.OspfCost.Value;
            int refBw=Math.Max(1,router.Cli.OspfReferenceBandwidthMbps);
            return Math.Max(1,refBw/1000);
        }
        internal static string ShowInterfaces(TopologyDevice source,NetworkTopologyData topology)
        {
            if(source.Cli?.OspfEnabled!=true)return "OSPF not configured.";
            var lines=new List<string>();
            foreach(var item in source.Cli.Running.OrderBy(e=>e.Key))
                if(Active(source,item.Key,item.Value.Address,out int area))
                    lines.Add($"{item.Key} area {area}, Cost: {Cost(source,item.Key)}, Hello: {Hello(source,item.Key)} sec, Dead: {Dead(source,item.Key)} sec, " +
                        $"Network: {TopologyOspfBroadcast.Type(source,item.Key)}, Priority: {TopologyOspfBroadcast.Priority(source,item.Key)}, State: {TopologyOspfBroadcast.Role(source,item.Key,topology)}, " +
                        (item.Value.AdminUp && (item.Key.StartsWith("Loopback",StringComparison.OrdinalIgnoreCase) ||
                        TopologyLinkRuntime.IsOperational(topology,source,item.Key))?"up":"down"));
            return lines.Count==0?"No OSPF interfaces.":string.Join("\n",lines);
        }
        // Educational external LSA model: selected eBGP routes from an OSPF ASBR
        // flood across active, FULL OSPF adjacencies. Does not emulate LSAs on wire.
        internal sealed class ExternalRoute
        {
            internal uint Network,Mask,NextHop;
            internal string Port="";
            internal int Metric,Type,InternalCost;
            internal int LsaType=5,Area=-1;
            internal string ForwardAddress="0.0.0.0",Translator="";
            internal uint Tag;
            internal string AsbrId = "";
            internal bool BgpRedistributed=true;
            internal List<string> RedistributionPath = new();
        }
        internal sealed class AsbrPath
        {
            internal TopologyDevice Router=null!;
            internal int Area,OriginArea,Crossings,Cost;
            internal uint Hop;
            internal string Port="";
        }
        private static HashSet<int> ActiveAreas(TopologyDevice router,NetworkTopologyData topology)
        {
            var areas=new HashSet<int>();
            if(router.Cli==null)return areas;
            foreach(var iface in router.Cli.Running)
                if(iface.Value.AdminUp &&
                   (iface.Key.StartsWith("Loopback",StringComparison.OrdinalIgnoreCase) ||
                    TopologyLinkRuntime.IsOperational(topology,router,iface.Key)) &&
                   Active(router,iface.Key,iface.Value.Address,out int area))areas.Add(area);
            if(TopologyOspfVirtual.Eligible(router,topology).Any())areas.Add(0);
            return areas;
        }
        // Reach ASBRs through an intra-area path or origin -> backbone -> destination.
        // Keep each first hop so equal-cost paths to one ASBR are not collapsed.
        internal static Dictionary<string,List<AsbrPath>> PathsToAsbrs(TopologyDevice source,NetworkTopologyData topology,int? translatingArea=null)
        {
            var sourceHasBackbone=ActiveAreas(source,topology).Contains(0);
            var best=new Dictionary<(string Router,int Area,int Origin,int Crossings,uint Hop,string Port),int>();
            var reached=new Dictionary<string,List<AsbrPath>>(StringComparer.OrdinalIgnoreCase);
            var areas=topology.Devices.ToDictionary(d=>d.Id,d=>ActiveAreas(d,topology),StringComparer.OrdinalIgnoreCase);
            var queue=new PriorityQueue<AsbrPath,int>();
            void Enqueue(AsbrPath path) => queue.Enqueue(path,path.Cost);
            foreach(var edge in Nearest(source,topology,null,requireFull:true))
                Enqueue(new AsbrPath{Router=edge.Peer,Area=edge.Area,OriginArea=edge.Area,
                    Hop=edge.NextHop,Port=edge.Local,Cost=EdgeCost(source,edge,topology)});
            while(queue.TryDequeue(out var path,out _))
            {
                var key=(path.Router.Id,path.Area,path.OriginArea,path.Crossings,path.Hop,path.Port);
                if(best.TryGetValue(key,out int known) && known<=path.Cost)continue;
                best[key]=path.Cost;
                if(!reached.TryGetValue(path.Router.Id,out var paths))
                    reached[path.Router.Id]=paths=new List<AsbrPath>();
                paths.Add(path);
                foreach(var edge in Nearest(path.Router,topology,path.Area,requireFull:true))
                    if(edge.Peer.Id!=source.Id)
                        Enqueue(new AsbrPath{Router=edge.Peer,Area=path.Area,OriginArea=path.OriginArea,
                            Crossings=path.Crossings,Hop=path.Hop,Port=path.Port,
                            Cost=path.Cost+EdgeCost(path.Router,edge,topology)});
                // An ABR uses non-backbone first hops only for intra-area paths.
                if(sourceHasBackbone && path.OriginArea!=0)continue;
                if(path.Area!=0 && path.Crossings>0)continue;
                var attached=areas[path.Router.Id];
                if(!attached.Contains(0) || !attached.Any(a=>a!=0))continue;
                if(path.Router.Cli.RoutingFeatures.OspfAreaTypes.ContainsKey(path.Area)&&path.Area!=translatingArea)continue;
                foreach(var nextArea in path.Area==0 ? attached.Where(a=>a!=0 && a!=path.OriginArea && (!path.Router.Cli.RoutingFeatures.OspfAreaTypes.ContainsKey(a)||a==translatingArea)) : new[]{0})
                    Enqueue(new AsbrPath{Router=path.Router,Area=nextArea,OriginArea=path.OriginArea,
                        Crossings=path.Crossings+1,Hop=path.Hop,Port=path.Port,Cost=path.Cost});
            }
            // RFC1583-compatible cost ordering; a compatibility-mode toggle,
            // nonzero forwarding addresses and virtual links are not modeled.
            foreach(var id in reached.Keys.ToArray())
            {
                int cost=reached[id].Min(p=>p.Cost);
                int area=reached[id].Where(p=>p.Cost==cost).Max(p=>p.OriginArea);
                reached[id]=reached[id].Where(p=>p.Cost==cost && p.OriginArea==area)
                    .GroupBy(p=>(p.Hop,p.Port)).Select(g=>g.First()).ToList();
            }
            return reached;
        }
        internal static IEnumerable<ExternalRoute> External(TopologyDevice target, NetworkTopologyData topology,
            Dictionary<string,Dictionary<string,BgpRoutingR82.Route>>? bgpTables = null, bool database = false)
        {
            if(target.Cli?.OspfEnabled!=true || TopologyOspfAreaPolicy.StubOnly(target,topology))yield break;
            if(!TopologyOspfLsdb.Building){foreach(var route in TopologyOspfLsdb.External(target,topology,database))yield return route;yield break;}
            var candidates=TopologyOspfAreaPolicy.OriginatedDefaults(target,topology,database).Concat(TopologyOspfNssa.Defaults(target,topology,database)).Concat(TopologyIgpRedistribution.Ospf(target,topology,database)).ToList();
            var asbrs=topology.Devices.Where(d=>(database || d.Id!=target.Id) && d.Cli?.OspfEnabled==true &&
                d.Cli.BgpEnabled && d.Cli.OspfRedistributeBgp &&
                d.Cli.OspfRedistributeBgpAs==d.Cli.BgpAs).ToList();
            if(asbrs.Count==0 && candidates.Count==0)yield break;
            bgpTables ??= BgpRoutingR82.Tables(topology);
            foreach(var asbr in asbrs)
            {
                var views=TopologyOspfNssa.Views(target,asbr,topology,database).ToArray();
                if(views.Length==0)continue;
                foreach(var route in bgpTables.GetValueOrDefault(asbr.Id, new()).Values.Where(r=>!r.Local&&!r.Ibgp))
                {
                    var parts=route.Prefix.Split('/');
                    if(parts.Length!=2 || !TopologyStaticRouting.ParseIp(parts[0],out uint network) ||
                       !int.TryParse(parts[1],out int length) || length<0 || length>32)continue;
                    uint mask=length==0?0:0xffffffffu << (32-length);
                    if(route.RedistributionPath.Contains(asbr.Id, StringComparer.Ordinal) ||
                        TopologyRedistribution.ConnectedOrStaticWins(asbr,topology,network&mask,mask,20))continue;
                    var decision=TopologyRedistribution.Evaluate(asbr.Cli,asbr.Cli.OspfBgpRouteMap,network&mask,length);
                    if(!decision.Permit)continue;
                    int type=decision.MetricType??asbr.Cli.OspfExternalType;
                    int metric=decision.Metric??asbr.Cli.OspfExternalMetric;
                    var history=route.RedistributionPath.Append(asbr.Id).ToList();
                    foreach(var view in views)
                    foreach(var reach in view.Paths)
                        candidates.Add(new ExternalRoute{Network=network&mask,Mask=mask,
                            LsaType=view.Lsa,Area=view.Area,ForwardAddress=view.Forward,Translator=view.Translator,
                            NextHop=reach.Hop,Port=reach.Port,Type=type,Tag=decision.Tag??0,AsbrId=view.Advertiser,
                            RedistributionPath=history,InternalCost=reach.Cost,Metric=metric+
                                (type==1?reach.Cost:0)});
                }
            }
            if(database)
            {
                foreach(var route in candidates.GroupBy(x=>(x.Network,x.Mask,x.AsbrId,x.LsaType,x.Area)).Select(g=>g.First()))yield return route;
                yield break;
            }
            foreach(var group in candidates.GroupBy(x=>(x.Network,x.Mask)))
            {
                int type=group.Min(x=>x.Type);
                int metric=group.Where(x=>x.Type==type).Min(x=>x.Metric);
                var equal=group.Where(x=>x.Type==type && x.Metric==metric).ToList();
                if(type==2)
                {
                    int internalCost=equal.Min(x=>x.InternalCost);
                    equal=equal.Where(x=>x.InternalCost==internalCost).ToList();
                }
                foreach(var route in equal.GroupBy(x=>(x.NextHop,x.Port)).Select(x=>x.First())
                    .OrderBy(x=>x.NextHop).ThenBy(x=>x.Port,StringComparer.Ordinal).Take(4))
                    yield return route;
            }
        }
        internal static IEnumerable<LearnedRoute> Learned(TopologyDevice source,NetworkTopologyData topology)
        {
            if(source.Cli?.OspfEnabled!=true)yield break;
            if(!TopologyOspfLsdb.Building){foreach(var route in TopologyOspfLsdb.Learned(source,topology))yield return route;yield break;}
            // R47: shortest-path exploration separately for each outgoing first hop.
            // Multiple paths may have identical total cost but different next hops.
            var best=new Dictionary<(string Device,int Area,uint Hop,string Port),int>();
            var pending=new List<(TopologyDevice Device,int Area,uint Hop,string Port,int Distance)>();
            foreach(var edge in Nearest(source,topology,null,requireFull:true))
                pending.Add((edge.Peer,edge.Area,edge.NextHop,edge.Local,EdgeCost(source,edge,topology)));
            while(pending.Count>0)
            {
                var next=pending.OrderBy(p=>p.Distance)
                    .ThenBy(p=>p.Device.Name,StringComparer.Ordinal)
                    .ThenBy(p=>p.Hop).First();
                pending.Remove(next);
                var key=(next.Device.Id,next.Area,next.Hop,next.Port);
                if(best.TryGetValue(key,out int known) && known<=next.Distance)continue;
                best[key]=next.Distance;
                foreach(var edge in Nearest(next.Device,topology,next.Area,requireFull:true))
                {
                    if(edge.Peer.Id==source.Id)continue;
                    int proposed=next.Distance+EdgeCost(next.Device,edge,topology);
                    var successor=(edge.Peer.Id,next.Area,next.Hop,next.Port);
                    if(!best.TryGetValue(successor,out int old) || proposed<old)
                        pending.Add((edge.Peer,next.Area,next.Hop,next.Port,proposed));
                }
            }
            var candidates=new List<LearnedRoute>();
            foreach(var peer in topology.Devices)
            {
                if(peer.Id==source.Id || peer.Cli?.Running==null)continue;
                foreach(var path in best.Where(p=>p.Key.Device==peer.Id))
                {
                    foreach(var iface in peer.Cli.Running)
                    {
                        if(!iface.Value.AdminUp || !Active(peer,iface.Key,iface.Value.Address,out int area) ||
                           area!=path.Key.Area ||
                           !(iface.Key.StartsWith("Loopback",StringComparison.OrdinalIgnoreCase) ||
                             TopologyLinkRuntime.IsOperational(topology,peer,iface.Key)) ||
                           !TopologyStaticRouting.ParseIp(iface.Value.Address,out uint ip) ||
                           !TopologyStaticRouting.ParseMask(iface.Value.Mask,out uint mask))continue;
                        candidates.Add(new LearnedRoute {
                            Network=ip&mask,Mask=mask,NextHop=path.Key.Hop,Port=path.Key.Port,
                            Cost=path.Value+Cost(peer,iface.Key)
                        });
                    }
                }
            }
            // Keep up to four unique first hops at the lowest metric for each prefix.
            foreach(var group in candidates.GroupBy(p=>(p.Network,p.Mask)))
            {
                int minimum=group.Min(p=>p.Cost);
                foreach(var route in group.Where(p=>p.Cost==minimum)
                    .GroupBy(p=>(p.NextHop,p.Port))
                    .Select(g=>g.First())
                    .OrderBy(p=>p.NextHop).ThenBy(p=>p.Port,StringComparer.Ordinal)
                    .Take(4))
                    yield return route;
            }
        }
    }
}

