using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Text;

namespace CertExamStudio_V2._0
{
    // Educational IPv4 BGP model with direct/loopback eBGP and iBGP.
    // Logical hold/keepalive timers; no real TCP sockets or wire protocol FSM.
    public static class BgpRoutingR82
    {
        public sealed class Route
        {
            public string Prefix = "";
            public string NextHop = "";
            public List<int> AsPath = new();
            public string Origin = "i";
            public string SourceId = "";
            public bool Local;
            public bool Aggregate, AtomicAggregate, Suppressed;
            public int AggregatorAs;
            public string AggregatorId="";
            public int Metric;
            public int NeighborAs;
            public List<string> Communities=new();
            public int Weight;
            public int LocalPreference=100;
            public bool Ibgp;
            public string PeerId="";
            public string PeerAddress="";
            public string OriginatorId="";
            public List<string> ClusterList=new();
            public bool NextHopReachable=true;
            public int IgpCost;
            public uint PeerRouterId;
            public bool OspfRedistributed;
            // Internal cycle guard, not an AS_PATH or a wire attribute. Never persisted.
            public List<string> RedistributionPath = new();
        }
        private static bool IpEq(string a,string b) => string.Equals(a,b,StringComparison.OrdinalIgnoreCase);
        private static string Prefix(string ip, string mask)
        {
            if(!IPAddress.TryParse(ip,out var addr) || !IPAddress.TryParse(mask,out var m))return "";
            var ipb=addr.GetAddressBytes(); var mb=m.GetAddressBytes();
            if(ipb.Length!=4 || mb.Length!=4)return "";
            int bits=0; bool zero=false;
            for(int i=0;i<4;i++)for(int bit=7;bit>=0;bit--)
            {
                bool set=(mb[i]&(1<<bit))!=0;
                if(!set)zero=true; else if(zero)return ""; else bits++;
            }
            var b=new byte[4];for(int i=0;i<4;i++)b[i]=(byte)(ipb[i]&mb[i]);
            return new IPAddress(b).ToString()+"/"+bits;
        }
        private static IEnumerable<(TopologyDevice other,string localIp,string remoteIp)> Adjacent(TopologyDevice d,NetworkTopologyData t)
        {
            foreach(var link in t.Links)
            {
                bool f=link.FromId==d.Id;
                if(!f && link.ToId!=d.Id)continue;
                var other=t.Devices.FirstOrDefault(x=>x.Id==(f?link.ToId:link.FromId));
                if(other==null || d.Cli.IsBooting || other.Cli.IsBooting)continue;
                var lp=f?link.FromInterface:link.ToInterface;
                var rp=f?link.ToInterface:link.FromInterface;
                if(!d.Cli.Running.TryGetValue(lp,out var lc) || !other.Cli.Running.TryGetValue(rp,out var rc))continue;
                if(lc.Vrf.Length>0 || rc.Vrf.Length>0 || !TopologyLinkRuntime.IsCableOperational(link,d,lp,other,rp) || lc.Address=="unassigned" || rc.Address=="unassigned")continue;
                var lprefix=Prefix(lc.Address,lc.Mask); var rprefix=Prefix(rc.Address,rc.Mask);
                if(lprefix.Length==0 || lprefix!=rprefix)continue;
                yield return(other,lc.Address,rc.Address);
            }
        }
        public static List<(TopologyDevice peer,string localIp,string remoteIp)> Peers(TopologyDevice d,NetworkTopologyData t)
            =>TopologyBgpTimers.Filter(d,t,Candidates(d,t));
        private static List<(TopologyDevice peer,string localIp,string remoteIp)> Candidates(TopologyDevice d,NetworkTopologyData t)
        {
            var result=new List<(TopologyDevice,string,string)>();
            if(!d.PoweredOn||!d.Cli.BgpEnabled||d.Cli.IsBooting)return result;
            foreach(var configured in d.Cli.BgpPeers)
            {
                var peer=t.Devices.FirstOrDefault(p=>p.Id!=d.Id&&p.PoweredOn&&!p.Cli.IsBooting&&p.Cli.BgpEnabled&&p.Cli.BgpAs==configured.Value&&p.Cli.Running.Any(i=>i.Value.Address==configured.Key&&TopologyBgpUnderlay.Up(p,i.Key,t)));
                if(peer==null)continue;
                var settings=d.Cli.RoutingFeatures.BgpNeighbors.GetValueOrDefault(configured.Key,new());
                string localIp="";
                if(settings.UpdateSource!="")
                {if(TopologyBgpUnderlay.Up(d,settings.UpdateSource,t))localIp=d.Cli.Running[settings.UpdateSource].Address;}
                else
                {
                    var adjacent=Adjacent(d,t).FirstOrDefault(x=>x.other==peer&&x.remoteIp==configured.Key);
                    if(adjacent.other!=null)localIp=adjacent.localIp;
                    else if(TopologyStaticRouting.ParseIp(configured.Key,out uint dest)&&TopologyBgpUnderlay.Resolve(d,t,dest) is var route&&route!=null&&d.Cli.Running.TryGetValue(route.Port,out var cfg))localIp=cfg.Address;
                }
                if(localIp==""||!peer.Cli.BgpPeers.TryGetValue(localIp,out int expected)||expected!=d.Cli.BgpAs)continue;
                var remote=peer.Cli.RoutingFeatures.BgpNeighbors.GetValueOrDefault(localIp,new());
                if(remote.UpdateSource!=""&&(!TopologyBgpUnderlay.Up(peer,remote.UpdateSource,t)||peer.Cli.Running[remote.UpdateSource].Address!=configured.Key))continue;
                bool internalPeer=d.Cli.BgpAs==peer.Cli.BgpAs;
                if(!internalPeer&&(settings.Multihop==1||remote.Multihop==1))
                {
                    if(settings.Multihop==1&&!TopologyOspfBroadcast.Layer2Peers(d,d.Cli.Running.FirstOrDefault(p=>p.Value.Address==localIp).Key??"",t).Any(p=>p.Device==peer&&p.Device.Cli.Running[p.Port].Address==configured.Key))continue;
                    if(remote.Multihop==1&&!TopologyOspfBroadcast.Layer2Peers(peer,peer.Cli.Running.FirstOrDefault(p=>p.Value.Address==configured.Key).Key??"",t).Any(p=>p.Device==d&&p.Device.Cli.Running[p.Port].Address==localIp))continue;
                }
                if (!internalPeer && settings.Multihop == 1 && remote.Multihop == 1 &&
                    (settings.Bfd && !TopologyBfd.Available(t, d, configured.Key) ||
                     remote.Bfd && !TopologyBfd.Available(t, peer, localIp))) continue;
                if(!TopologyBgpUnderlay.Reachable(d,t,configured.Key,internalPeer?255:settings.Multihop)||!TopologyBgpUnderlay.Reachable(peer,t,localIp,internalPeer?255:remote.Multihop))continue;
                bool initiates=string.CompareOrdinal(d.Id,peer.Id)<0;
                if(t.Devices.Any(x=>x.Cli.RoutingFeatures.AccessBindings.Count>0)&&(!TopologyBgpUnderlay.Reachable(d,t,configured.Key,255,"tcp",initiates?49152:179,initiates?179:49152,localIp)||
                   !TopologyBgpUnderlay.Reachable(peer,t,localIp,255,"tcp",initiates?179:49152,initiates?49152:179,configured.Key)))continue;
                result.Add((peer,localIp,configured.Key));
            }
            return result;
        }
        private static List<Route> Originated(TopologyDevice d,NetworkTopologyData topology, Dictionary<string,Dictionary<string,Route>>? tables)
        {
            var result=new List<Route>();
            if(!d.PoweredOn || d.Cli.IsBooting || !d.Cli.BgpEnabled)return result;
            // R84: originate only local connected prefixes and configured static routes.
            // Do not redistribute BGP-learned paths back into BGP.
            var expressions = new HashSet<string>(d.Cli.BgpNetworks,StringComparer.OrdinalIgnoreCase);
            if(d.Cli.BgpRedistributeConnected)
                foreach(var p in d.Cli.Running)
                    if(TopologyBgpUnderlay.Up(d,p.Key,topology) && IPAddress.TryParse(p.Value.Address,out var ip) &&
                       IPAddress.TryParse(p.Value.Mask,out var mask) &&
                       Prefix(ip.ToString(),mask.ToString()) is var prefix && prefix.Contains('/'))
                        expressions.Add(ip+" "+mask);
            if(d.Cli.BgpRedistributeStatic)
                foreach(var sr in d.Cli.StaticRoutes.Where(sr=>sr.Vrf.Length==0&&TopologyIpSla.Active(d,topology,sr.TrackId)))
                    if(IPAddress.TryParse(sr.Network,out var ip) && IPAddress.TryParse(sr.Mask,out var mask))
                        expressions.Add(ip+" "+mask);
            // CERTEXAM_R84C_EIGRP_TO_BGP: only installed EIGRP successor routes.
            // No BGP->EIGRP import and no re-import of BGP paths; this is one-way.
            if(d.Cli.BgpRedistributeEigrpAs>0 && d.Cli.EigrpEnabled &&
               d.Cli.BgpRedistributeEigrpAs==d.Cli.EigrpAs)
                foreach(var e in TopologyEigrpRouting.Learned(d,topology))
                    expressions.Add(TopologyStaticRouting.Format(e.Network)+" "+TopologyStaticRouting.Format(e.Mask));
            // CERTEXAM_R84E_EIGRP_CONNECTED_ORIGINS: EIGRP redistributes eligible
            // local interfaces participating in its AS, as well as learned successors.
            // Match the existing EIGRP classful/wildcard network-statement semantics.
            if(d.Cli.BgpRedistributeEigrpAs>0 && d.Cli.EigrpEnabled &&
               d.Cli.BgpRedistributeEigrpAs==d.Cli.EigrpAs)
                foreach(var iface in d.Cli.Running)
                {
                    if(iface.Value.Vrf.Length>0 || !iface.Value.AdminUp ||
                       !IPAddress.TryParse(iface.Value.Address,out var ifaceIp) ||
                       !IPAddress.TryParse(iface.Value.Mask,out var ifaceMask) ||
                       ifaceIp.AddressFamily!=System.Net.Sockets.AddressFamily.InterNetwork ||
                       ifaceMask.AddressFamily!=System.Net.Sockets.AddressFamily.InterNetwork)
                        continue;
                    if(!iface.Key.StartsWith("Loopback",StringComparison.OrdinalIgnoreCase) &&
                       !TopologyLinkRuntime.IsOperational(topology,d,iface.Key))continue;
                    if(!TopologyStaticRouting.ParseIp(iface.Value.Address,out uint ip))continue;
                    bool matched=false;
                    foreach(var expr in d.Cli.EigrpNetworks)
                    {
                        var words=expr.Split(' ',StringSplitOptions.RemoveEmptyEntries);
                        if(words.Length==0 || !TopologyStaticRouting.ParseIp(words[0],out uint net))continue;
                        if(words.Length==2 && TopologyStaticRouting.ParseIp(words[1],out uint wild))
                            matched=(ip & ~wild)==(net & ~wild);
                        else if(words.Length==1)
                        {
                            uint mask=(net & 0x80000000u)==0 ? 0xFF000000u :
                                (net & 0xC0000000u)==0x80000000u ? 0xFFFF0000u : 0xFFFFFF00u;
                            matched=(ip & mask)==(net & mask);
                        }
                        if(matched)break;
                    }
                    if(matched)expressions.Add(iface.Value.Address+" "+iface.Value.Mask);
                }
            foreach(var expression in expressions)
            {
                var p=expression.Split(' ',StringSplitOptions.RemoveEmptyEntries);
                if(p.Length!=2)continue;
                var expected=Prefix(p[0],p[1]); if(expected.Length==0)continue;
                bool present=d.Cli.Running.Any(p=>TopologyBgpUnderlay.Up(d,p.Key,topology) && Prefix(p.Value.Address,p.Value.Mask)==expected);
                // BGP network requires an exact prefix in the RIB, not necessarily connected.
                present |= d.Cli.StaticRoutes.Any(s=>s.Vrf.Length==0&&TopologyIpSla.Active(d,topology,s.TrackId)&&Prefix(s.Network,s.Mask)==expected &&
                    (s.ExitInterface.Length>0 && d.Cli.Running.TryGetValue(s.ExitInterface,out var iface) && iface.Vrf.Length==0 && iface.AdminUp ||
                     s.NextHop.Length>0 && d.Cli.Running.Values.Any(iface=>iface.Vrf.Length==0 && iface.AdminUp &&
                         IPAddress.TryParse(iface.Address,out var localIp) && IPAddress.TryParse(iface.Mask,out var localMask) &&
                         IPAddress.TryParse(s.NextHop,out var hop) &&
                         localIp.AddressFamily==System.Net.Sockets.AddressFamily.InterNetwork &&
                         localMask.AddressFamily==System.Net.Sockets.AddressFamily.InterNetwork &&
                         hop.AddressFamily==System.Net.Sockets.AddressFamily.InterNetwork &&
                         (BitConverter.ToUInt32(localIp.GetAddressBytes(),0)&BitConverter.ToUInt32(localMask.GetAddressBytes(),0))==
                         (BitConverter.ToUInt32(hop.GetAddressBytes(),0)&BitConverter.ToUInt32(localMask.GetAddressBytes(),0)))));
                // A learned EIGRP route must be a selected successor on this router.
                if(!present && d.Cli.BgpRedistributeEigrpAs>0 && d.Cli.EigrpEnabled &&
                   d.Cli.BgpRedistributeEigrpAs==d.Cli.EigrpAs)
                    present=TopologyEigrpRouting.Learned(d,topology).Any(e=>
                        Prefix(TopologyStaticRouting.Format(e.Network),TopologyStaticRouting.Format(e.Mask))==expected);
                if(present)result.Add(new Route{Prefix=expected,NextHop="0.0.0.0",Local=true,SourceId=d.Id});
            }
            result.AddRange(OspfOrigins(d,topology,tables));
            if (d.Cli.RoutingFeatures.BgpIsisImport is { } import)
                foreach (var route in TopologyIsisRouting.NativeRedistributionSources(d,topology,import.IsisTag,includeBgp:false))
                {
                    int length = System.Numerics.BitOperations.PopCount(route.Mask);
                    var policy = TopologyRedistribution.Evaluate(d.Cli,import.RouteMap,route.Network,length);
                    if (policy.Permit)
                        result.Add(new Route
                        {
                            Prefix = TopologyStaticRouting.Format(route.Network)+"/"+length,
                            NextHop = "0.0.0.0", Local = true, SourceId = d.Id, Origin = "?",
                            Metric = policy.Metric ?? route.Metric,
                            RedistributionPath = new() { TopologyIgpRedistribution.IsisOrigin, d.Id }
                        });
                }
            if (d.Cli.RoutingFeatures.BgpRipImport is { } rip)
                foreach (var route in TopologyRipRouting.Learned(d,topology))
                {
                    if (route.Mask == 0 || route.Origin == "BGP" ||
                        TopologyRedistribution.ConnectedOrStaticWins(d,topology,route.Network,route.Mask,120))continue;
                    int length = System.Numerics.BitOperations.PopCount(route.Mask);
                    var policy = TopologyRedistribution.Evaluate(d.Cli,rip.RouteMap,route.Network,length);
                    if (policy.Permit)
                        result.Add(new Route
                        {
                            Prefix = TopologyStaticRouting.Format(route.Network)+"/"+length,
                            NextHop = "0.0.0.0", Local = true, SourceId = d.Id, Origin = "?",
                            Metric = policy.Metric ?? 0,
                            RedistributionPath = new() { TopologyIgpRedistribution.RipOrigin, d.Id }
                        });
                }
            return result.GroupBy(r=>r.Prefix,StringComparer.OrdinalIgnoreCase).Select(g=>g.First()).ToList();
        }
        private static IEnumerable<Route> OspfOrigins(TopologyDevice d, NetworkTopologyData t, Dictionary<string,Dictionary<string,Route>>? tables)
        {
            var state=d.Cli; var policy=state.BgpOspfPolicy;
            if(state.IsBooting || !state.OspfEnabled || state.BgpRedistributeOspfProcess!=state.OspfProcessId)yield break;
            var candidates=new List<(uint Network,uint Mask,int Type,int Metric,uint Tag,bool Local,List<string> History)>();
            var intra=TopologyOspfRouting.Learned(d,t).ToList();
            var inter=TopologyOspfInterArea.Learned(d,t).ToList();
            if((policy.RouteTypes&1)!=0)
            {
                candidates.AddRange(intra.Select(r=>(r.Network,r.Mask,1,r.Cost,0u,false,new List<string>())));
                candidates.AddRange(inter.Where(r=>!intra.Any(i=>i.Network==r.Network&&i.Mask==r.Mask)).Select(r=>(r.Network,r.Mask,1,r.Cost,0u,false,new List<string>())));
                foreach(var p in state.Running)
                    if(p.Value.Vrf.Length==0 && p.Value.AdminUp && TopologyOspfRouting.Active(d,p.Key,p.Value.Address,out _) &&
                        (p.Key.StartsWith("Loopback",StringComparison.OrdinalIgnoreCase) || TopologyLinkRuntime.IsOperational(t,d,p.Key)) &&
                        TopologyStaticRouting.ParseIp(p.Value.Address,out uint ip) && TopologyStaticRouting.ParseMask(p.Value.Mask,out uint mask))
                        candidates.Add((ip&mask,mask,1,0,0,true,new()));
            }
            if((policy.RouteTypes&6)!=0 && tables!=null)
                foreach(var r in TopologyOspfRouting.External(d,t,tables))
                    if(!intra.Any(i=>i.Network==r.Network&&i.Mask==r.Mask) && !inter.Any(i=>i.Network==r.Network&&i.Mask==r.Mask))
                        candidates.Add((r.Network,r.Mask,r.Type==1?2:4,r.Metric,r.Tag,false,r.RedistributionPath));
            foreach(var r in candidates.GroupBy(r=>(r.Network,r.Mask)).Select(g=>g.OrderBy(r=>r.Type).ThenBy(r=>r.Metric).First()))
            {
                if((policy.RouteTypes&r.Type)==0 || r.History.Contains(d.Id,StringComparer.Ordinal))continue;
                string prefix=TopologyStaticRouting.Format(r.Network)+"/"+System.Numerics.BitOperations.PopCount(r.Mask);
                if(!r.Local && (TopologyRedistribution.ConnectedOrStaticWins(d,t,r.Network,r.Mask,110) ||
                    TopologyEigrpRouting.Learned(d,t).Any(e=>e.Network==r.Network&&e.Mask==r.Mask) ||
                    tables?.GetValueOrDefault(d.Id)?.GetValueOrDefault(prefix) is { Local:false }))continue;
                var decision=TopologyRedistribution.Evaluate(state,policy.RouteMap,r.Network,System.Numerics.BitOperations.PopCount(r.Mask),r.Tag);
                if(!decision.Permit)continue;
                yield return new Route {Prefix=prefix,NextHop="0.0.0.0",Local=true,SourceId=d.Id,Origin="?",
                    Metric=decision.Metric??r.Metric,OspfRedistributed=true,RedistributionPath=r.History.Append(d.Id).ToList()};
            }
        }
        // Recompute from current real origins on each query. No prior query's routes
        // can seed a new computation after a source prefix/session disappears.
        internal static Dictionary<string,Dictionary<string,Route>> Tables(NetworkTopologyData t)=>Tables(t,out _);
        private static Dictionary<string,Dictionary<string,Route>> Tables(NetworkTopologyData t,out Dictionary<string,List<Route>> accepted)
        {
            using var underlaySnapshot=TopologyBgpUnderlay.Snapshot();
            var tables=Propagate(t,null,out accepted);
            if(!t.Devices.Any(d=>d.Cli.BgpEnabled && d.Cli.BgpRedistributeOspfProcess>0 && (d.Cli.BgpOspfPolicy.RouteTypes&6)!=0))return tables;
            string Signature(Dictionary<string,Dictionary<string,Route>> value)=>string.Join(";",value.OrderBy(x=>x.Key).SelectMany(x=>x.Value.OrderBy(r=>r.Key).Select(r=>
                x.Key+"|"+r.Key+"|"+r.Value.SourceId+"|"+r.Value.NextHop+"|"+r.Value.Metric+"|"+string.Join(",",r.Value.AsPath)+"|"+string.Join(",",r.Value.RedistributionPath))));
            string previous=Signature(tables);
            for(int pass=0;pass<t.Devices.Count+1;pass++)
            {
                var next=Propagate(t,tables,out accepted);string signature=Signature(next);
                tables=next;if(signature==previous)break;previous=signature;
            }
            return tables;
        }
        public static Dictionary<string,Route> Best(TopologyDevice target,NetworkTopologyData t)=>
            Tables(t).GetValueOrDefault(target.Id,new(StringComparer.OrdinalIgnoreCase));
        public static IReadOnlyList<Route> Paths(TopologyDevice target,NetworkTopologyData t)
        {Tables(t,out var paths);return paths.GetValueOrDefault(target.Id,new());}
        internal static IEnumerable<Route> Installed(TopologyDevice device, NetworkTopologyData topology)
        {
            int limit = device.Cli.RoutingFeatures.BgpMaximumPaths;
            if (limit <= 1) return Best(device, topology).Values;
            var tables = Tables(topology, out var paths);
            return tables.GetValueOrDefault(device.Id, new()).Values.SelectMany(best =>
            {
                if (best.Local || best.Ibgp) return new[] { best };
                return paths.GetValueOrDefault(device.Id, new()).Where(path =>
                    !path.Local && !path.Ibgp && path.NextHopReachable && path.Prefix == best.Prefix &&
                    path.Weight == best.Weight && path.LocalPreference == best.LocalPreference &&
                    path.Origin == best.Origin && path.Metric == best.Metric && path.IgpCost == best.IgpCost &&
                    path.AsPath.SequenceEqual(best.AsPath))
                    .Prepend(best).DistinctBy(path => path.NextHop).Take(limit).ToArray();
            });
        }

        private static bool Better(Route candidate,Route old)
        {
            if(candidate.Weight!=old.Weight)return candidate.Weight>old.Weight;
            if(candidate.LocalPreference!=old.LocalPreference)return candidate.LocalPreference>old.LocalPreference;
            if(candidate.Local!=old.Local)return candidate.Local;
            if(candidate.AsPath.Count!=old.AsPath.Count)return candidate.AsPath.Count<old.AsPath.Count;
            int OriginRank(string origin)=>origin=="i"?0:origin=="e"?1:2;
            if(OriginRank(candidate.Origin)!=OriginRank(old.Origin))return OriginRank(candidate.Origin)<OriginRank(old.Origin);
            if(candidate.NeighborAs==old.NeighborAs&&candidate.Metric!=old.Metric)return candidate.Metric<old.Metric;
            if(candidate.Ibgp!=old.Ibgp)return !candidate.Ibgp;
            // Stable ordering avoids dependence on device collection traversal.
            if(candidate.IgpCost!=old.IgpCost)return candidate.IgpCost<old.IgpCost;
            TopologyStaticRouting.ParseIp(candidate.OriginatorId,out uint co);TopologyStaticRouting.ParseIp(old.OriginatorId,out uint oo);
            uint cr=co==0?candidate.PeerRouterId:co,orid=oo==0?old.PeerRouterId:oo;
            if(cr!=orid)return cr<orid;
            if(candidate.ClusterList.Count!=old.ClusterList.Count)return candidate.ClusterList.Count<old.ClusterList.Count;
            int peerOrder=string.CompareOrdinal(candidate.PeerId,old.PeerId);
            return peerOrder!=0?peerOrder<0:string.CompareOrdinal(candidate.PeerAddress,old.PeerAddress)<0;
        }
        private static Dictionary<string,Dictionary<string,Route>> Propagate(NetworkTopologyData t,Dictionary<string,Dictionary<string,Route>>? prior,out Dictionary<string,List<Route>> accepted)
        {
            var origins=t.Devices.ToDictionary(d=>d.Id,d=>!d.Cli.IsBooting?Originated(d,t,prior):new List<Route>());
            foreach(var d in t.Devices)foreach(var route in origins[d.Id]){route.Weight=32768;route.LocalPreference=d.Cli.RoutingFeatures.BgpLocalPreference;}
            var peers=t.Devices.ToDictionary(d=>d.Id,d=>Peers(d,t));
            Dictionary<string,Dictionary<string,Route>> Seed()=>t.Devices.ToDictionary(d=>d.Id,d=>origins[d.Id].GroupBy(r=>r.Prefix,StringComparer.OrdinalIgnoreCase).ToDictionary(g=>g.Key,g=>g.First(),StringComparer.OrdinalIgnoreCase));
            var best=Seed();
            accepted=origins.ToDictionary(p=>p.Key,p=>p.Value.ToList());
            string Signature(Dictionary<string,Dictionary<string,Route>> value)=>string.Join(";",value.OrderBy(x=>x.Key).SelectMany(x=>x.Value.OrderBy(p=>p.Key).Select(p=>x.Key+"|"+p.Key+"|"+p.Value.OriginatorId+"|"+string.Join(",",p.Value.ClusterList)+"|"+p.Value.AtomicAggregate+"|"+p.Value.AggregatorAs+"|"+p.Value.AggregatorId+"|"+p.Value.NextHop+"|"+p.Value.PeerId+"|"+p.Value.SourceId+"|"+p.Value.Metric+"|"+p.Value.Ibgp+"|"+string.Join(",",p.Value.RedistributionPath)+"|"+p.Value.LocalPreference+"|"+p.Value.Weight+"|"+p.Value.NeighborAs+"|"+string.Join(",",p.Value.Communities)+"|"+string.Join(",",p.Value.AsPath))));
            for(int iteration=0;iteration<t.Devices.Count*3+1;iteration++)
            {
                var next=Seed();
                foreach(var d in t.Devices)foreach(var aggregate in TopologyBgpAggregation.Create(d,best[d.Id].Values))
                    if(!next[d.Id].TryGetValue(aggregate.Prefix,out var existing)||Better(aggregate,existing))next[d.Id][aggregate.Prefix]=aggregate;
                accepted=next.ToDictionary(p=>p.Key,p=>p.Value.Values.ToList());
                foreach(var current in t.Devices)
                foreach(var route in best[current.Id].Values)
                foreach(var peer in peers[current.Id])
                {
                    if(TopologyBgpAggregation.Suppressed(current,route.Prefix,next[current.Id].Values))continue;
                    bool ibgp=current.Cli.BgpAs==peer.peer.Cli.BgpAs;
                    if(peer.peer.Id==route.PeerId || ibgp&&route.Ibgp&&!TopologyBgpReflector.CanReflect(current,route,peer.remoteIp) || !ibgp&&route.AsPath.Contains(peer.peer.Cli.BgpAs))continue;
                    if(route.Communities.Contains("no-advertise")||!ibgp&&route.Communities.Contains("no-export"))continue;
                    bool reflecting=ibgp&&route.Ibgp;
                    string originator=ibgp?route.OriginatorId:"";
                    var clusters=ibgp?new List<string>(route.ClusterList):new List<string>();
                    if(reflecting){if(originator.Length==0)originator=RouterId(t.Devices.Single(d=>d.Id==route.PeerId));clusters.Insert(0,TopologyBgpReflector.Cluster(current));}
                    if(ibgp&&(originator==RouterId(peer.peer)||clusters.Contains(TopologyBgpReflector.Cluster(peer.peer))))continue;
                    var path=new List<int>(route.AsPath);
                    var sending=current.Cli.RoutingFeatures.BgpNeighbors.GetValueOrDefault(peer.remoteIp,new());
                    var prefixParts=route.Prefix.Split('/');
                    if(!TopologyStaticRouting.ParseIp(prefixParts[0],out uint network)||!int.TryParse(prefixParts[1],out int length))continue;
                    if(!TopologyRedistribution.PrefixPermits(current.Cli,sending.PrefixListOut,network,length))continue;
                    var outbound=TopologyRedistribution.Evaluate(current.Cli,sending.RouteMapOut,network,length,communities:route.Communities);
                    if(!outbound.Permit)continue;
                    if(outbound.Clause!=null)path.InsertRange(0,outbound.Clause.PrependAs);
                    if(!ibgp)path.Insert(0,current.Cli.BgpAs);
                    if(!ibgp&&path.Contains(peer.peer.Cli.BgpAs))continue;
                    var communities=sending.SendCommunity?TopologyBgpPolicy.Communities(route.Communities,outbound.Clause):new List<string>();
                    string hop=!ibgp||route.Local||sending.NextHopSelf&&!reflecting?peer.localIp:route.NextHop;
                    // Unreachable next hops are not eligible for best-path installation.
                    bool reachable=TopologyBgpUnderlay.Reachable(peer.peer,t,hop);
                    var receiving=peer.peer.Cli.RoutingFeatures.BgpNeighbors.GetValueOrDefault(peer.localIp,new());
                    if(!TopologyRedistribution.PrefixPermits(peer.peer.Cli,receiving.PrefixListIn,network,length))continue;
                    var inbound=TopologyRedistribution.Evaluate(peer.peer.Cli,receiving.RouteMapIn,network,length,communities:communities);
                    if(!inbound.Permit)continue;
                    if(inbound.Clause!=null)path.InsertRange(0,inbound.Clause.PrependAs);
                    TopologyStaticRouting.ParseIp(hop,out uint hopAddress);TopologyStaticRouting.ParseIp(RouterId(current),out uint peerRouterId);
                    var candidate=new Route{OriginatorId=originator,ClusterList=clusters,IgpCost=TopologyBgpUnderlay.Resolve(peer.peer,t,hopAddress)?.Metric??int.MaxValue,PeerRouterId=peerRouterId,Prefix=route.Prefix,NextHop=hop,AsPath=path,Origin=route.Origin,SourceId=route.SourceId,Local=false,
                        Metric=inbound.Metric??outbound.Metric??(route.Local||ibgp?route.Metric:0),Weight=inbound.Clause?.SetWeight??receiving.Weight,LocalPreference=inbound.Clause?.SetLocalPreference??(ibgp?(outbound.Clause?.SetLocalPreference??route.LocalPreference):peer.peer.Cli.RoutingFeatures.BgpLocalPreference),
                        NeighborAs=ibgp?route.NeighborAs:current.Cli.BgpAs,Communities=TopologyBgpPolicy.Communities(communities,inbound.Clause),
                        AtomicAggregate=route.AtomicAggregate,AggregatorAs=route.AggregatorAs,AggregatorId=route.AggregatorId,Ibgp=ibgp,PeerId=current.Id,PeerAddress=peer.localIp,NextHopReachable=reachable,OspfRedistributed=route.OspfRedistributed,RedistributionPath=route.RedistributionPath};
                    accepted[peer.peer.Id].Add(candidate);
                    if(reachable&&(!next[peer.peer.Id].TryGetValue(route.Prefix,out var old)||Better(candidate,old)))next[peer.peer.Id][route.Prefix]=candidate;
                }
                foreach(var d in t.Devices)foreach(var path in accepted[d.Id])path.Suppressed=TopologyBgpAggregation.Suppressed(d,path.Prefix,next[d.Id].Values);
                if(Signature(best)==Signature(next))return next;best=next;
            }
            return best;
        }
        internal static string RouterId(TopologyDevice d)
        {
            if(d.Cli==null)return "0.0.0.0";
            if(!string.IsNullOrWhiteSpace(d.Cli.BgpRouterId))return d.Cli.BgpRouterId;
            uint loop=0,physical=0;
            foreach(var entry in d.Cli.Running)
            {
                if(!TopologyStaticRouting.ParseIp(entry.Value.Address,out uint ip))continue;
                if(entry.Key.StartsWith("Loopback",StringComparison.OrdinalIgnoreCase))loop=Math.Max(loop,ip);
                else physical=Math.Max(physical,ip);
            }
            return TopologyStaticRouting.Format(loop!=0?loop:physical);
        }
        public static string Summary(TopologyDevice d,NetworkTopologyData t)
        {
            if(!d.Cli.BgpEnabled)return "% BGP is not configured";
            // State and prefix counts are modeled; TCP message counters and session uptime are not.
            var sb=new StringBuilder($"BGP router identifier {RouterId(d)}, local AS number {d.Cli.BgpAs} (simulated)\nNeighbor          V    AS     MsgRcvd MsgSent Up/Down  State/PfxRcd");
            var establishedPeers=Peers(d,t);
            var accepted=Paths(d,t);
            foreach(var n in d.Cli.BgpPeers.OrderBy(x=>x.Key))
            {
                bool up=establishedPeers.Any(p=>IpEq(p.remoteIp,n.Key));
                int count=up?accepted.Where(r=>!r.Local&&IpEq(r.PeerAddress,n.Key)).Select(r=>r.Prefix).Distinct(StringComparer.OrdinalIgnoreCase).Count():0;
                sb.Append($"\n{n.Key,-17} 4 {n.Value,6}       -       -        -  {(up?count.ToString():"Idle")}");
            }
            sb.Append("\nState/PfxRcd counts accepted unique prefixes after inbound policy, including paths with an unreachable next hop.\n- = not modeled (no simulated BGP TCP message counter or session uptime)");
            return sb.ToString();
        }
        public static string Table(TopologyDevice d,NetworkTopologyData t,bool routeOnly=false)
        {
            if(!d.Cli.BgpEnabled)return "% BGP is not configured";
            var tables=Tables(t,out var accepted);var selected=tables.GetValueOrDefault(d.Id,new());
            var routes=(routeOnly?selected.Values.Where(r=>!r.Local):accepted.GetValueOrDefault(d.Id,new()).AsEnumerable())
                .OrderBy(r=>r.Prefix).ThenByDescending(r=>selected.TryGetValue(r.Prefix,out var best)&&ReferenceEquals(r,best)).ThenBy(r=>r.PeerAddress,StringComparer.Ordinal).ToList();
            var sb=new StringBuilder(routeOnly?"BGP routes (simulated):":"BGP table (simulated)\nStatus: * valid next hop, > selected best, s suppressed advertisement; alternatives are retained.\n   Network             Next Hop           Metric LocPrf Weight  Path");
            foreach(var r in routes)
            {
                if(routeOnly)sb.Append($"\nB {r.Prefix} [{(r.Ibgp?200:20)}/{r.Metric}] via {r.NextHop}");
                else sb.Append($"\n{(r.Suppressed?"s":r.NextHopReachable?"*":" ")}{(selected.TryGetValue(r.Prefix,out var chosen)&&ReferenceEquals(r,chosen)?">":" ")} {r.Prefix,-19} {r.NextHop,-18} {r.Metric,6} {r.LocalPreference,6} {r.Weight,6}  {(r.Local?"":string.Join(" ",r.AsPath)+" ")}{r.Origin}");
            }
            return sb.ToString();
        }
    }
}
