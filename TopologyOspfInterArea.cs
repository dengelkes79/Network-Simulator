// CERTEXAM_R64_OSPF_INTERAREA
using System;
using System.Collections.Generic;
using System.Linq;
namespace CertExamStudio_V2._0
{
    // Installed inter-area routes use received Type 3 LSAs in TopologyOspfLsdb.
    // The legacy walk is retained only inside origination compatibility evaluation.
    internal static class TopologyOspfInterArea
    {
        internal sealed class Route
        {
            internal uint Network, Mask, NextHop;
            internal string Port="";
            internal int Cost;
            internal bool Summary;
        }
        private sealed class Step
        {
            internal TopologyDevice Device=null!;
            internal int Area, OriginArea, Distance;
            internal uint FirstHop;
            internal string Port="";
            internal int Crossings;
            internal List<TopologyAreaRange> Summaries=new();
            internal HashSet<string> Visited=new(StringComparer.OrdinalIgnoreCase);
        }
        private static bool Operational(TopologyDevice d,string port,NetworkTopologyData topology) =>
            d.Cli?.Running.TryGetValue(port,out var c)==true && c.AdminUp &&
            (port.StartsWith("Loopback",StringComparison.OrdinalIgnoreCase) ||
             TopologyLinkRuntime.IsOperational(topology,d,port));
        private static HashSet<int> Areas(TopologyDevice d,NetworkTopologyData topology)
        {
            var result=new HashSet<int>();
            if(d.Cli?.OspfEnabled!=true)return result;
            foreach(var i in d.Cli.Running)
                if(Operational(d,i.Key,topology) &&
                   TopologyOspfRouting.Active(d,i.Key,i.Value.Address,out int area))result.Add(area);
            if(TopologyOspfVirtual.Eligible(d,topology).Any())result.Add(0);
            return result;
        }
        internal static IEnumerable<Route> Learned(TopologyDevice source,NetworkTopologyData topology)
        {
            if(source.Cli?.OspfEnabled!=true)yield break;
            if(!TopologyOspfLsdb.Building){foreach(var route in TopologyOspfLsdb.InterArea(source,topology))yield return route;yield break;}
            var sourceAreas=Areas(source,topology);
            if(sourceAreas.Count==0 || TopologyOspfAreaPolicy.TotallyStubOnly(source,topology))yield break;
            var candidates=new List<Route>();
            var pending=new Queue<Step>();
            // An ABR derives inter-area routes from the backbone. Intra-area
            // routes for all its attached areas are calculated separately.
            IEnumerable<int> startingAreas=sourceAreas.Contains(0) ? new[]{0} : sourceAreas;
            foreach(var a in startingAreas)
                foreach(var edge in TopologyOspfRouting.Nearest(source,topology,a,requireFull:true))
                    pending.Enqueue(new Step { Device=edge.Peer,Area=a,OriginArea=a,
                        FirstHop=edge.NextHop,Port=edge.Local,
                        Distance=TopologyOspfRouting.EdgeCost(source,edge,topology),
                        Visited=new HashSet<string>(StringComparer.OrdinalIgnoreCase){source.Id,edge.Peer.Id}});
            while(pending.Count>0)
            {
                var s=pending.Dequeue();
                if(s.Visited.Count>topology.Devices.Count)continue;
                if(s.Crossings>0 && s.Device.Cli!=null)
                    foreach(var iface in s.Device.Cli.Running)
                    {
                        if(!Operational(s.Device,iface.Key,topology) ||
                           !TopologyOspfRouting.Active(s.Device,iface.Key,iface.Value.Address,out int area) ||
                           area!=s.Area ||
                           !TopologyStaticRouting.ParseIp(iface.Value.Address,out uint ip) ||
                           !TopologyStaticRouting.ParseMask(iface.Value.Mask,out uint mask))continue;
                        // An ABR never re-advertises a prefix back into its originating area.
                        var range=s.Summaries.Where(r=>TopologyStaticRouting.ParseIp(r.Network,out uint n)&&TopologyStaticRouting.ParseMask(r.Mask,out uint m)&&((ip&mask)&m)==n&&m<=mask)
                            .OrderByDescending(r=>System.Numerics.BitOperations.PopCount(TopologyStaticRouting.ParseMask(r.Mask,out uint m)?m:0)).FirstOrDefault();
                        uint network=ip&mask,summaryMask=mask;
                        if(range!=null){TopologyStaticRouting.ParseIp(range.Network,out network);TopologyStaticRouting.ParseMask(range.Mask,out summaryMask);}
                        candidates.Add(new Route{Network=network,Mask=summaryMask,Summary=range!=null,
                            NextHop=s.FirstHop,Port=s.Port,
                            Cost=s.Distance+TopologyOspfRouting.Cost(s.Device,iface.Key)});
                    }
                foreach(var edge in TopologyOspfRouting.Nearest(s.Device,topology,s.Area,requireFull:true))
                {
                    if(s.Visited.Contains(edge.Peer.Id))continue;
                    var visited=new HashSet<string>(s.Visited,StringComparer.OrdinalIgnoreCase){edge.Peer.Id};
                    pending.Enqueue(new Step{Device=edge.Peer,Area=s.Area,OriginArea=s.OriginArea,
                        FirstHop=s.FirstHop,Port=s.Port,Crossings=s.Crossings,Summaries=s.Summaries,
                        Distance=s.Distance+TopologyOspfRouting.EdgeCost(s.Device,edge,topology),Visited=visited});
                }
                // A valid path is origin area -> backbone -> destination area.
                // Once we leave the backbone, the destination area cannot act
                // as transit to a third area or lead back to the origin area.
                if(s.Area!=0 && s.Crossings>0)continue;
                var areas=Areas(s.Device,topology);
                if(!areas.Contains(0) || !areas.Any(x=>x!=0))continue;
                foreach(var target in (s.Area==0 ? areas.Where(x=>x!=0 && x!=s.OriginArea) : new[]{0}))
                    pending.Enqueue(new Step{Device=s.Device,Area=target,OriginArea=s.OriginArea,
                        FirstHop=s.FirstHop,Port=s.Port,Distance=s.Distance,
                        Crossings=s.Crossings+1,Summaries=s.Device.Cli!.RoutingFeatures.OspfRanges.Where(r=>r.Area==target).ToList(),Visited=new HashSet<string>(s.Visited,StringComparer.OrdinalIgnoreCase)});
            }
            // Do not emit O IA for a prefix locally participating in the origin area.
            var localPrefixes=new HashSet<(uint,uint)>();
            foreach(var own in source.Cli.Running)
                if(Operational(source,own.Key,topology) &&
                   TopologyStaticRouting.ParseIp(own.Value.Address,out uint ip) &&
                   TopologyStaticRouting.ParseMask(own.Value.Mask,out uint mask))
                    localPrefixes.Add((ip&mask,mask));
            candidates=candidates.GroupBy(x=>(x.Network,x.Mask,x.NextHop,x.Port)).Select(g=>g.Any(x=>x.Summary)?
                new Route{Network=g.Key.Network,Mask=g.Key.Mask,NextHop=g.Key.NextHop,Port=g.Key.Port,Cost=g.Max(x=>x.Cost),Summary=true}:g.OrderBy(x=>x.Cost).First()).ToList();
            foreach(var g in candidates.Where(x=>!localPrefixes.Contains((x.Network,x.Mask)))
                         .GroupBy(x=>(x.Network,x.Mask)))
            {
                var best=g.Min(x=>x.Cost);
                foreach(var r in g.Where(x=>x.Cost==best).GroupBy(x=>(x.NextHop,x.Port))
                             .Select(x=>x.First()).OrderBy(x=>x.NextHop).Take(4)) yield return r;
            }
        }
    }
}

