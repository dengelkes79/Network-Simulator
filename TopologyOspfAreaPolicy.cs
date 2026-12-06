using System;
using System.Collections.Generic;
using System.Linq;

namespace CertExamStudio_V2._0;

internal static class TopologyOspfAreaPolicy
{
    internal static HashSet<int> Areas(TopologyDevice d,NetworkTopologyData t)=>TopologyOspfVirtual.Eligible(d,t).Select(_=>0).Concat(d.Cli.Running.Where(p=>p.Value.AdminUp &&
        (p.Key.StartsWith("Loopback",StringComparison.OrdinalIgnoreCase)||TopologyLinkRuntime.IsOperational(t,d,p.Key))&&
        TopologyOspfRouting.Active(d,p.Key,p.Value.Address,out _)).Select(p=>{TopologyOspfRouting.Active(d,p.Key,p.Value.Address,out int a);return a;})).ToHashSet();
    internal static string Kind(TopologyDevice d,int area)=>d.Cli.RoutingFeatures.OspfAreaTypes.GetValueOrDefault(area,"").Replace("totally-","");
    internal static bool IsNssa(TopologyDevice d,int area)=>Kind(d,area)=="nssa";
    internal static bool StubOnly(TopologyDevice d,NetworkTopologyData t)=>Areas(d,t) is var a && a.Count>0 && a.All(x=>Kind(d,x)=="stub");
    internal static bool TotallyStubOnly(TopologyDevice d,NetworkTopologyData t)=>Areas(d,t) is var a && a.Count>0 && a.All(x=>SuppressSummaries(d,x,t));
    private static bool SuppressSummaries(TopologyDevice d,int area,NetworkTopologyData t)
    {
        var todo=new Queue<TopologyDevice>();var seen=new HashSet<string>();var borders=new List<TopologyDevice>();todo.Enqueue(d);
        while(todo.TryDequeue(out var next))
        {
            if(!seen.Add(next.Id))continue;
            if(next.Cli.RoutingFeatures.OspfAreaTypes.GetValueOrDefault(area)=="totally-stub")return true;
            if(IsNssa(next,area)&&Areas(next,t).Contains(0))borders.Add(next);
            foreach(var p in TopologyOspfRouting.Nearest(next,t,area,true))todo.Enqueue(p.Peer);
        }
        return borders.Count>0&&borders.All(b=>b.Cli.RoutingFeatures.OspfAreaTypes.GetValueOrDefault(area)=="totally-nssa");
    }
    internal static IEnumerable<TopologyOspfInterArea.Route> StubDefaults(TopologyDevice d,NetworkTopologyData t)
    {
        if(!TopologyOspfLsdb.Building)yield break; // Core Type 3 default advertisements are consumed by InterArea.
        if(!StubOnly(d,t)&&!Areas(d,t).All(a=>IsNssa(d,a)))yield break;
        var local=Areas(d,t);var paths=TopologyOspfRouting.PathsToAsbrs(d,t);
        var candidates=new List<TopologyOspfInterArea.Route>();
        foreach(var abr in t.Devices.Where(x=>x.Id!=d.Id&&x.Cli.OspfEnabled))
        {
            var aa=Areas(abr,t);
            if(!aa.Contains(0)||!local.Any(x=>aa.Contains(x)&&(Kind(abr,x)=="stub"||abr.Cli.RoutingFeatures.OspfAreaTypes.GetValueOrDefault(x)=="totally-nssa"))||!paths.TryGetValue(abr.Id,out var reach))continue;
            foreach(var p in reach)candidates.Add(new(){Network=0,Mask=0,NextHop=p.Hop,Port=p.Port,Cost=p.Cost+1});
        }
        if(candidates.Count==0)yield break;
        int best=candidates.Min(x=>x.Cost);
        foreach(var c in candidates.Where(x=>x.Cost==best).GroupBy(x=>(x.NextHop,x.Port)).Select(g=>g.First()).Take(4))yield return c;
    }
    // Check operational static defaults and independently validated physical IS-IS
    // defaults. Never recurse through the common RIB or an OSPF-learned default.
    internal static bool HasLocalDefault(TopologyDevice d,NetworkTopologyData t)=>
        TopologyIsisWire.WireRoutes(t,d).Any(r=>r.Network==0&&r.Mask==0) ||
        TopologyStaticRouting.NativeStaticRoutes(d,t).Any(r=>r.Network==0&&r.Mask==0);
    internal static IEnumerable<TopologyOspfRouting.ExternalRoute> OriginatedDefaults(TopologyDevice target,NetworkTopologyData topology,bool database=false)
    {
        if(StubOnly(target,topology)||!Areas(target,topology).Any(a=>Kind(target,a)==""))yield break;
        var paths=TopologyOspfRouting.PathsToAsbrs(target,topology);
        var candidates=new List<TopologyOspfRouting.ExternalRoute>();
        foreach(var origin in topology.Devices.Where(d=>(database||d.Id!=target.Id)&&d.Cli.OspfEnabled&&d.Cli.RoutingFeatures.OspfDefaultOriginate&&Areas(d,topology).Any(a=>Kind(d,a)=="")&&
            (d.Cli.RoutingFeatures.OspfDefaultAlways||HasLocalDefault(d,topology))))
        {
            if(database&&origin==target)candidates.Add(new(){Network=0,Mask=0,Metric=1,Type=2,BgpRedistributed=false,AsbrId=TopologyOspfRouting.RouterId(origin)});
            else if(paths.TryGetValue(origin.Id,out var reach))foreach(var p in reach)candidates.Add(new(){Network=0,Mask=0,NextHop=p.Hop,Port=p.Port,Metric=1,Type=2,BgpRedistributed=false,InternalCost=p.Cost,AsbrId=TopologyOspfRouting.RouterId(origin)});
        }
        if(database){foreach(var c in candidates)yield return c;yield break;}
        if(candidates.Count==0)yield break;
        int best=candidates.Min(c=>c.InternalCost);
        foreach(var c in candidates.Where(c=>c.InternalCost==best).GroupBy(c=>(c.NextHop,c.Port)).Select(g=>g.First()).Take(4))yield return c;
    }
}

