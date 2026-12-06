using System;
using System.Collections.Generic;
using System.Linq;

namespace CertExamStudio_V2._0;

// Logical area-scoped external advertisements. This is not a wire LSDB/flooding engine.
internal static class TopologyOspfNssa
{
    internal sealed record View(int Lsa,int Area,string Advertiser,string Forward,string Translator,List<TopologyOspfRouting.AsbrPath> Paths);
    private static bool Nssa(TopologyDevice d,int a)=>TopologyOspfAreaPolicy.IsNssa(d,a);
    private static bool Abr(TopologyDevice d,NetworkTopologyData t)=>TopologyOspfAreaPolicy.Areas(d,t) is var a&&a.Contains(0)&&a.Count>1;
    private static HashSet<string> Component(TopologyDevice start,int area,NetworkTopologyData t)
    {
        var seen=new HashSet<string>();var q=new Queue<TopologyDevice>();q.Enqueue(start);
        while(q.TryDequeue(out var d))if(seen.Add(d.Id))foreach(var edge in TopologyOspfRouting.Nearest(d,t,area,true))q.Enqueue(edge.Peer);
        return seen;
    }
    private static List<TopologyOspfRouting.AsbrPath> Reach(TopologyDevice target,TopologyDevice origin,NetworkTopologyData t,int? area,bool database)
    {
        if(target.Id==origin.Id)return database?new(){new(){Cost=0}}:new();
        return TopologyOspfRouting.PathsToAsbrs(target,t,area).GetValueOrDefault(origin.Id,new());
    }
    internal static IEnumerable<View> Views(TopologyDevice target,TopologyDevice origin,NetworkTopologyData t,bool database)
    {
        var oa=TopologyOspfAreaPolicy.Areas(origin,t);var ta=TopologyOspfAreaPolicy.Areas(target,t);
        // NSSA ABR/ASBR originates its own Type 5 into normal areas, Type 7 locally.
        bool normalOrigin=oa.Any(a=>TopologyOspfAreaPolicy.Kind(origin,a)=="");
        if(normalOrigin&&ta.Any(a=>TopologyOspfAreaPolicy.Kind(target,a)==""))
        {
            var p=Reach(target,origin,t,null,database);
            if(p.Count>0)yield return new(5,-1,TopologyOspfRouting.RouterId(origin),"0.0.0.0","",p);
        }
        foreach(int area in oa.Where(a=>Nssa(origin,a)))
        {
            var component=Component(origin,area,t);
            string forward=origin.Cli.Running.Where(p=>p.Value.AdminUp&&!p.Key.StartsWith("Loopback",StringComparison.OrdinalIgnoreCase)&&TopologyOspfRouting.Active(origin,p.Key,p.Value.Address,out int a)&&a==area).OrderBy(p=>p.Key).Select(p=>p.Value.Address).FirstOrDefault()??"0.0.0.0";
            if(ta.Contains(area)&&Nssa(target,area)&&component.Contains(target.Id))
            {
                var p=Reach(target,origin,t,null,database);
                if(p.Count>0)yield return new(7,area,TopologyOspfRouting.RouterId(origin),forward,"",p);
            }
            // ABR-originated Type 7 has P=0; its independent Type 5 was handled above.
            if(normalOrigin||!ta.Any(a=>TopologyOspfAreaPolicy.Kind(target,a)=="")||forward=="0.0.0.0")continue;
            var candidates=t.Devices.Where(d=>component.Contains(d.Id)&&Nssa(d,area)&&Abr(d,t)).ToArray();
            var forced=candidates.Where(d=>d.Cli.RoutingFeatures.OspfExtensions.NssaAlways.Contains(area)).ToArray();
            var translators=forced.Length>0?forced:candidates.OrderByDescending(d=>{TopologyStaticRouting.ParseIp(TopologyOspfRouting.RouterId(d),out uint rid);return rid;}).Take(1);
            foreach(var translator in translators)
            {
                if(Reach(target,translator,t,null,true).Count==0)continue;
                var paths=Reach(target,origin,t,area,database);
                if(paths.Count>0)yield return new(5,-1,TopologyOspfRouting.RouterId(translator),translator.Cli.RoutingFeatures.OspfExtensions.NssaSuppressFa.Contains(area)?"0.0.0.0":forward,TopologyOspfRouting.RouterId(translator),paths);
            }
        }
    }
    internal static IEnumerable<TopologyOspfRouting.ExternalRoute> Defaults(TopologyDevice target,NetworkTopologyData t,bool database)
    {
        var ta=TopologyOspfAreaPolicy.Areas(target,t);
        foreach(var origin in t.Devices.Where(d=>d.Cli.OspfEnabled))
        foreach(int area in origin.Cli.RoutingFeatures.OspfNssaDefaults.Where(a=>Nssa(origin,a)&&ta.Contains(a)&&Nssa(target,a)))
        {
            if(!Abr(origin,t)&&!TopologyOspfAreaPolicy.HasLocalDefault(origin,t))continue;
            if(!Component(origin,area,t).Contains(target.Id))continue;
            foreach(var p in Reach(target,origin,t,null,database))yield return new(){Network=0,Mask=0,LsaType=7,Area=area,Metric=1,Type=2,NextHop=p.Hop,Port=p.Port,InternalCost=p.Cost,AsbrId=TopologyOspfRouting.RouterId(origin),BgpRedistributed=false};
        }
    }
}

