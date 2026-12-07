using System;
using System.Collections.Generic;
using System.Linq;
using System.Numerics;
using System.Text;
namespace CertExamStudio_V2._0;
public sealed class TopologyIgpImport
{
    public int Source {get;set;}
    public string IsisTag {get;set;}="";
    public bool NxosSyntax {get;set;}
    public List<int>? Seed {get;set;}
    public string RouteMap {get;set;}="";
    public bool Subnets {get;set;}
    public int Metric {get;set;}=20;
    public int MetricType {get;set;}=2;
    public uint Tag {get;set;}
    public bool TagConfigured {get;set;}
    public int OspfTypes {get;set;}=1;
    public bool ExplicitMatch {get;set;}
}
internal static class TopologyIgpRedistribution
{
    internal sealed record Prefix(uint Network,uint Mask,uint Tag=0,int Type=1,List<string>? History=null,int Distance=0,int Score=0);
    internal sealed record External(uint Network,uint Mask,uint NextHop,string Port,int Metric,uint Tag,string Boundary,List<string>? History=null);
    internal const string RipOrigin = "source:rip";
    internal const string IsisOrigin = "source:isis";
    [ThreadStatic] private static bool _checkingBgp;
    internal static bool ValidSeed(IReadOnlyList<int> m)=>m.Count==5&&m[0]>=1&&m[0]<=10000000&&m[1]>=0&&m[1]<=16777215&&m[2]>=1&&m[2]<=255&&m[3]>=1&&m[3]<=255&&m[4]>=1&&m[4]<=65535;
    internal static int Metric(IReadOnlyList<int> m)=> (int)Math.Min(int.MaxValue,256L*(10000000L/m[0]+m[1]));
    [ThreadStatic] private static HashSet<string>? Queries;
    internal static bool QueryInProgress => _checkingBgp || Queries?.Count>0;
    private static List<string> Domain(TopologyDevice source,NetworkTopologyData t,bool ospf)
    {
        var seen=new HashSet<string>();var pending=new Queue<TopologyDevice>();pending.Enqueue(source);
        while(pending.TryDequeue(out var d))if(seen.Add(d.Id))
        {
            var peers=ospf?TopologyOspfRouting.Nearest(d,t,null).Select(e=>e.Peer):TopologyEigrpRouting.Neighbors(d,t).Select(e=>e.Peer);
            foreach(var p in peers)pending.Enqueue(p);
        }
        return seen.Select(id=>"domain:"+(ospf?"ospf:":"eigrp:"+source.Cli.EigrpAs+":")+id).ToList();
    }
    internal static bool ReturnedEigrpExternal(TopologyDevice d,NetworkTopologyData t,IReadOnlyCollection<string> history)=>
        d.Cli.EigrpEnabled&&history.Intersect(Domain(d,t,false),StringComparer.Ordinal).Any();
    private static bool ReturnsTo(Prefix p,TopologyDevice d,NetworkTopologyData t,bool ospf)=>
        p.History?.Intersect(Domain(d,t,ospf),StringComparer.Ordinal).Any()==true;
    private static List<string> History(Prefix p,TopologyDevice b,NetworkTopologyData t,bool sourceOspf)=>
        (p.History??new()).Concat(Domain(b,t,sourceOspf)).Concat(Domain(b,t,!sourceOspf)).Append(b.Id).Distinct(StringComparer.Ordinal).ToList();
    internal static IEnumerable<Prefix> Sources(TopologyDevice d,NetworkTopologyData t,bool ospf,bool nativeOspfOnly=false,bool nativeEigrpOnly=false)
    {
        if(d.Cli.IsBooting||!d.PoweredOn)yield break;
        var native=ospf?TopologyOspfRouting.Learned(d,t).Select(r=>new Prefix(r.Network,r.Mask)).Concat(TopologyOspfInterArea.Learned(d,t).Select(r=>new Prefix(r.Network,r.Mask))):TopologyEigrpRouting.Learned(d,t).Select(r=>new Prefix(r.Network,r.Mask));
        var connected=d.Cli.Running.Where(p=>TopologyBgpUnderlay.Up(d,p.Key,t)&&(ospf?TopologyOspfRouting.Active(d,p.Key,p.Value.Address,out _):TopologyEigrpRouting.Match(d,p.Key,p.Value.Address))).Select(p=>{TopologyStaticRouting.ParseIp(p.Value.Address,out uint ip);TopologyStaticRouting.ParseMask(p.Value.Mask,out uint mask);return new Prefix(ip&mask,mask);}).Where(p=>p.Mask!=0).ToHashSet();
        var candidates=native.Concat(connected).Select(p=>p with{Distance=ospf?110:90}).ToList();
        // Include live, selected physical OSPF wire routes as redistribution
        // sources. These are absent from the modeled OSPF LSDB and must not
        // be synthesized from neighbor discovery or stale route snapshots.
        // The wire gate also withdraws them when the adjacency/LSA disappears.
        if(ospf&&!nativeOspfOnly)
            candidates.AddRange(TopologyOspfWire.WireRoutes(t,d)
                .Where(r=>r.Wire&&(r.Code=='F'||r.Code=='E'||r.Code=='O'))
                .Select(r=>new Prefix(r.Network,r.Mask,0,r.Code=='E'?2:r.Code=='F'?4:1,
                    null,110,r.Metric)));
        if(ospf&&!nativeOspfOnly&&(d.Cli.RoutingFeatures.EigrpOspfImport.OspfTypes&6)!=0)
            // Read the committed received LSDB, even while local origins are being
            // recomputed. Never derive remote external eligibility from a graph scan.
            candidates.AddRange(TopologyOspfLsdb.External(d,t).Select(r=>new Prefix(r.Network,r.Mask,r.Tag,r.Type==1?2:4,r.RedistributionPath,110,r.Metric)));
        if(!ospf&&!nativeEigrpOnly)
        {
            candidates.AddRange(TopologyEigrpExternalR84f.Learned(d,t).Select(r=>new Prefix(r.Network,r.Mask,r.Tag,2,r.History,170,r.Metric)));
            candidates.AddRange(Eigrp(d,t).Select(r=>new Prefix(r.Network,r.Mask,r.Tag,2,r.History,170,r.Metric)));
        }
        foreach(var p in candidates.GroupBy(p=>(p.Network,p.Mask)).SelectMany(g=>
            {var best=g.Where(p=>p.Distance==g.Min(x=>x.Distance));if(ospf)best=best.Where(p=>p.Type==best.Min(x=>x.Type)).ToArray();return best.Where(p=>p.Score==best.Min(x=>x.Score));}).Distinct())
        {
            if(ospf&&!nativeOspfOnly&&(d.Cli.RoutingFeatures.EigrpOspfImport.OspfTypes&p.Type)==0)continue;
            if(!connected.Any(c=>c.Network==p.Network&&c.Mask==p.Mask)&&TopologyRedistribution.ConnectedOrStaticWins(d,t,p.Network,p.Mask,p.Distance))continue;
            if(ospf&&TopologyEigrpRouting.Learned(d,t).Any(r=>r.Network==p.Network&&r.Mask==p.Mask))continue;
            if(!ospf&&p.Distance==170&&(TopologyOspfRouting.Learned(d,t).Any(r=>r.Network==p.Network&&r.Mask==p.Mask)||TopologyOspfInterArea.Learned(d,t).Any(r=>r.Network==p.Network&&r.Mask==p.Mask)||TopologyOspfLsdb.External(d,t).Any(r=>r.Network==p.Network&&r.Mask==p.Mask)))continue;
            if(!connected.Any(c=>c.Network==p.Network&&c.Mask==p.Mask)&&d.Cli.BgpEnabled&&!_checkingBgp)
            {
                bool better=false;_checkingBgp=true;
                try {better=BgpRoutingR82.Best(d,t).Values.Any(r=>!r.Local&&!r.Ibgp&&r.NextHopReachable&&r.Prefix==TopologyStaticRouting.Format(p.Network)+"/"+BitOperations.PopCount(p.Mask));}
                finally {_checkingBgp=false;}
                if(better)continue;
            }
            yield return p;
        }
    }
    internal static IEnumerable<External> Eigrp(TopologyDevice target,NetworkTopologyData t)
    {
        // Finish pending LSDB work before entering the recursion guard. A nested
        // poll must not interpret the guard's temporary empty answer as a withdrawal.
        if(!TopologyOspfLsdb.Building)TopologyOspfLsdb.Poll(t);
        string key=System.Runtime.CompilerServices.RuntimeHelpers.GetHashCode(t)+"|E|"+target.Id;
        var queries=Queries??=new();if(!queries.Add(key))return Array.Empty<External>();
        try{return EigrpCore(target,t).ToArray();}finally{queries.Remove(key);}
    }
    private static IEnumerable<External> EigrpCore(TopologyDevice target,NetworkTopologyData t)
    {
        if(_checkingBgp||!target.Cli.EigrpEnabled||target.Cli.IsBooting)yield break;
        foreach(var b in t.Devices.Where(d=>d.Id!=target.Id&&!d.Cli.IsBooting&&d.PoweredOn&&d.Cli.EigrpEnabled&&!d.Cli.RoutingFeatures.EigrpStub&&d.Cli.EigrpAs==target.Cli.EigrpAs))
        {
            var f=b.Cli.RoutingFeatures;
            var ospf=f.EigrpOspfImport;
            var isis=f.EigrpIsisImport;
            var sources=b.Cli.OspfEnabled&&ospf.Source==b.Cli.OspfProcessId
                ?Sources(b,t,true).Select(p=>(Prefix:p,Import:ospf,Origin:""))
                :Enumerable.Empty<(Prefix Prefix,TopologyIgpImport Import,string Origin)>();
            if(isis!=null)
                sources=sources.Concat(TopologyIsisRouting.NativeRedistributionSources(b,t,isis.IsisTag)
                    .Select(r=>(new Prefix(r.Network,r.Mask),isis,IsisOrigin)));
            if(f.EigrpRipImport is {} rip)
                sources=sources.Concat(TopologyRipRouting.Learned(b,t)
                    .Where(r=>r.Mask!=0&&r.Origin!="EIGRP"&&!TopologyRedistribution.ConnectedOrStaticWins(b,t,r.Network,r.Mask,120))
                    .Select(r=>(new Prefix(r.Network,r.Mask),rip,RipOrigin)));
            if (f.EigrpRedistributeStatic || f.EigrpStaticSeed != null)
                sources = sources.Concat(TopologyStaticRouting.NativeStaticRoutes(b, t)
                    .Select(route =>
                    {
                        var seed = f.EigrpStaticSeed ?? f.EigrpDefaultMetric;
                        if (seed == null && route.NextHop == 0 && b.Cli.Running.TryGetValue(route.Port, out var port))
                            seed = [port.EigrpBandwidthKbps ?? 1000000, port.EigrpDelayTensUsec ?? 10, 255, 1, 1500];
                        return (new Prefix(route.Network, route.Mask), new TopologyIgpImport { Seed = seed }, "static");
                    }));
            foreach(var (p,import,origin) in sources)
            {
                if(ReturnsTo(p,b,t,false))continue;
                var decision=TopologyRedistribution.Evaluate(b.Cli,import.RouteMap,p.Network,BitOperations.PopCount(p.Mask),p.Tag);if(!decision.Permit)continue;
                var seed=decision.Clause?.SetEigrpMetric??import.Seed??f.EigrpDefaultMetric;
                if(seed==null||!ValidSeed(seed))continue;
                var path=TopologyEigrpExternalMetric.Path(b,target,t,p.Network,p.Mask,seed);if(path==null)continue;
                yield return new(p.Network,p.Mask,path.Value.NextHop,path.Value.Port,path.Value.Metric,decision.Tag??p.Tag,b.Id,origin.Length>0?Domain(b,t,false).Append(origin).Append(b.Id).ToList():History(p,b,t,true));
            }
        }
    }
    internal static IEnumerable<TopologyOspfRouting.ExternalRoute> Ospf(TopologyDevice target,NetworkTopologyData t,bool database)
    {
        // Finish pending LSDB work before entering the recursion guard. A nested
        // poll must not interpret the guard's temporary empty answer as a withdrawal.
        if(!TopologyOspfLsdb.Building)TopologyOspfLsdb.Poll(t);
        string key=System.Runtime.CompilerServices.RuntimeHelpers.GetHashCode(t)+"|O|"+target.Id+"|"+database;
        var queries=Queries??=new();if(!queries.Add(key))return Array.Empty<TopologyOspfRouting.ExternalRoute>();
        try{return OspfCore(target,t,database).ToArray();}finally{queries.Remove(key);}
    }
    private static IEnumerable<TopologyOspfRouting.ExternalRoute> OspfCore(TopologyDevice target,NetworkTopologyData t,bool database)
    {
        if(_checkingBgp)yield break;
        foreach(var b in t.Devices.Where(d=>(database||d.Id!=target.Id)&&!d.Cli.IsBooting&&d.Cli.OspfEnabled))
        {
            var f=b.Cli.RoutingFeatures;
            var eigrp=f.OspfEigrpImport;
            var isis=f.OspfIsisImport;
            bool exportEigrp=b.Cli.EigrpEnabled&&eigrp.Source==b.Cli.EigrpAs;
            var rip=f.OspfRipImport;
            if(!exportEigrp&&isis==null&&rip==null)continue;
            var views=TopologyOspfNssa.Views(target,b,t,database).ToArray();if(views.Length==0)continue;
            var sources=exportEigrp?Sources(b,t,false).Select(p=>(Prefix:p,Import:eigrp,Origin:"")):Enumerable.Empty<(Prefix Prefix,TopologyIgpImport Import,string Origin)>();
            if(isis!=null)
                sources=sources.Concat(TopologyIsisRouting.NativeRedistributionSources(b,t,isis.IsisTag)
                    .Select(r=>(new Prefix(r.Network,r.Mask),isis,IsisOrigin)));
            if(rip!=null)
                sources=sources.Concat(TopologyRipRouting.Learned(b,t)
                    .Where(r=>r.Mask!=0&&r.Origin!="OSPF"&&!TopologyRedistribution.ConnectedOrStaticWins(b,t,r.Network,r.Mask,120))
                    .Select(r=>(new Prefix(r.Network,r.Mask),rip,RipOrigin)));
            foreach(var (p,import,origin) in sources)
            {
                int length=BitOperations.PopCount(p.Mask);int natural=(p.Network>>24)<128?8:(p.Network>>24)<192?16:24;
                if(!import.Subnets&&length!=natural)continue;
                if(ReturnsTo(p,b,t,true))continue;
                var decision=TopologyRedistribution.Evaluate(b.Cli,import.RouteMap,p.Network,length,p.Tag);if(!decision.Permit)continue;
                int type=decision.MetricType??import.MetricType;int metric=decision.Metric??import.Metric;
                foreach(var view in views)foreach(var reach in view.Paths)
                    yield return new(){Network=p.Network,Mask=p.Mask,NextHop=reach.Hop,Port=reach.Port,Metric=metric+(type==1?reach.Cost:0),InternalCost=reach.Cost,Type=type,Tag=decision.Tag??(import.TagConfigured||import.Tag!=0?import.Tag:p.Tag),AsbrId=view.Advertiser,LsaType=view.Lsa,Area=view.Area,ForwardAddress=view.Forward,Translator=view.Translator,BgpRedistributed=false,RedistributionPath=origin.Length>0?Domain(b,t,true).Append(origin).Append(b.Id).ToList():History(p,b,t,false)};
            }
        }
    }
    internal static string EigrpDetail(TopologyDevice d,NetworkTopologyData t)=>string.Join("",Eigrp(d,t).Select(r=>$"\nD EX {TopologyStaticRouting.Format(r.Network)}/{BitOperations.PopCount(r.Mask)} via {TopologyStaticRouting.Format(r.NextHop)}, metric {r.Metric}, tag {r.Tag}, source {(r.History?.Contains(IsisOrigin)==true?"IS-IS":r.History?.Contains(RipOrigin)==true?"RIP":r.History?.Contains("static")==true?"static":"OSPF")}, boundary {r.Boundary}"));
    internal static void Append(StringBuilder sb,TopologyRoutingFeatures f,int ospf,int eigrp)
    {
        if(ospf>0&&f.OspfRipImport is {} rip)
        {
            sb.Append($"\nrouter ospf {ospf}\n redistribute rip");
            if(rip.Subnets)sb.Append(" subnets");
            sb.Append($" metric {rip.Metric} metric-type {rip.MetricType}");
            if(rip.TagConfigured)sb.Append(" tag ").Append(rip.Tag);
            if(rip.RouteMap.Length>0)sb.Append(" route-map ").Append(rip.RouteMap);
        }
        if(ospf>0&&f.OspfIsisImport is {} isis)
        {
            sb.Append($"\nrouter ospf {ospf}\n redistribute isis");
            if(isis.IsisTag.Length>0)sb.Append(' ').Append(isis.IsisTag);
            if(!isis.NxosSyntax)
            {
                if(isis.Subnets)sb.Append(" subnets");
                sb.Append($" metric {isis.Metric} metric-type {isis.MetricType}");
                if(isis.TagConfigured)sb.Append(" tag ").Append(isis.Tag);
            }
            if(isis.RouteMap.Length>0)sb.Append(" route-map ").Append(isis.RouteMap);
        }
        if(eigrp>0&&f.EigrpRipImport is {} eigrpRip)
        {
            sb.Append($"\nrouter eigrp {eigrp}\n redistribute rip");
            if(eigrpRip.Seed!=null)sb.Append(" metric ").Append(string.Join(" ",eigrpRip.Seed));
            if(eigrpRip.RouteMap.Length>0)sb.Append(" route-map ").Append(eigrpRip.RouteMap);
        }
        if(eigrp>0&&f.EigrpIsisImport is {} eigrpIsis)
        {
            sb.Append($"\nrouter eigrp {eigrp}\n redistribute isis");
            if(eigrpIsis.IsisTag.Length>0)sb.Append(' ').Append(eigrpIsis.IsisTag);
            if(eigrpIsis.Seed!=null)sb.Append(" metric ").Append(string.Join(" ",eigrpIsis.Seed));
            if(eigrpIsis.RouteMap.Length>0)sb.Append(" route-map ").Append(eigrpIsis.RouteMap);
        }
        var o=f.OspfEigrpImport;var e=f.EigrpOspfImport;
        if(ospf>0&&o.Source>0){sb.Append($"\nrouter ospf {ospf}\n redistribute eigrp {o.Source}"+(o.Subnets?" subnets":"")+$" metric {o.Metric} metric-type {o.MetricType}");if(o.TagConfigured||o.Tag!=0)sb.Append(" tag "+o.Tag);if(o.RouteMap.Length>0)sb.Append(" route-map "+o.RouteMap);}
        if(eigrp>0&&(e.Source>0||f.EigrpDefaultMetric!=null)){sb.Append($"\nrouter eigrp {eigrp}");if(f.EigrpDefaultMetric!=null)sb.Append("\n default-metric "+string.Join(" ",f.EigrpDefaultMetric));if(e.Source>0){sb.Append("\n redistribute ospf "+e.Source);if(e.Seed!=null)sb.Append(" metric "+string.Join(" ",e.Seed));if(e.ExplicitMatch){sb.Append(" match");if((e.OspfTypes&1)!=0)sb.Append(" internal");if((e.OspfTypes&6)!=0){sb.Append(" external");if((e.OspfTypes&2)!=0)sb.Append(" 1");if((e.OspfTypes&4)!=0)sb.Append(" 2");}}if(e.RouteMap.Length>0)sb.Append(" route-map "+e.RouteMap);}}
    }
}


