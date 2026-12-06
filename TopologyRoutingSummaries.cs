using System;
using System.Collections.Generic;
using System.Linq;

namespace CertExamStudio_V2._0;
internal static class TopologyRoutingSummaries
{
    internal static List<TopologyStaticRouting.RouteEntry> Local(TopologyDevice d,NetworkTopologyData t,List<TopologyStaticRouting.RouteEntry> routes)
    {
        var answer=new List<TopologyStaticRouting.RouteEntry>();
        void Add(string network,string mask,int area,int asn,string outgoing)
        {
            TopologyStaticRouting.ParseIp(network,out uint n);TopologyStaticRouting.ParseMask(mask,out uint m);
            var components=routes.Where(r=>r.Mask>m&&(r.Network&m)==n&&r.Port!="Null0"&&
                (asn>0?(r.Code=='D'&&r.Distance==90 || r.Code=='C'&&d.Cli.Running.TryGetValue(r.Port,out var c)&&TopologyEigrpRouting.Match(d,r.Port,c.Address)):
                (r.Code=='O'||r.Code=='C')&&d.Cli.Running.TryGetValue(r.Port,out var o)&&TopologyOspfRouting.Active(d,r.Port,o.Address,out int a)&&a==area)).ToList();
            if(components.Count==0)return;
            var metrics=components.Select(c=>c.Code=='C'?(asn>0?TopologyEigrpRouting.ConnectedMetric(d.Cli.Running[c.Port]):TopologyOspfRouting.Cost(d,c.Port)):c.Metric).ToList();
            answer.Add(new(){Network=n,Mask=m,Port="Null0",Code=asn>0?'D':'O',Distance=asn>0?5:110,Metric=asn>0?metrics.Min():metrics.Max()});
        }
        if(d.Cli.OspfEnabled&&TopologyOspfAreaPolicy.Areas(d,t).Contains(0))foreach(var r in d.Cli.RoutingFeatures.OspfRanges)Add(r.Network,r.Mask,r.Area,0,"");
        if(d.Cli.EigrpEnabled)foreach(var r in d.Cli.RoutingFeatures.EigrpSummaries.Where(r=>r.As==d.Cli.EigrpAs&&TopologyBgpUnderlay.Up(d,r.Port,t)))Add(r.Network,r.Mask,0,r.As,r.Port);
        return answer.GroupBy(r=>(r.Network,r.Mask,r.Code)).Select(g=>g.First()).ToList();
    }
}
