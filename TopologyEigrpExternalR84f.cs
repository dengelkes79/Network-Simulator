// CERTEXAM_R84F_BGP_TO_EIGRP_EXTERNAL
using System;
using System.Collections.Generic;
using System.Linq;
namespace CertExamStudio_V2._0
{
    // Converged-state educational external EIGRP route model (not a DUAL packet FSM).
    internal static class TopologyEigrpExternalR84f
    {
        internal sealed class External
        {
            internal uint Network, Mask, NextHop;
            internal string Port = "";
            internal int Metric;
            internal uint Tag=0;
            internal List<string> History=new();
        }
        internal static IEnumerable<External> Learned(TopologyDevice target,NetworkTopologyData topology)
        {
            if(target.Cli?.EigrpEnabled!=true)yield break;
            var winners=new Dictionary<(uint,uint),External>();
            foreach(var boundary in topology.Devices)
            {
                var s=boundary.Cli;
                if(s?.EigrpEnabled!=true || s.RoutingFeatures.EigrpStub || !s.BgpEnabled || !s.EigrpRedistributeBgp ||
                    s.EigrpAs!=target.Cli.EigrpAs || s.EigrpRedistributeBgpAs!=s.BgpAs)continue;
                // Only externally learned BGP paths, never locally EIGRP-originated routes.
                var prefixes=BgpRoutingR82.Best(boundary,topology).Values.Where(r=>!r.Local&&!r.Ibgp)
                    .Where(r=>!topology.Devices.Any(d=>d.Id==r.SourceId && d.Cli?.EigrpEnabled==true && d.Cli.EigrpAs==s.EigrpAs)).ToArray();
                if(prefixes.Length==0)continue;
                foreach(var route in prefixes)
                {
                    var a=route.Prefix.Split('/');
                    if(a.Length!=2||!TopologyStaticRouting.ParseIp(a[0],out uint ip)||!int.TryParse(a[1],out int bits)||bits<0||bits>32)continue;
                    uint mask=bits==0?0:0xffffffffu<<(32-bits);var key=(ip&mask,mask);
                    var seed=new[]{s.EigrpBgpBandwidth,s.EigrpBgpDelay,s.EigrpBgpReliability,s.EigrpBgpLoad,s.EigrpBgpMtu};
                    var path=TopologyEigrpExternalMetric.Path(boundary,target,topology,key.Item1,key.Item2,seed);if(path==null)continue;
                    int metric=path.Value.Metric;
                    if(!winners.TryGetValue(key,out var old)||metric<old.Metric)winners[key]=new(){Network=key.Item1,Mask=mask,NextHop=path.Value.NextHop,Port=path.Value.Port,Metric=metric,History=route.RedistributionPath.ToList()};
                }
            }
            foreach(var route in winners.OrderBy(x=>x.Key.Item1).ThenBy(x=>x.Key.Item2).Select(x=>x.Value))
                yield return route;
        }
    }
}

