using System;
using System.Collections.Generic;
using System.Linq;

namespace CertExamStudio_V2._0
{
    // Modeled state observations, not wire packets. Export, reception and RIB
    // installation are separate facts and must never share an "installed" label.
    internal static class TopologyRedistributionObservation
    {
        internal sealed record State(TopologyDevice Device,string Present,string Absent);
        internal static Dictionary<string,State> Capture(NetworkTopologyData topology)
        {
            var result=new Dictionary<string,State>(StringComparer.OrdinalIgnoreCase);
            var tables=BgpRoutingR82.Tables(topology);
            foreach(var device in topology.Devices.Where(d=>!d.Cli.IsBooting))
            {
                foreach(var route in tables.GetValueOrDefault(device.Id,new()).Values.Where(r=>r.OspfRedistributed||
                    r.RedistributionPath.Contains(TopologyIgpRedistribution.RipOrigin) ||
                    r.RedistributionPath.Contains(TopologyIgpRedistribution.IsisOrigin)))
                {
                    string protocol = route.OspfRedistributed ? "OSPF" :
                        route.RedistributionPath.Contains(TopologyIgpRedistribution.IsisOrigin) ? "IS-IS" : "RIP";
                    string prefix = protocol + " -> BGP " + route.Prefix;
                    if(route.Local)
                        result["export|"+device.Id+"|"+route.Prefix]=new(device,
                            prefix+" export originated locally",prefix+" local export withdrawn");
                    else
                    {
                        var origin=topology.Devices.FirstOrDefault(d=>d.Id==route.SourceId);
                        string originName=!string.IsNullOrWhiteSpace(origin?.Cli.Hostname) ? origin.Cli.Hostname : origin?.Name??route.SourceId;
                        string detail=prefix+" received via "+route.NextHop+" (origin "+originName+")";
                        string attributes = route.OspfRedistributed ? "" :
                            " AS path " + string.Join(" ",route.AsPath) + " MED " + route.Metric;
                        detail += attributes;
                        result["receive|"+device.Id+"|"+route.Prefix+"|"+route.SourceId+"|"+route.NextHop+attributes]=new(device,
                            detail+" selected in BGP table",detail+" no longer selected in BGP table");
                    }
                }
                var ospfExternal = device.Cli.OspfEnabled
                    ? TopologyOspfRouting.External(device, topology).ToArray()
                    : Array.Empty<TopologyOspfRouting.ExternalRoute>();
                var igpExternal = device.Cli.EigrpEnabled
                    ? TopologyIgpRedistribution.Eigrp(device, topology).ToArray()
                    : Array.Empty<TopologyIgpRedistribution.External>();
                var bgpExternal = device.Cli.EigrpEnabled
                    ? TopologyEigrpExternalR84f.Learned(device, topology).ToArray()
                    : Array.Empty<TopologyEigrpExternalR84f.External>();
                var installed = ospfExternal.Length > 0 || igpExternal.Length > 0 || bgpExternal.Length > 0 ||
                    device.Cli.RipEnabled ? TopologyStaticRouting.Routes(device, topology).ToList() : new();
                foreach(var route in installed.Where(r=>r.Code=='X'))
                {
                    var sources=igpExternal.Where(r=>r.Network==route.Network&&r.Mask==route.Mask&&
                        r.NextHop==route.NextHop&&r.Port==route.Port&&r.Metric==route.Metric)
                        .Select(r=>(Protocol:r.History?.Contains(TopologyIgpRedistribution.IsisOrigin)==true?"IS-IS":r.History?.Contains(TopologyIgpRedistribution.RipOrigin)==true?"RIP":"OSPF",r.Tag));
                    if(bgpExternal.Any(r=>r.Network==route.Network&&r.Mask==route.Mask&&r.NextHop==route.NextHop&&r.Port==route.Port&&r.Metric==route.Metric))
                        sources=sources.Append(("BGP",0u));
                    foreach(var (protocol,tag) in sources.Distinct())
                    {
                        string detail=protocol+" -> EIGRP D EX "+TopologyStaticRouting.Format(route.Network)+"/"+System.Numerics.BitOperations.PopCount(route.Mask)+" via "+TopologyStaticRouting.Format(route.NextHop)+" metric "+route.Metric+" tag "+tag;
                        result["eigrp|"+device.Id+"|"+detail]=new(device,detail+" installed in routing table",detail+" withdrawn from routing table");
                    }
                }
                var ripInstalled=installed.Where(r=>r.Code=='R').ToArray();
                if(ripInstalled.Length>0)
                    foreach(var route in TopologyRipRouting.Learned(device,topology).Where(r=>r.Origin is "EIGRP" or "BGP" or "OSPF" or "IS-IS"))
                    {
                        if(!ripInstalled.Any(r=>r.Network==route.Network&&r.Mask==route.Mask&&
                            r.NextHop==route.NextHop&&r.Port==route.Port&&r.Metric==route.Distance))continue;
                        string prefix=TopologyStaticRouting.Format(route.Network)+"/"+System.Numerics.BitOperations.PopCount(route.Mask);
                        string detail=route.Origin+" -> RIP "+prefix+" via "+TopologyStaticRouting.Format(route.NextHop)+" metric "+route.Distance;
                        result["rip|"+device.Id+"|"+detail]=new(device,detail+" installed in routing table",detail+" withdrawn from routing table");
                    }
                foreach (string detail in TopologyIsisRouting.RedistributionAdvertisements(device, topology))
                    result["isis-export|" + device.Id + "|" + detail] = new(device,
                        detail + " export originated locally", detail + " local export withdrawn");
                if(device.Cli.OspfEnabled)
                    foreach(var route in installed.Where(r=>r.Code is 'E' or 'F' or 'N' or 'M'))
                    {
                        string prefix=TopologyStaticRouting.Format(route.Network)+"/"+System.Numerics.BitOperations.PopCount(route.Mask);
                        bool originatedDefault=route.Mask==0&&ospfExternal.Any(r=>!r.BgpRedistributed&&r.Mask==0&&r.NextHop==route.NextHop&&r.Port==route.Port);
                        var external=ospfExternal.Where(r=>r.Network==route.Network&&r.Mask==route.Mask&&r.NextHop==route.NextHop&&r.Port==route.Port).ToList();
                        string source=originatedDefault?"OSPF default-information ":
                            external.Any(r=>r.RedistributionPath.Contains(TopologyIgpRedistribution.IsisOrigin))?"IS-IS -> OSPF ":
                            external.Any(r=>r.RedistributionPath.Contains(TopologyIgpRedistribution.RipOrigin))?"RIP -> OSPF ":
                            external.Any(r=>!r.BgpRedistributed&&r.RedistributionPath.Count>0)?"EIGRP -> OSPF ":
                            external.Any(r=>r.BgpRedistributed)?"BGP -> OSPF ":"OSPF external ";
                        string detail=source+prefix+" ("+(route.Code is 'N' or 'M'?"N":"E")+(route.Code is 'E' or 'N'?1:2)+") via "+TopologyStaticRouting.Format(route.NextHop)+" metric "+route.Metric+" tag "+(external.FirstOrDefault()?.Tag??0);
                        result["rib|"+device.Id+"|"+detail]=new(device,detail+" installed in routing table",detail+" removed from routing table");
                    }
            }
            return result;
        }
    }
}



