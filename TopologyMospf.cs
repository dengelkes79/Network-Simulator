using System;
using System.Collections.Generic;
using System.Linq;
namespace CertExamStudio_V2._0;

// Explicit educational MOSPF subset: static router-local group membership and
// source-rooted, pruned intra-area SPF trees. No IGMP, PIM or inter-area multicast.
internal static class TopologyMospf
{
    internal sealed record Member(TopologyDevice Device,string Port,int Area,string Group);
    internal static bool Group(string value)=>TopologyStaticRouting.ParseIp(value,out uint ip)&&ip>=0xe0000100&&ip<=0xefffffff;
    internal static IEnumerable<Member> Members(NetworkTopologyData t)
    {
        foreach(var d in t.Devices.Where(d=>d.Cli.OspfEnabled&&d.Cli.RoutingFeatures.OspfExtensions.Mospf&&!d.Cli.IsBooting))
        foreach(var p in d.Cli.RoutingFeatures.OspfExtensions.Groups)
        {
            if(!d.Cli.Running.TryGetValue(p.Key,out var c)||!c.AdminUp||!TopologyOspfRouting.Active(d,p.Key,c.Address,out int area)||
                !p.Key.StartsWith("Loopback",StringComparison.OrdinalIgnoreCase)&&!TopologyLinkRuntime.IsOperational(t,d,p.Key))continue;
            foreach(string group in p.Value.Where(Group).Distinct())yield return new(d,p.Key,area,group);
        }
    }
    internal static HashSet<string> Reach(TopologyDevice source,int area,NetworkTopologyData t)
    {
        var result=new HashSet<string>();var todo=new Queue<TopologyDevice>();todo.Enqueue(source);
        while(todo.TryDequeue(out var d))
        {if(!d.Cli.RoutingFeatures.OspfExtensions.Mospf||d.Cli.IsBooting||!result.Add(d.Id))continue;
            foreach(var e in TopologyOspfRouting.Nearest(d,t,area,true,false))todo.Enqueue(e.Peer);}
        return result;
    }
    internal static string Show(TopologyDevice d,NetworkTopologyData t)=>"MOSPF static group database (intra-area simulation; no IGMP)\n"+
        string.Join("\n",Members(t).Where(m=>Reach(d,m.Area,t).Contains(m.Device.Id)).Select(m=>$"Group {m.Group} area {m.Area} member {m.Device.DisplayHostname}/{m.Port}"));
    internal static string Probe(TopologyDevice source,NetworkTopologyData t,string address,string group)
    {
        if(!Group(group)||!TopologyStaticRouting.ParseIp(address,out uint src))return "% Invalid source or multicast group.";
        var local=source.Cli.Running.FirstOrDefault(p=>p.Value.Address==address&&p.Value.AdminUp&&TopologyOspfRouting.Active(source,p.Key,address,out _));
        if(local.Value==null||!source.Cli.OspfEnabled||!source.Cli.RoutingFeatures.OspfExtensions.Mospf||source.Cli.IsBooting||
            !local.Key.StartsWith("Loopback",StringComparison.OrdinalIgnoreCase)&&!TopologyLinkRuntime.IsOperational(t,source,local.Key))
            return "% Source must be an up local OSPF interface on a MOSPF-enabled router.";
        TopologyOspfRouting.Active(source,local.Key,address,out int area);
        var queue=new PriorityQueue<TopologyDevice,int>();var costs=new Dictionary<string,int>{{source.Id,0}};
        var parents=new Dictionary<string,(TopologyDevice Parent,string Port,string Remote)>();queue.Enqueue(source,0);
        while(queue.TryDequeue(out var d,out int distance))
        {
            if(costs[d.Id]!=distance)continue;
            foreach(var edge in TopologyOspfRouting.Nearest(d,t,area,true,false).OrderBy(e=>e.Peer.Id,StringComparer.Ordinal))
            {
                if(!edge.Peer.Cli.RoutingFeatures.OspfExtensions.Mospf)continue;
                var cfg=d.Cli.Running[edge.Local];TopologyStaticRouting.ParseIp(cfg.Address,out uint sendIp);
                TopologyStaticRouting.ParseIp(group,out uint destination);
                if(!TopologyAccessLists.Permit(d,edge.Local,false,new(src,destination,"udp",5000,5000))||
                    !TopologyAccessLists.Permit(edge.Peer,edge.Remote,true,new(src,destination,"udp",5000,5000)))continue;
                int proposed=distance+TopologyOspfRouting.Cost(d,edge.Local);
                if(costs.TryGetValue(edge.Peer.Id,out int old)&&old<=proposed)continue;
                costs[edge.Peer.Id]=proposed;parents[edge.Peer.Id]=(d,edge.Local,edge.Remote);queue.Enqueue(edge.Peer,proposed);
            }
        }
        var members=Members(t).Where(m=>m.Area==area&&m.Group==group&&costs.ContainsKey(m.Device.Id)).ToArray();
        var used=new HashSet<string>();
        foreach(var member in members)
        {
            var child=member.Device;
            while(child.Id!=source.Id&&parents.TryGetValue(child.Id,out var p))
            {
                if(used.Add(p.Parent.Id+"|"+p.Port+"|"+child.Id))
                {
                    ProtocolEventJournal.Record(t,p.Parent,"MOSPF",$"forward source {address} group {group} on {p.Port} -> {child.DisplayHostname}/{p.Remote}; pruned source tree area {area}");
                    SimulatedSpanJournal.Observe(t,p.Parent,p.Port,child,p.Remote,"MOSPF",address,group,"synthetic multicast probe; intra-area source tree, not a wire packet");
                }
                child=p.Parent;
            }
            ProtocolEventJournal.Record(t,member.Device,"MOSPF",$"delivered source {address} group {group} member {member.Port}; area {area}");
        }
        ProtocolEventJournal.Record(t,source,"MOSPF",$"probe source {address} group {group}; delivered members {members.Length}; area {area}");
        return $"MOSPF simulated probe source {address} group {group}; area {area}\nDelivered members: {members.Length}\n"+
            string.Join("\n",members.Select(m=>$"{m.Device.DisplayHostname}/{m.Port} cost {costs[m.Device.Id]}"));
    }
}
