using System;
using System.Collections.Generic;
using System.Linq;
using System.Runtime.CompilerServices;
namespace CertExamStudio_V2._0;

// Read-only projections of the existing OSPF graph/external database. Not a new
// flooding engine: no wire sequences, acknowledgments or LSA age are fabricated.
internal static class TopologyOspfLsaObservation
{
    internal sealed record State(TopologyDevice Observer,int Type,string Identity,string Value,string Detail);
    private sealed class Runtime {internal Dictionary<string,State> Previous=new();internal DateTime Next;}
    private static readonly ConditionalWeakTable<NetworkTopologyData,Runtime> States=new();
    private static bool Up(TopologyDevice d,string port,NetworkTopologyData t)=>!d.Cli.IsBooting&&d.Cli.Running[port].AdminUp&&
        (port.StartsWith("Loopback",StringComparison.OrdinalIgnoreCase)||TopologyLinkRuntime.IsOperational(t,d,port));
    internal static Dictionary<string,State> Capture(NetworkTopologyData t)
    {
        using var discovery = TopologyOspfBroadcast.BeginDiscoveryPassIfNeeded(t);
        var result=new Dictionary<string,State>();
        void Add(TopologyDevice observer,int type,string id,string value,string detail)
        {string key=observer.Id+"|"+type+"|"+id;result[key]=new(observer,type,id,value,"LSA Type "+type+" "+detail);}
        foreach(var d in t.Devices.Where(d=>d.Cli.OspfEnabled&&!d.Cli.IsBooting))
        {
            foreach(int area in TopologyOspfAreaPolicy.Areas(d,t))
            {
                var reached=new HashSet<string>();var todo=new Queue<TopologyDevice>();todo.Enqueue(d);
                while(todo.Count>0)
                {
                    var origin=todo.Dequeue();if(!reached.Add(origin.Id))continue;
                    var edges=TopologyOspfRouting.Nearest(origin,t,area,requireFull:true).ToArray();
                    foreach(var edge in edges)todo.Enqueue(edge.Peer);
                    var ports=origin.Cli.Running.Where(p=>Up(origin,p.Key,t)&&TopologyOspfRouting.Active(origin,p.Key,p.Value.Address,out int a)&&a==area).OrderBy(p=>p.Key).ToArray();
                    string links=string.Join(", ",ports.Select(p=>p.Key+" "+p.Value.Address+" "+p.Value.Mask+" cost "+TopologyOspfRouting.Cost(origin,p.Key)));
                    string neighbors=string.Join(",",edges.Select(e=>TopologyOspfRouting.RouterId(e.Peer)).Distinct().OrderBy(x=>x));
                    string rid=TopologyOspfRouting.RouterId(origin);
                    Add(d,1,area+"|"+origin.Id,links+"|"+neighbors,"Router area "+area+" advertising router "+rid+"; links ["+links+"]; FULL peers ["+neighbors+"]");
                    foreach(var p in ports.Where(p=>!p.Key.StartsWith("Loopback",StringComparison.OrdinalIgnoreCase)&&TopologyOspfBroadcast.Type(origin,p.Key) is "broadcast" or "non-broadcast"))
                    {
                        var dr=TopologyOspfBroadcast.Designated(origin,p.Key,t);
                        if(dr==null||dr.Device.Id!=origin.Id||dr.Port!=p.Key)continue;
                        var members=edges.Where(e=>e.Local==p.Key).Select(e=>TopologyOspfRouting.RouterId(e.Peer)).Append(rid).Distinct().OrderBy(x=>x).ToArray();
                        if(members.Length<2)continue;
                        string attached=string.Join(",",members);
                        Add(d,2,area+"|"+p.Value.Address,p.Value.Mask+"|"+attached,"Network area "+area+" link-state ID "+p.Value.Address+" advertising router "+rid+" mask "+p.Value.Mask+"; attached ["+attached+"]");
                    }
                }
            }
            foreach(var r in TopologyOspfInterArea.Learned(d,t))
            {
                string prefix=TopologyStaticRouting.Format(r.Network)+"/"+System.Numerics.BitOperations.PopCount(r.Mask);
                string via=TopologyStaticRouting.Format(r.NextHop)+" on "+r.Port;
                Add(d,3,prefix+"|"+via,r.Cost.ToString(),"Summary network "+prefix+" cost "+r.Cost+" via "+via+" (inter-area reachability projection)");
            }
            // Type 4 describes a remote ASBR, not the external prefix itself.
            var external=TopologyOspfRouting.External(d,t,database:true).ToArray();
            foreach(int area in TopologyOspfAreaPolicy.Areas(d,t).Where(a=>TopologyOspfAreaPolicy.Kind(d,a)==""))
            {
                var local=new HashSet<string>();var queue=new Queue<TopologyDevice>();queue.Enqueue(d);
                while(queue.TryDequeue(out var next))
                {if(!local.Add(next.Id))continue;foreach(var edge in TopologyOspfRouting.Nearest(next,t,area,true))queue.Enqueue(edge.Peer);}
                foreach(string asbr in external.Where(e=>e.LsaType==5).Select(e=>e.AsbrId).Distinct())
                {
                    if(t.Devices.Any(x=>local.Contains(x.Id)&&TopologyOspfRouting.RouterId(x)==asbr))continue;
                    foreach(var abr in t.Devices.Where(x=>local.Contains(x.Id)&&TopologyOspfAreaPolicy.Areas(x,t).Contains(0)&&TopologyOspfAreaPolicy.Areas(x,t).Any(a=>a!=0)))
                    {
                        var origin=t.Devices.FirstOrDefault(x=>TopologyOspfRouting.RouterId(x)==asbr);
                        if(origin==null||!TopologyOspfRouting.PathsToAsbrs(abr,t).TryGetValue(origin.Id,out var paths))continue;
                        var path=paths.Where(p=>p.OriginArea!=area).OrderBy(p=>p.Cost).FirstOrDefault();if(path==null)continue;
                        string rid=TopologyOspfRouting.RouterId(abr);
                        Add(d,4,area+"|"+rid+"|"+asbr,path.Cost.ToString(),$"ASBR summary area {area} ASBR {asbr} advertising router {rid}; metric {path.Cost}");
                    }
                }
            }
            foreach(var member in TopologyMospf.Members(t))
                if(TopologyMospf.Reach(d,member.Area,t).Contains(member.Device.Id))
                    Add(d,6,member.Area+"|"+member.Device.Id+"|"+member.Group,member.Port,
                        $"Group Membership area {member.Area} group {member.Group} advertising router {TopologyOspfRouting.RouterId(member.Device)}; router member {member.Device.DisplayHostname}/{member.Port}; static intra-area MOSPF");
            foreach(var r in external)
            {
                string prefix=TopologyStaticRouting.Format(r.Network)+"/"+System.Numerics.BitOperations.PopCount(r.Mask);
                string value=$"E{r.Type} metric {r.Metric-(r.Type==1?r.InternalCost:0)} tag {r.Tag} forwarding {r.ForwardAddress} translator {r.Translator}";
                Add(d,r.LsaType,r.Area+"|"+r.AsbrId+"|"+prefix,value,
                    (r.LsaType==7?"NSSA External area "+r.Area:"AS External")+" "+prefix+" advertising router "+r.AsbrId+"; "+value);
            }
        }
        return result;
    }
    internal static void ResetCapture(NetworkTopologyData topology) => States.Remove(topology);

    internal static void Poll(NetworkTopologyData t, bool force = false,
        Func<Dictionary<string, State>>? capture = null)
    {
        var state=States.GetOrCreateValue(t);if(!force&&DateTime.UtcNow<state.Next)return;state.Next=DateTime.UtcNow.AddSeconds(1);
        var current = capture?.Invoke() ?? Capture(t);
        foreach(var p in state.Previous.Where(p=>!current.ContainsKey(p.Key)))
            ProtocolEventJournal.Record(t,p.Value.Observer,"OSPF-LSA",p.Value.Detail+"; withdrawn from modeled database view");
        foreach(var p in current)
            if(!state.Previous.TryGetValue(p.Key,out var old)||old.Value!=p.Value.Value)
                ProtocolEventJournal.Record(t,p.Value.Observer,"OSPF-LSA",p.Value.Detail+(old==null?"; observed in modeled database view":"; changed in modeled database view"));
        state.Previous=current;
    }
}
