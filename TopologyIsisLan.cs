using System;
using System.Collections.Generic;
using System.Linq;
using System.Runtime.CompilerServices;

namespace CertExamStudio_V2._0;

internal static partial class TopologyIsisRouting
{
    private sealed class EcmpObservations { internal Dictionary<string,(TopologyDevice Device,string Prefix,string Hops)> Routes=new(); }
    private static readonly ConditionalWeakTable<NetworkTopologyData,EcmpObservations> EcmpHistory=new();
    private static void ObserveEqualCost(NetworkTopologyData topology)
    {
        var history=EcmpHistory.GetValue(topology,_=>new());
        var current=new Dictionary<string,(TopologyDevice Device,string Prefix,string Hops)>();
        foreach(var d in topology.Devices.Where(d=>d.PoweredOn&&!d.Cli.IsBooting&&d.Cli.RoutingFeatures.Isis.Enabled))
        foreach(var group in TopologyStaticRouting.Routes(d,topology).Where(r=>r.Code=='i').GroupBy(r=>(r.Network,r.Mask)))
        {
            string prefix=TopologyStaticRouting.Format(group.Key.Network)+"/"+System.Numerics.BitOperations.PopCount(group.Key.Mask);
            string hops=string.Join(", ",group.OrderBy(r=>r.NextHop).ThenBy(r=>r.Port,StringComparer.Ordinal).Select(r=>TopologyStaticRouting.Format(r.NextHop)+"/"+r.Port+" metric "+r.Metric+" "+r.IsisLevel));
            string key=d.Id+"|"+prefix;current[key]=(d,prefix,hops);
            if(!history.Routes.TryGetValue(key,out var old)||old.Hops!=hops)
                ProtocolEventJournal.Record(topology,d,"IS-IS",$"IPv4 path set {(old.Device==null?"ADDED":"CHANGED")} {prefix}; {group.Count()} installed next hop(s): {hops}; limit {MaximumPaths(d)}; simulated ECMP");
        }
        foreach(var pair in history.Routes.Where(p=>!current.ContainsKey(p.Key)))ProtocolEventJournal.Record(topology,pair.Value.Device,"IS-IS",$"IPv4 path set WITHDRAWN {pair.Value.Prefix}; simulated ECMP");
        history.Routes=current;
    }
    internal sealed record LanMember(TopologyDevice Device,string Port,string SystemId,string Snpa,int Priority);
    internal sealed record LanView(string Level,string Port,LanMember Dis,string Pseudonode,LanMember[] Members);
    private sealed class LanObservations
    {
        internal Dictionary<string,(TopologyDevice Device,string Port,string Level,string Winner,string Pseudonode,string Members)> Views=new();
    }
    private static readonly ConditionalWeakTable<NetworkTopologyData,LanObservations> LanHistory=new();
    internal static int LanPriority(TopologyDevice d,string port,string level)
    {
        var c=d.Cli.Running[port];return (level=="L1"?c.IsisPriorityL1:c.IsisPriorityL2)??64;
    }
    private static LanMember Member(TopologyDevice d,string port,string level)
    {
        Info(d,out var info);
        string mac=new(d.MacAddressFor(port).Where(Uri.IsHexDigit).Select(char.ToUpperInvariant).ToArray());
        return new(d,port,info.SystemId,mac,LanPriority(d,port,level));
    }
    internal static List<LanView> LanViews(TopologyDevice source,NetworkTopologyData topology)
    {
        var views=new List<LanView>();
        if(!Info(source,out var info))return views;
        foreach(var p in source.Cli.Running.OrderBy(x=>x.Key,StringComparer.OrdinalIgnoreCase))
        {
            if(!p.Value.IsisEnabled||p.Value.IsisPointToPoint||p.Key.StartsWith("Loopback",StringComparison.OrdinalIgnoreCase)||
                !PortUp(source,p.Key,topology,out _)||!TopologyStaticRouting.ParseIp(p.Value.Address,out uint ip)||ip==0)continue;
            var levels=PortLevels(source,p.Value);
            foreach(string level in new[]{"L1","L2"})
            {
                if(level=="L1"? !info.Level1||!levels.L1 : !info.Level2||!levels.L2)continue;
                var members=new[]{Member(source,p.Key,level)}.Concat(Edges(source,topology,level).Where(e=>e.Local==p.Key)
                    .Select(e=>Member(e.Peer,e.Remote,level)))
                    .DistinctBy(x=>(x.Device.Id,x.Port)).OrderByDescending(x=>x.Priority)
                    .ThenByDescending(x=>x.Snpa,StringComparer.Ordinal).ThenByDescending(x=>x.SystemId,StringComparer.Ordinal)
                    .ThenBy(x=>x.Device.Id,StringComparer.Ordinal).ThenBy(x=>x.Port,StringComparer.Ordinal).ToArray();
                var dis=members[0];
                // Stable nonzero local circuit ID for the simulated LAN LSP ID.
                var ports=dis.Device.Cli.Running.Keys.Where(x=>!x.StartsWith("Loopback",StringComparison.OrdinalIgnoreCase)).OrderBy(x=>x,StringComparer.OrdinalIgnoreCase).ToArray();
                int circuit=Array.IndexOf(ports,dis.Port)+1;
                views.Add(new(level,p.Key,dis,dis.SystemId+"."+circuit.ToString("X2")+"-00",members));
            }
        }
        return views;
    }
    internal static string LanInterfaceSummary(TopologyDevice source,string port,NetworkTopologyData? topology)
    {
        if(!source.Cli.Running.TryGetValue(port,out var cfg)||!cfg.IsisEnabled)return "";
        if(cfg.IsisPointToPoint)return "\nIS-IS network type: point-to-point; no DIS or LAN pseudonode.";
        string summary="\nIS-IS network type: broadcast LAN (simulated)";
        if(topology==null)return summary;
        if(PacketEnabled(topology))
        {
            PacketTick(topology);
            var runtime=PacketStates.GetOrCreateValue(topology);
            if(runtime.Blocked.Length>0)return summary+"\n"+runtime.Blocked;
            var links=PacketLinks(topology,runtime);
            var circuits=links.Where(l=>l.Lan&&l.From.Device==source&&l.Port==port).DistinctBy(l=>l.From.Level);
            var roles=circuits.Select(local=>$"{local.From.LevelName} packet DIS/pseudonode {PacketLanDis(local,links,runtime.Clock())}; local priority {LanPriority(source,port,local.From.LevelName)}");
            return summary+"\n"+string.Join("\n",roles.DefaultIfEmpty("No active packet LAN circuit."));
        }
        var views=LanViews(source,topology).Where(v=>v.Port==port).ToArray();
        if(views.Length==0)return summary+"\nNo eligible LAN election on this interface.";
        foreach(var v in views)
            summary+=$"\n{v.Level} priority {LanPriority(source,port,v.Level)}; local SNPA {source.MacAddressFor(port)}; DIS {v.Dis.Device.DisplayHostname} ({v.Dis.Port}); DIS SNPA {v.Dis.Device.MacAddressFor(v.Dis.Port)}; pseudonode {v.Pseudonode}; members {v.Members.Length}; no backup DIS";
        return summary;
    }
    private static IEnumerable<(string Level, string Id)> PseudonodeDatabase(TopologyDevice source, NetworkTopologyData topology,
        HashSet<string> l1, HashSet<string> l2, HashSet<(string Port, string Level)> liveLans)
    {
        foreach (var device in topology.Devices)
        foreach (var view in LanViews(device, topology))
        {
            var reachable = view.Level == "L1" ? l1 : l2;
            if (device == source && liveLans.Contains((view.Port, view.Level))) continue;
            if (reachable.Contains(device.Id) && reachable.Contains(view.Dis.Device.Id))
                yield return (view.Level, view.Pseudonode.Replace(".", "").Replace("-", ""));
        }
    }
    private static void ObserveLan(NetworkTopologyData topology)
    {
        var history=LanHistory.GetValue(topology,_=>new());
        var current=new Dictionary<string,(TopologyDevice Device,string Port,string Level,string Winner,string Pseudonode,string Members)>();
        foreach(var d in topology.Devices)
        foreach(var v in LanViews(d,topology))
        {
            string key=d.Id+"|"+v.Port+"|"+v.Level;
            string winner=v.Dis.Device.Id+"/"+v.Dis.Port;
            string members=string.Join(",",v.Members.OrderBy(m=>m.Device.Id,StringComparer.Ordinal).ThenBy(m=>m.Port,StringComparer.Ordinal).Select(m=>m.Device.Id+"/"+m.Port));
            current[key]=(d,v.Port,v.Level,winner,v.Pseudonode,members);
            if(!history.Views.TryGetValue(key,out var old)||old.Winner!=winner||old.Pseudonode!=v.Pseudonode)
                ProtocolEventJournal.Record(topology,d,"IS-IS",$"{v.Level} LAN DIS {(old.Device==null?"ELECTED":"CHANGED")} on {v.Port}: {v.Dis.Device.DisplayHostname}/{v.Dis.Port}; pseudonode {v.Pseudonode} {(old.Device==null?"ADDED":"REPLACED")}; preemptive priority/SNPA election; simulated");
            else if(old.Members!=members)
                ProtocolEventJournal.Record(topology,d,"IS-IS",$"{v.Level} LAN pseudonode {v.Pseudonode} UPDATED on {v.Port}; membership changed; simulated");
        }
        foreach(var p in history.Views.Where(x=>!current.ContainsKey(x.Key)))
            ProtocolEventJournal.Record(topology,p.Value.Device,"IS-IS",$"{p.Value.Level} LAN pseudonode {p.Value.Pseudonode} WITHDRAWN on {p.Value.Port}; local LAN eligibility lost; simulated");
        history.Views=current;
    }
}

public sealed partial class TopologyCliEngine
{
    private IEnumerable<string[]> IsisLanGrammar(int mode)
    {
        if(mode==13&&!IsNxos||mode==25&&IsNxos)
        {
            var forms=new List<string>{"maximum-paths <value>","no maximum-paths"};
            if(IsNxos)foreach(var direction in new[]{"level-1 into level-2","level-2 into level-1"})foreach(var prefix in new[]{"","no "})
            {forms.Add(prefix+"distribute "+direction+" all");forms.Add(prefix+"distribute "+direction+" route-map <name>");}
            return forms.Select(s=>s.Split(' '));
        }
        if(mode!=3)return Array.Empty<string[]>();
        var rules=new List<string>{"isis priority <value> level-1","isis priority <value> level-2","no isis priority level-1","no isis priority level-2"};
        if(!IsNxos)rules.AddRange(new[]{"isis priority <value>","no isis priority"});
        return rules.Select(s=>s.Split(' '));
    }
    private bool ExecuteIsisLan(string[] tokens,out string response)
    {
        response="";
        if((_mode==13&&!IsNxos||_mode==25&&IsNxos)&&(tokens[0]=="maximum-paths"||tokens[0]=="no"&&tokens.Length>1&&tokens[1]=="maximum-paths"))
        {
            bool reset=tokens[0]=="no";int limit=IsNxos?64:16;
            if(reset&&tokens.Length==2)SelectedIsisProcess.MaximumPaths=null;
            else if(!reset&&tokens.Length==2&&int.TryParse(tokens[1],out int n)&&n>=1&&n<=limit)SelectedIsisProcess.MaximumPaths=n;
            else {response=$"% IS-IS maximum-paths must be 1 through {limit}.";return true;}
            ConfigurationChanged?.Invoke();return true;
        }
        if(_mode!=3)return false;
        bool no=tokens[0]=="no";var t=no?tokens.Skip(1).ToArray():tokens;
        if(t.Length<2||t[0]!="isis"||t[1]!="priority")return false;
        if(_device.Kind is not ("Router" or "Layer3Switch")){response="% IS-IS priority requires a router or Layer 3 switch.";return true;}
        int? value=null;
        if(!no){if(t.Length<3||!int.TryParse(t[2],out int n)||n<0||n>127){response="% IS-IS priority must be 0 through 127.";return true;}value=n;}
        if(!_state.Running.TryGetValue(_iface,out var cfg)){response="% Interface not found.";return true;}
        string level=t.Last();
        if(level!="level-2")cfg.IsisPriorityL1=value;
        if(level!="level-1")cfg.IsisPriorityL2=value;
        ConfigurationChanged?.Invoke();return true;
    }
}
