using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.Runtime.CompilerServices;
using System.Text;

namespace CertExamStudio_V2._0;

public sealed class TopologySlaOperation
{
    public string Destination {get;set;}="";
    public string SourceInterface {get;set;}="";
    public int Frequency {get;set;}=60;
    public int Timeout {get;set;}=5000;
    public bool Scheduled {get;set;}
}
public sealed class TopologySlaSettings
{
    public Dictionary<int,TopologySlaOperation> Operations {get;set;}=new();
    public Dictionary<int,int> Tracks {get;set;}=new();
    public Dictionary<int,string> InterfaceTracks { get; set; } = new();
}
// Scheduled logical ICMP reachability through the production forward and return path.
// No host sockets; clocks, pending probes and track state are never serialized.
internal static class TopologyIpSla
{
    private sealed class Probe
    {
        internal string Signature="",Status="Pending";
        internal double Next,Deadline;
        internal bool Pending,Up;
        internal int Success,Failure;
    }
    private sealed class Runtime
    {
        internal Func<double> Now=()=>Stopwatch.GetTimestamp()/(double)Stopwatch.Frequency;
        internal readonly Dictionary<string,Probe> Probes=new();
        internal readonly Dictionary<string,bool> Tracks=new();
        internal readonly Dictionary<string,List<string>> History=new();
    }
    private static readonly ConditionalWeakTable<NetworkTopologyData,Runtime> States=new();
    [ThreadStatic] private static bool _evaluating;
    private static string Key(TopologyDevice d,int id)=>d.Id+"|"+id;
    internal static void SetClock(NetworkTopologyData t,Func<double> clock){var r=States.GetOrCreateValue(t);r.Now=clock;r.Probes.Clear();r.Tracks.Clear();}
    internal static void Reset(NetworkTopologyData t,TopologyDevice d)
    {
        var r=States.GetOrCreateValue(t);foreach(var k in r.Probes.Keys.Where(k=>k.StartsWith(d.Id+"|",StringComparison.Ordinal)).ToArray())r.Probes.Remove(k);
        foreach(var k in r.Tracks.Keys.Where(k=>k.StartsWith(d.Id+"|",StringComparison.Ordinal)).ToArray())r.Tracks.Remove(k);
    }
    internal static bool Active(TopologyDevice d, NetworkTopologyData t, int id)
    {
        if (id == 0) return true;
        Tick(t);
        return TrackState(d, t, id);
    }

    // FHRP may be resolved while an SLA probe itself is being forwarded.
    // Use the published SLA snapshot and current interface link state.
    internal static bool TrackState(TopologyDevice d, NetworkTopologyData t, int id)
    {
        var settings = d.Cli.RoutingFeatures.IpSla;
        if (settings.InterfaceTracks.TryGetValue(id, out string? port))
            return !d.Cli.IsBooting && TopologyStaticRouting.Up(d, port, t);
        return settings.Tracks.ContainsKey(id) && States.GetOrCreateValue(t).Tracks.GetValueOrDefault(Key(d, id));
    }
    internal static void Tick(NetworkTopologyData t)
    {
        if (_evaluating || TopologyGre.ResolvingUnderlay || TopologyIpsec.ResolvingUnderlay) return;
        _evaluating = true;
        try
        {
            var r=States.GetOrCreateValue(t);double now=r.Now();
            foreach(var d in t.Devices.Where(d=>d.Kind is "Router" or "Layer3Switch"))
            {
                var f=d.Cli.RoutingFeatures.IpSla;
                foreach(var pair in f.Operations)
                {
                    var op=pair.Value;string key=Key(d,pair.Key),sig=$"{op.Destination}/{op.SourceInterface}/{op.Frequency}/{op.Timeout}/{op.Scheduled}";
                    if(!r.Probes.TryGetValue(key,out var p)||p.Signature!=sig){p=new(){Signature=sig,Next=now};r.Probes[key]=p;}
                    if(d.Cli.IsBooting||!op.Scheduled||op.Destination==""){p.Up=false;p.Pending=false;p.Status="Not scheduled";continue;}
                    if(p.Pending&&now>=p.Deadline){p.Pending=false;p.Up=false;p.Failure++;p.Status="Timeout";}
                    if(!p.Pending&&now>=p.Next)
                    {
                        p.Next=now+op.Frequency;
                        bool ok=TopologyStaticRouting.CanFlow(d,t,op.Destination,"icmp",0,0,false,op.SourceInterface);
                        if(ok){p.Up=true;p.Success++;p.Status="OK";}
                        else{p.Pending=true;p.Deadline=now+op.Timeout/1000d;p.Status="Waiting for timeout";}
                    }
                }
                foreach(var track in f.Tracks)
                {
                    bool up=f.Operations.TryGetValue(track.Value,out var op)&&op.Scheduled&&!d.Cli.IsBooting&&r.Probes.GetValueOrDefault(Key(d,track.Value))?.Up==true;
                    string key=Key(d,track.Key);bool had=r.Tracks.TryGetValue(key,out bool previous);r.Tracks[key]=up;
                    if(!had||previous!=up)
                    {
                        string state=up?"Up":"Down";
                        string message=$"*{DateTime.Now.ToString("MMM d HH:mm:ss.fff",System.Globalization.CultureInfo.InvariantCulture)}: %TRACK-6-STATE: {track.Key} ip sla {track.Value} reachability {state} (simulated)";
                        if(!r.History.TryGetValue(d.Id,out var history))r.History[d.Id]=history=new();history.Add(message);
                        TopologySyslog.Emit(t,d,message);
                        ProtocolEventJournal.Record(t,d,"TRACK",$"Track {track.Key}, IP SLA {track.Value}: {state}");
                    }
                }
            }
        }
        finally{_evaluating=false;}
    }
    internal static string[] History(NetworkTopologyData t,TopologyDevice d)=>States.GetOrCreateValue(t).History.GetValueOrDefault(d.Id,new()).ToArray();
    internal static string Show(TopologyDevice d,NetworkTopologyData t,string kind,int? id=null)
    {
        Tick(t);var f=d.Cli.RoutingFeatures.IpSla;var r=States.GetOrCreateValue(t);var lines=new List<string>();
        if (kind == "track")
        {
            foreach (var pair in f.Tracks.Where(p => id == null || p.Key == id))
                lines.Add($"Track {pair.Key}: IP SLA {pair.Value} reachability {(TrackState(d,t,pair.Key) ? "Up" : "Down")} (simulated)");
            foreach (var pair in f.InterfaceTracks.Where(p => id == null || p.Key == id))
                lines.Add($"Track {pair.Key}: interface {pair.Value} line-protocol {(TrackState(d,t,pair.Key) ? "Up" : "Down")} (simulated)");
        }
        else foreach(var pair in f.Operations.Where(p=>id==null||p.Key==id))
        {
            var op=pair.Value;var p=r.Probes.GetValueOrDefault(Key(d,pair.Key));
            lines.Add($"IP SLA {pair.Key}: icmp-echo {op.Destination}, source-interface {(op.SourceInterface==""?"automatic":op.SourceInterface)}\n  Frequency {op.Frequency}s, timeout {op.Timeout}ms, {(op.Scheduled?"scheduled forever":"not scheduled")}\n  Latest result: {p?.Status??"Pending"}; successes {p?.Success??0}, failures {p?.Failure??0} (simulated)");
        }
        return lines.Count==0?"No matching "+(kind=="track"?"track objects.":"IP SLA operations."):string.Join("\n",lines);
    }
    internal static void Append(StringBuilder sb,TopologySlaSettings f)
    {
        foreach(var p in f.Operations.OrderBy(p=>p.Key))
        {
            sb.Append($"\nip sla {p.Key}");var op=p.Value;
            if(op.Destination!="")sb.Append("\n icmp-echo "+op.Destination+(op.SourceInterface==""?"":" source-interface "+op.SourceInterface));
            // Replay must never temporarily violate timeout <= frequency.
            if(op.Frequency>=60&&op.Frequency!=60)sb.Append($"\n frequency {op.Frequency}");
            if(op.Timeout!=5000)sb.Append($"\n timeout {op.Timeout}");
            if(op.Frequency<60)sb.Append($"\n frequency {op.Frequency}");sb.Append("\n!");
        }
        foreach(var p in f.Operations.Where(p=>p.Value.Scheduled).OrderBy(p=>p.Key))sb.Append($"\nip sla schedule {p.Key} life forever start-time now");
        foreach (var p in f.InterfaceTracks.OrderBy(p => p.Key)) sb.Append($"\ntrack {p.Key} interface {p.Value} line-protocol");
        foreach(var p in f.Tracks.OrderBy(p=>p.Key))sb.Append($"\ntrack {p.Key} ip sla {p.Value} reachability");
    }
}

public sealed partial class TopologyCliEngine
{
    private int _slaId;
    private int _trackLogCursor;
    private IEnumerable<string[]> SlaGrammar(int mode)=>(mode switch
    {
        1=>new[]{"show ip sla configuration","show ip sla configuration <id>","show ip sla statistics","show ip sla statistics <id>","show track","show track <id>"},
        2=>new[]{"ip sla <id>","no ip sla <id>","ip sla schedule <id> life forever start-time now","no ip sla schedule <id>","track <id> ip sla <operation> reachability","track <id> interface <interface> line-protocol","no track <id>","ip route <network> <mask> <next-hop> bfd","no ip route <network> <mask> <next-hop> bfd","ip route <network> <mask> <next-hop> track <track>","ip route <network> <mask> <next-hop> <distance> track <track>","no ip route <network> <mask> <next-hop> track <track>","no ip route <network> <mask> <next-hop> <distance> track <track>"},
        20=>new[]{"icmp-echo <destination>","icmp-echo <destination> source-interface <interface>","frequency <seconds>","timeout <milliseconds>"},
        _=>Array.Empty<string>()
    }).Select(x=>x.Split(' '));
    private bool ExecuteSla(string[] tokens,out string response)
    {
        response="";bool no=tokens[0]=="no";var v=no?tokens.Skip(1).ToArray():tokens;var f=_state.RoutingFeatures.IpSla;
        bool Id(string s,out int n)=>int.TryParse(s,out n)&&n>0;
        if(v[0]=="show"&&(v.Length>=4&&v[1]=="ip"&&v[2]=="sla"||v.Length>=2&&v[1]=="track"))
        {
            int offset=v[1]=="track"?2:4;int? id=null;if(v.Length>offset){if(!Id(v[offset],out int n)){response="% Invalid ID.";return true;}id=n;}
            response=_topology==null?"% Topology unavailable":TopologyIpSla.Show(_device,_topology,v[1]=="track"?"track":"sla",id);return true;
        }
        if(_mode==2&&v[0]=="ip"&&v.Length>=3&&v[1]=="sla")
        {
            if(_device.Kind is not ("Router" or "Layer3Switch")){response="% IP SLA requires a router or Layer 3 switch.";return true;}
            bool schedule=v[2]=="schedule";if(!Id(v[schedule?3:2],out int id)){response="% Invalid IP SLA ID.";return true;}
            if(schedule)
            {if(!f.Operations.TryGetValue(id,out var op)||op.Destination==""){response="% Configure an ICMP echo operation first.";return true;}op.Scheduled=!no;}
            else if(no)f.Operations.Remove(id);
            else{f.Operations.TryAdd(id,new());_slaId=id;_mode=20;}
        }
        else if(_mode==20&&v[0] is "icmp-echo" or "frequency" or "timeout")
        {
            if(!f.Operations.TryGetValue(_slaId,out var op)){response="% IP SLA operation no longer exists.";return true;}
            if(op.Scheduled){response="% Stop the IP SLA schedule before editing the operation.";return true;}
            if(v[0]=="icmp-echo")
            {
                if(!TopologyStaticRouting.ParseIp(v[1],out _)){response="% Invalid echo destination.";return true;}
                string port="";if(v.Length>2){var ports=InterfaceOptions(v[3]);if(ports.Length!=1){response="% Specify an unambiguous source interface.";return true;}port=ports[0];}
                op.Destination=v[1];op.SourceInterface=port;
            }
            else if(v[0]=="frequency")
            {if(!int.TryParse(v[1],out int n)||n<1||n>604800||n*1000L<op.Timeout){response="% Frequency must be 1 through 604800 seconds and at least the timeout.";return true;}op.Frequency=n;}
            else{if(!int.TryParse(v[1],out int n)||n<1||n>604800000||n>op.Frequency*1000L){response="% Timeout must be positive and no greater than frequency in milliseconds.";return true;}op.Timeout=n;}
        }
        else if(_mode==2&&v[0]=="track")
        {
            if (!Id(v[1], out int id)) { response = "% Invalid track ID."; return true; }
            if (no) { f.Tracks.Remove(id); f.InterfaceTracks.Remove(id); }
            else if (v[2] == "interface")
            {
                var ports = InterfaceOptions(v[3]);
                if (ports.Length != 1) { response = "% Specify an unambiguous tracked interface."; return true; }
                f.Tracks.Remove(id);
                f.InterfaceTracks[id] = ports[0];
            }
            else
            {
                if (!Id(v[4], out int operation)) { response = "% Invalid IP SLA ID."; return true; }
                f.InterfaceTracks.Remove(id);
                f.Tracks[id] = operation;
            }
        }
        else if(_mode==2&&v.Length>=6&&v[0]=="ip"&&v[1]=="route"&&v[2]!="vrf"&&TopologyStaticRouting.ParseIp(v[4],out _))
        {
            if(_device.Kind is not ("Router" or "Layer3Switch")){response="% IP routing requires a router or Layer 3 switch.";return true;}
            if(!TopologyStaticRouting.ParseIp(v[2],out uint net)||!TopologyStaticRouting.ParseMask(v[3],out uint mask)||(net&mask)!=net){response="% Invalid static route prefix.";return true;}
            bool bfd = v[5] == "bfd";
            int distance=1,track=0,index=5;if(!bfd && v[index]!="track"){if(!int.TryParse(v[index++],out distance)||distance<1||distance>255){response="% Distance must be 1 through 255.";return true;}}
            if(!bfd && v.Length>index){if(v[index]!="track"||!Id(v[index+1],out track)){response="% Invalid track ID.";return true;}}
            _state.StaticRoutes.RemoveAll(r=>r.Vrf.Length==0&&r.Network==v[2]&&r.Mask==v[3]&&r.NextHop==v[4]&&r.ExitInterface==""&&r.Distance==distance&&r.TrackId==track&&r.Bfd==bfd);
            if(!no)_state.StaticRoutes.Add(new(){Network=v[2],Mask=v[3],NextHop=v[4],Distance=distance,TrackId=track,Bfd=bfd});
        }
        else return false;
        ConfigurationChanged?.Invoke();return true;
    }
    private void ObserveSlaEvents()
    {
        if(_topology==null)return;TopologyIpSla.Tick(_topology);var history=TopologyIpSla.History(_topology,_device);
        foreach(var line in history.Skip(_trackLogCursor))_pendingSyslog.Add(line);_trackLogCursor=history.Length;
    }
}

