using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Runtime.CompilerServices;
using System.Text.RegularExpressions;

namespace CertExamStudio_V2._0;

public sealed class TopologySyslogSettings
{
    public List<string> Hosts { get; set; } = new();
    public int TrapSeverity { get; set; } = 6;
    public bool CollectorEnabled { get; set; } = true;
    public TopologySyslogSettings Clone()=>new(){Hosts=new(Hosts),TrapSeverity=TrapSeverity,CollectorEnabled=CollectorEnabled};
}
internal sealed record TopologySyslogEntry(DateTime ReceivedUtc,string Device,string Source,int Severity,string Message);
internal static class TopologySyslog
{
    internal const int Capacity=2000;
    private sealed class State
    {
        internal readonly Dictionary<string,bool> Links=new();
        internal readonly Dictionary<string,List<TopologySyslogEntry>> Logs=new();
    }
    private static readonly ConditionalWeakTable<NetworkTopologyData,State> States=new();
    private static readonly string[] Levels={"emergencies","alerts","critical","errors","warnings","notifications","informational","debugging"};
    internal static bool Configure(TopologySyslogSettings settings,string command,out string result)
    {
        result="";var w=command.Split(' ',StringSplitOptions.RemoveEmptyEntries);
        bool remove=w.Length>0&&w[0]=="no";int at=remove?1:0;
        if(w.Length<=at||w[at]!="logging"||w.Length<=at+1||w[at+1] is not ("host" or "trap"))return false;
        if(w[at+1]=="host")
        {
            if(w.Length!=at+3 || !TopologyStaticRouting.ParseIp(w[^1],out uint ip) || (ip>>24) is 0 or 127 or >=224)
                result="% Enter logging host followed by a unicast IPv4 address.";
            else if(remove)settings.Hosts.Remove(w[^1]);
            else if(!settings.Hosts.Contains(w[^1]))settings.Hosts.Add(w[^1]);
        }
        else if(remove&&w.Length==3)settings.TrapSeverity=6;
        else
        {
            int level=w.Length==3?Array.FindIndex(Levels,x=>x==w[2]):-1;
            if(w.Length==3&&int.TryParse(w[2],out int number))level=number;
            if(remove||level<0||level>7)result="% Use logging trap <0-7|severity name>.";
            else settings.TrapSeverity=level;
        }
        return true;
    }
    internal static string ConfigLines(TopologySyslogSettings settings)=>
        string.Concat(settings.Hosts.Distinct().Select(h=>"\nlogging host "+h))+
        (settings.TrapSeverity!=6?"\nlogging trap "+settings.TrapSeverity:"");
    internal static string Configuration(TopologySyslogSettings settings)=>
        "Remote syslog: simulated UDP/514; trap severity "+settings.TrapSeverity+" ("+Levels[Math.Clamp(settings.TrapSeverity,0,7)]+")\n"+
        (settings.Hosts.Count==0?"No remote logging hosts configured.":"Logging hosts: "+string.Join(", ",settings.Hosts));
    // Called by the topology scheduler as well as before/after CLI mutations.
    // One snapshot per topology prevents duplicate terminal observations.
    internal static void Tick(NetworkTopologyData topology)
    {
        if(!topology.Devices.Any(d=>d.Cli.Syslog.Hosts.Count>0))return;
        var state=States.GetValue(topology,_=>new());var keys=new HashSet<string>();
        foreach(var source in topology.Devices.Where(d=>d.Kind is "Router" or "Switch" or "Layer3Switch"))
        foreach(var nic in source.Cli.Running.ToArray())
        {
            string key=source.Id+"|"+nic.Key;keys.Add(key);
            bool up=source.PoweredOn&&!source.Cli.IsBooting&&nic.Value.AdminUp&&
                (nic.Key.StartsWith("Loopback",StringComparison.OrdinalIgnoreCase)||TopologyLinkRuntime.IsOperational(topology,source,nic.Key));
            if(state.Links.TryGetValue(key,out bool previous)&&up!=previous)
            {
                Emit(topology,source,$"%LINK-3-UPDOWN: Interface {nic.Key}, changed state to {(up?"up":"down")}");
                Emit(topology,source,$"%LINEPROTO-5-UPDOWN: Line protocol on Interface {nic.Key}, changed state to {(up?"up":"down")}");
            }
            state.Links[key]=up;
        }
        foreach(var key in state.Links.Keys.Where(k=>!keys.Contains(k)).ToArray())state.Links.Remove(key);
        foreach(var id in state.Logs.Keys.Where(id=>!topology.Devices.Any(d=>d.Id==id&&d.Kind=="SyslogCollector")).ToArray())state.Logs.Remove(id);
    }
    internal static void Emit(NetworkTopologyData topology,TopologyDevice source,string message)
    {
        if(!source.PoweredOn||source.Cli.IsBooting||source.Cli.Syslog.Hosts.Count==0)return;
        var match=Regex.Match(message,@"%[A-Za-z0-9_]+-([0-7])-[A-Z0-9_]+:");
        if(!match.Success)return;
        int severity=match.Groups[1].Value[0]-'0';
        if(severity>source.Cli.Syslog.TrapSeverity)return;
        string body=message[match.Index..];
        foreach(string host in source.Cli.Syslog.Hosts.Distinct().ToArray())
        {
            // Ambiguous IP ownership is a configuration error, not a broadcast.
            if(topology.Devices.Count(d=>d.Cli.Running.Any(n=>n.Value.Address==host))!=1)continue;
            if(!TopologyStaticRouting.Datagram(source,topology,host,514,out var collector,out string address)||
                collector?.Kind!="SyslogCollector"||!collector.PoweredOn||collector.Cli.IsBooting||!collector.Cli.Syslog.CollectorEnabled)continue;
            var state=States.GetValue(topology,_=>new());
            if(!state.Logs.TryGetValue(collector.Id,out var entries))state.Logs[collector.Id]=entries=new();
            entries.Add(new(DateTime.UtcNow,source.DisplayHostname,address,severity,body));
            if(entries.Count>Capacity)entries.RemoveRange(0,entries.Count-Capacity);
        }
    }
    internal static TopologySyslogEntry[] Entries(NetworkTopologyData topology,TopologyDevice collector,
        string search="",int severity=7,DateTime? sinceUtc=null)
    {
        if(!States.TryGetValue(topology,out var state)||!state.Logs.TryGetValue(collector.Id,out var entries))return Array.Empty<TopologySyslogEntry>();
        return entries.Where(e=>e.Severity<=severity&&(!sinceUtc.HasValue||e.ReceivedUtc>=sinceUtc.Value)&&
            (search.Length==0||e.Device.Contains(search,StringComparison.OrdinalIgnoreCase)||e.Source.Contains(search,StringComparison.OrdinalIgnoreCase)||e.Message.Contains(search,StringComparison.OrdinalIgnoreCase))).ToArray();
    }
    internal static void Clear(NetworkTopologyData topology,TopologyDevice collector)
    {if(States.TryGetValue(topology,out var state))state.Logs.Remove(collector.Id);}
    internal static string ExportFileName(string identity,string collector,DateTime timestamp)
    {
        static string Safe(string value)=>Regex.Replace(value.Trim(),@"[^\p{L}\p{Nd}_-]+","-").Trim('-','_');
        string prefix=Safe(identity),device=Safe(collector);
        return (prefix.Length==0?"":prefix+"-")+"CertExam-Syslog-"+(device.Length==0?"Unknown":device)+"-"+
            timestamp.ToString("yyyyMMdd-HHmmss",CultureInfo.InvariantCulture)+".csv";
    }
    internal static string Csv(IEnumerable<TopologySyslogEntry> entries)
    {
        static string Quote(string value)=>"\""+value.Replace("\"","\"\"")+"\"";
        return "Received UTC,Device,Source IPv4,Severity,Message\r\n"+string.Concat(entries.Select(e=>
            string.Join(",",new[]{e.ReceivedUtc.ToString("O",CultureInfo.InvariantCulture),e.Device,e.Source,e.Severity.ToString(CultureInfo.InvariantCulture),e.Message}.Select(Quote))+"\r\n"));
    }
}
