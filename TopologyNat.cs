using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;

namespace CertExamStudio_V2._0;

public sealed class TopologyNatSettings
{
    public Dictionary<string,string> Interfaces { get; set; } = new(StringComparer.OrdinalIgnoreCase);
    public List<TopologyNatStatic> Statics { get; set; } = new();
    public List<TopologyNatPool> Pools { get; set; } = new();
    public List<TopologyNatRule> Rules { get; set; } = new();
    public int TimeoutSeconds { get; set; } = 86400;
    public int IcmpTimeoutSeconds { get; set; } = 60;
    public int UdpTimeoutSeconds { get; set; } = 300;
    public int TcpTimeoutSeconds { get; set; } = 86400;
    // Runtime is deliberately excluded from configuration cloning and exam files.
    internal TopologyNat.Runtime State = new();
}
public sealed class TopologyNatStatic
{
    public string Local { get; set; } = "";
    public string Global { get; set; } = "";
    public string Protocol { get; set; } = "";
    public int LocalPort { get; set; }
    public int GlobalPort { get; set; }
}
public sealed class TopologyNatPool
{
    public string Name { get; set; } = "";
    public string Start { get; set; } = "";
    public string End { get; set; } = "";
    public string Mask { get; set; } = "";
}
public sealed class TopologyNatRule
{
    public string AccessList { get; set; } = "";
    public string Pool { get; set; } = "";
    public string Interface { get; set; } = "";
    public bool Overload { get; set; }
}
internal static class TopologyNat
{
    internal sealed record Entry(uint Local, uint Global, string Protocol, int LocalPort, int GlobalPort,
        uint Remote, int RemotePort, string Rule, string Outside)
    { internal DateTime Last = DateTime.UtcNow; }
    internal sealed class Runtime
    {
        internal List<Entry> Entries = new();
        internal long Hits, Misses, Expired, Failures;
        internal Runtime Copy() => new() { Entries = Entries.Select(e => e with { }).ToList(), Hits=Hits, Misses=Misses, Expired=Expired, Failures=Failures };
    }
    internal static bool Enabled(TopologyDevice d) => d.Cli.RoutingFeatures.Nat.Interfaces.Count > 0;
    private static string Role(TopologyDevice d, string port) => d.Cli.RoutingFeatures.Nat.Interfaces.GetValueOrDefault(port, "");
    internal static void Expire(TopologyNatSettings n, DateTime? now = null)
    {
        var time = now ?? DateTime.UtcNow;
        n.State.Expired += n.State.Entries.RemoveAll(e => (time-e.Last).TotalSeconds >=
            (e.Protocol=="icmp" ? n.IcmpTimeoutSeconds : e.Protocol=="udp" ? n.UdpTimeoutSeconds : e.Protocol=="tcp" ? n.TcpTimeoutSeconds : n.TimeoutSeconds));
    }
    internal static bool Owns(TopologyDevice d, string port, uint address)
    {
        if (Role(d,port)!="outside") return false;
        var n=d.Cli.RoutingFeatures.Nat; Expire(n);
        return n.Statics.Any(s => Ip(s.Global)==address) || n.State.Entries.Any(e => e.Global==address && e.Outside==port);
    }
    private static uint Ip(string text) { TopologyStaticRouting.ParseIp(text, out uint ip); return ip; }
    private static string F(uint ip) => TopologyStaticRouting.Format(ip);
    internal static TopologyAccessLists.Packet Incoming(TopologyDevice d,string ingress,TopologyAccessLists.Packet p)
    {
        if(Role(d,ingress)!="outside")return p;
        var n=d.Cli.RoutingFeatures.Nat; Expire(n);
        if (p.Protocol=="icmp" && p.IcmpType is "time-exceeded" or "unreachable" && p.Quote is { } q)
        {
            var fixedError=n.Statics.FirstOrDefault(s=>Ip(s.Global)==p.Destination && p.Destination==q.Source &&
                (s.Protocol.Length==0 || s.Protocol==q.Protocol && s.GlobalPort==q.SourcePort));
            if (fixedError!=null) { n.State.Hits++; return p with { Destination=Ip(fixedError.Local), Quote=q with { Source=Ip(fixedError.Local),
                SourcePort=fixedError.Protocol.Length==0?q.SourcePort:fixedError.LocalPort } }; }
            var errorEntry=n.State.Entries.FirstOrDefault(e=>e.Outside==ingress && e.Global==p.Destination && e.Global==q.Source &&
                (e.Protocol=="---" || e.Protocol==q.Protocol && e.GlobalPort==q.SourcePort && e.Remote==q.Destination && e.RemotePort==q.DestinationPort));
            if(errorEntry!=null) {
                errorEntry.Last=DateTime.UtcNow; n.State.Hits++;
                return p with { Destination=errorEntry.Local, Quote=q with { Source=errorEntry.Local,
                    SourcePort=errorEntry.Protocol=="---"?q.SourcePort:errorEntry.LocalPort } };
            }
            return p;
        }
        var destination=p.Destination;
        var protocol=p.Protocol;
        var destinationPort=p.DestinationPort;
        var map=n.Statics.FirstOrDefault(s=>Ip(s.Global)==destination &&
            (s.Protocol.Length==0 || s.Protocol==protocol && s.GlobalPort==destinationPort));
        if(map!=null) { n.State.Hits++; return p with { Destination=Ip(map.Local), DestinationPort=map.Protocol.Length==0?p.DestinationPort:map.LocalPort }; }
        var entry=n.State.Entries.FirstOrDefault(e=>e.Global==p.Destination && e.Outside==ingress &&
            (e.Protocol=="---" || e.Protocol==p.Protocol && e.GlobalPort==p.DestinationPort &&
                e.Remote==p.Source && (p.Protocol=="icmp" || e.RemotePort==p.SourcePort)));
        if(entry==null)return p;
        entry.Last=DateTime.UtcNow; n.State.Hits++;
        return p with { Destination=entry.Local, DestinationPort=entry.Protocol=="---"?p.DestinationPort:entry.LocalPort };
    }
    internal static bool Selected(TopologyDevice d,string name,TopologyAccessLists.Packet p)
        => TopologyAccessLists.MatchesPolicy(d,name,p);

    private static string Key(TopologyNatRule r) => r.AccessList+"|"+r.Pool+"|"+r.Interface+"|"+r.Overload;
    internal static bool Outgoing(TopologyDevice d,string ingress,string egress,ref TopologyAccessLists.Packet p)
    {
        if(Role(d,ingress)!="inside" || Role(d,egress)!="outside")return true;
        var n=d.Cli.RoutingFeatures.Nat; Expire(n);
        uint originalSource=p.Source;
        var selectedPacket=p;
        var fixedMap=n.Statics.FirstOrDefault(s=>Ip(s.Local)==originalSource &&
            (s.Protocol.Length==0 || s.Protocol==selectedPacket.Protocol && s.LocalPort==selectedPacket.SourcePort));
        if(fixedMap!=null) { n.State.Hits++; p=p with { Source=Ip(fixedMap.Global), SourcePort=fixedMap.Protocol.Length==0?p.SourcePort:fixedMap.GlobalPort }; return true; }
        // Interface overload rules are eligible only on their configured egress.
        // Multiple uplinks may share the same selector without the first rule
        // preventing translation on the surviving routed interface.
        var rule=n.Rules.FirstOrDefault(r=>(r.Interface.Length==0 || r.Interface==egress) && Selected(d,r.AccessList,selectedPacket));
        if(rule==null)return true;
        string key=Key(rule);
        var found=n.State.Entries.FirstOrDefault(e=>e.Rule==key && e.Outside==egress && e.Local==originalSource &&
            (e.Protocol=="---" || e.Protocol==selectedPacket.Protocol && e.LocalPort==selectedPacket.SourcePort &&
                e.Remote==selectedPacket.Destination && e.RemotePort==selectedPacket.DestinationPort));
        if(found!=null) { found.Last=DateTime.UtcNow;n.State.Hits++;p=p with { Source=found.Global, SourcePort=found.Protocol=="---"?p.SourcePort:found.GlobalPort };return true; }
        n.State.Misses++;
        if(n.State.Entries.Count>=4096 || rule.Overload && p.Protocol is not ("icmp" or "tcp" or "udp")) {n.State.Failures++;return false;}
        IEnumerable<uint> candidates;
        if(rule.Interface.Length>0)
        {
            if(rule.Interface!=egress || !d.Cli.Running.TryGetValue(egress,out var nic) || !nic.AdminUp || !TopologyStaticRouting.ParseIp(nic.Address,out uint address))
            {n.State.Failures++;return false;}
            candidates=new[]{address};
        }
        else
        {
            var pool=n.Pools.FirstOrDefault(x=>x.Name.Equals(rule.Pool,StringComparison.OrdinalIgnoreCase));
            if(pool==null){n.State.Failures++;return false;}
            uint first=Ip(pool.Start),last=Ip(pool.End);
            candidates=Enumerable.Range(0,(int)(last-first+1)).Select(i=>first+(uint)i);
        }
        foreach(uint address in candidates)
        {
            if(n.Statics.Any(s=>Ip(s.Global)==address && (!rule.Overload || s.Protocol.Length==0)))continue;
            if(!rule.Overload && n.State.Entries.Any(e=>e.Global==address) || rule.Overload && n.State.Entries.Any(e=>e.Global==address&&e.Protocol=="---"))continue;
            int port=p.SourcePort;
            if(rule.Overload)
            {
                string protocol=p.Protocol;
                bool Used(int v)=>n.State.Entries.Any(e=>e.Global==address&&e.Protocol==protocol&&e.GlobalPort==v) ||
                    n.Statics.Any(s=>Ip(s.Global)==address&&s.Protocol==protocol&&s.GlobalPort==v);
                if(port<1||port>65535||Used(port))port=Enumerable.Range(1024,64512).FirstOrDefault(v=>!Used(v));
                if(port==0)continue;
            }
            n.State.Entries.Add(new(p.Source,address,rule.Overload?p.Protocol:"---",p.SourcePort,port,p.Destination,p.DestinationPort,key,egress));
            p=p with { Source=address, SourcePort=port };return true;
        }
        n.State.Failures++;return false;
    }
    // Read-only reachability/session polls evaluate NAT on temporary tables.
    // They must neither allocate persistent mappings nor refresh idle timeouts.
    internal static IDisposable Query(NetworkTopologyData t,bool readOnly) => new QueryScope(t,readOnly);
    private sealed class QueryScope : IDisposable
    {
        private readonly List<(TopologyNatSettings Settings,Runtime Original)> _saved=new();
        internal QueryScope(NetworkTopologyData t,bool readOnly)
        {
            if(!readOnly)return;
            foreach(var d in t.Devices.Where(Enabled))
            {var n=d.Cli.RoutingFeatures.Nat;_saved.Add((n,n.State));n.State=n.State.Copy();}
        }
        public void Dispose() {foreach(var (n,state) in _saved)n.State=state;}
    }
    internal static Func<string?> PinSession(NetworkTopologyData topology,string sourceAddress,string destination,int destinationPort)
    {
        uint source=Ip(sourceAddress),remote=Ip(destination);
        var pinned=topology.Devices.SelectMany(d=>d.Cli.RoutingFeatures.Nat.State.Entries
            .Where(e=>e.Local==source && (e.Protocol=="---" || e.Protocol=="tcp" && e.LocalPort==49152 && e.Remote==remote && e.RemotePort==destinationPort) &&
                TopologyStaticRouting.Egress(d,topology,remote)==e.Outside)
            .Select(e=>(Device:d,Settings:d.Cli.RoutingFeatures.Nat,Entry:e))).ToArray();
        return ()=>
        {
            foreach(var p in pinned)
            {
                if(!topology.Devices.Contains(p.Device) || !ReferenceEquals(p.Settings,p.Device.Cli.RoutingFeatures.Nat))
                    return "NAT device or configuration changed; connection closed.";
                int timeout=p.Entry.Protocol=="icmp"?p.Settings.IcmpTimeoutSeconds:p.Entry.Protocol=="udp"?p.Settings.UdpTimeoutSeconds:
                    p.Entry.Protocol=="tcp"?p.Settings.TcpTimeoutSeconds:p.Settings.TimeoutSeconds;
                bool expired=(DateTime.UtcNow-p.Entry.Last).TotalSeconds>=timeout;
                Expire(p.Settings);
                if(!p.Settings.State.Entries.Any(e=>ReferenceEquals(e,p.Entry)))
                    return expired?"NAT translation expired; connection closed.":"NAT translation cleared or replaced; connection closed.";
                // Preserve the mapping while refusing TCP migration. Report the
                // routed outside interface change rather than claiming expiry.
                string? outside=TopologyStaticRouting.Egress(p.Device,topology,remote);
                if(string.IsNullOrEmpty(outside))return "NAT outside path unavailable; connection closed.";
                if(outside!=p.Entry.Outside)
                    return "NAT uplink changed on "+p.Device.DisplayHostname+" ("+p.Entry.Outside+" -> "+outside+"); connection closed.";
            }
            return null;
        };
    }

    internal static string Show(TopologyNatSettings n)
    {
        Expire(n);var sb=new StringBuilder("Pro  Inside global          Inside local           Outside local          Outside global");
        foreach(var s in n.Statics)
        {
            bool addressOnly=s.Protocol.Length==0;
            string protocol=addressOnly?"---":s.Protocol;
            string global=addressOnly?s.Global:$"{s.Global}:{s.GlobalPort}";
            string local=addressOnly?s.Local:$"{s.Local}:{s.LocalPort}";
            sb.Append($"\n{protocol,-3}  {global,-22} {local,-22} ---                    ---");
        }
        foreach(var e in n.State.Entries)
        {string global=F(e.Global)+(e.Protocol=="---"?"":":"+e.GlobalPort),local=F(e.Local)+(e.Protocol=="---"?"":":"+e.LocalPort),remote=e.Protocol=="---"?"---":F(e.Remote)+":"+e.RemotePort;
            sb.Append($"\n{e.Protocol,-3}  {global,-22} {local,-22} {remote,-22} {remote}");}
        if(n.Statics.Count+n.State.Entries.Count==0)sb.Append("\nNo NAT translations.");return sb.ToString();
    }
    internal static string Statistics(TopologyNatSettings n)
    {
        Expire(n);return $"Total active translations: {n.Statics.Count+n.State.Entries.Count} ({n.Statics.Count} static, {n.State.Entries.Count} dynamic)\n"+
            "Inside interfaces: "+string.Join(", ",n.Interfaces.Where(x=>x.Value=="inside").Select(x=>x.Key))+"\nOutside interfaces: "+string.Join(", ",n.Interfaces.Where(x=>x.Value=="outside").Select(x=>x.Key))+
            $"\nHits: {n.State.Hits}  Misses: {n.State.Misses}\nExpired translations: {n.State.Expired}\nAllocation failures: {n.State.Failures}\nTranslation evaluations; table limit 4096.";
    }
    internal static void Append(StringBuilder sb,TopologyNatSettings n)
    {
        foreach(var p in n.Pools)sb.Append($"\nip nat pool {p.Name} {p.Start} {p.End} netmask {p.Mask}");
        foreach(var s in n.Statics)
            sb.Append(s.Protocol.Length==0 ? $"\nip nat inside source static {s.Local} {s.Global}" :
                $"\nip nat inside source static {s.Protocol} {s.Local} {s.LocalPort} {s.Global} {s.GlobalPort}");
        foreach(var r in n.Rules)sb.Append($"\nip nat inside source list {r.AccessList} "+(r.Pool.Length>0?"pool "+r.Pool:"interface "+r.Interface)+(r.Overload?" overload":""));
        foreach(var (name,value,normal) in new[]{("timeout",n.TimeoutSeconds,86400),("icmp-timeout",n.IcmpTimeoutSeconds,60),("udp-timeout",n.UdpTimeoutSeconds,300),("tcp-timeout",n.TcpTimeoutSeconds,86400)})
            if(value!=normal)sb.Append($"\nip nat translation {name} {value}");
        foreach(var p in n.Interfaces.OrderBy(x=>x.Key))sb.Append($"\ninterface {p.Key}\n ip nat {p.Value}");
    }
}


