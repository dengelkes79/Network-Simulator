using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
namespace CertExamStudio_V2._0;
public sealed class TopologyRipSettings
{
    public List<TopologyRipVrfFamily> VrfFamilies { get; set; } = new();
    public TopologyIgpImport? BgpImport {get;set;}
    public TopologyIgpImport? EigrpImport {get;set;}
    public TopologyIgpImport? OspfImport {get;set;}
    public TopologyIgpImport? IsisImport {get;set;}
    public bool BfdAllInterfaces { get; set; }
    public int MaximumPaths { get; set; } = 1;
    public int Update {get;set;}=30;
    public int Invalid {get;set;}=180;
    public int Holddown {get;set;}=180;
    public int Flush {get;set;}=240;
    public HashSet<string> Passive {get;set;}=new(StringComparer.OrdinalIgnoreCase);
    public Dictionary<string,TopologyRipInterface> Interfaces {get;set;}=new(StringComparer.OrdinalIgnoreCase);
}
public sealed class TopologyRipVrfFamily
{
    public string Vrf { get; set; } = "";
    public bool AutoSummary { get; set; }
    public List<string> Networks { get; set; } = new();
}
public sealed class TopologyRipInterface
{
    public string Mode {get;set;}="text";
    public string Chain {get;set;}="";
    public bool SplitHorizon {get;set;}=true;
    public bool PoisonReverse {get;set;}
}
public sealed partial class TopologyCliEngine
{
    private IEnumerable<string[]> RipGrammar(int mode)=>(mode switch {
        1=>new[]{"show ip rip database","show ip rip database vrf <name>"},
        28=>new[]{"version 2","network <network>","no network <network>","auto-summary","no auto-summary","exit-address-family","exit","end"},
        5=>new[]{"maximum-paths <1-4>","no maximum-paths","address-family ipv4 vrf <name>","no address-family ipv4 vrf <name>","redistribute bgp <as> metric <metric> route-map <name>","no redistribute bgp <as>","redistribute eigrp <as> metric <metric> route-map <name>","no redistribute eigrp <as>","redistribute ospf <process> metric <metric> route-map <name>","no redistribute ospf <process>","redistribute isis <tag> metric <metric> route-map <name>","no redistribute isis <tag>","timers basic <update> <invalid> <holddown> <flush>","no timers basic","passive-interface <interface>","no passive-interface <interface>"},
        3=>new[]{"ip rip authentication mode text","ip rip authentication mode md5","no ip rip authentication mode","no ip rip authentication mode text","no ip rip authentication mode md5","ip rip authentication key-chain <name>","no ip rip authentication key-chain","no ip rip authentication key-chain <name>","ip split-horizon","no ip split-horizon","ip split-horizon poisoned-reverse","no ip split-horizon poisoned-reverse","ip rip split-horizon","no ip rip split-horizon","ip rip split-horizon poisoned-reverse","no ip rip split-horizon poisoned-reverse"},
        _=>Array.Empty<string>()}).Select(s=>s.Split(' '));
    private string _ripVrf = "";
    private bool ExecuteRip(string[] tokens,out string response)
    {
        response="";bool no=tokens[0]=="no";var t=no?tokens.Skip(1).ToArray():tokens;var rip=_state.RoutingFeatures.Rip;
        if(t.SequenceEqual(new[]{"show","ip","rip","database"})) {response=_topology==null?"No topology.":TopologyRipRouting.Database(_device,_topology);return true;}
        if (!no && t.Length == 6 && t.Take(5).SequenceEqual(new[]{"show","ip","rip","database","vrf"}))
        {
            response = _topology == null ? "% Topology unavailable." : TopologyRipRouting.VrfDatabase(_device, _topology, t[5]);
            return true;
        }
        if (_mode == 5 && !IsNxos && t.Length == 4 && t.Take(3).SequenceEqual(new[]{"address-family","ipv4","vrf"}))
        {
            var family = rip.VrfFamilies.Find(item => item.Vrf.Equals(t[3], StringComparison.OrdinalIgnoreCase));
            if (no)
            {
                if (family != null) rip.VrfFamilies.Remove(family);
            }
            else
            {
                if (!KnownIpv4Vrf(t[3])) { response = "% Unknown IPv4 VRF. Assign it to an interface first."; return true; }
                if (family == null) { family = new() { Vrf = t[3] }; rip.VrfFamilies.Add(family); }
                _ripVrf = family.Vrf;
                _mode = 28;
            }
            ConfigurationChanged?.Invoke();
            return true;
        }
        if (_mode == 28 && t[0] != "end")
        {
            if (t[0] is "exit" or "exit-address-family") { _mode = 5; return true; }
            var family = rip.VrfFamilies.First(item => item.Vrf == _ripVrf);
            if (t[0] == "version") return true;
            if (t[0] == "auto-summary") family.AutoSummary = !no;
            else if (t[0] == "network" && TopologyStaticRouting.ParseIp(t[1], out uint network))
            {
                string address = TopologyStaticRouting.Format(network);
                family.Networks.Remove(address);
                if (!no) family.Networks.Add(address);
            }
            else { response = "% Invalid RIP network."; return true; }
            ConfigurationChanged?.Invoke();
            return true;
        }
        if (_mode == 5 && !IsNxos && t[0] == "maximum-paths")
        {
            int limit = 1;
            if (!no && (t.Length != 2 || !int.TryParse(t[1], out limit) || limit is < 1 or > 4))
            { response = "% Specify a maximum of 1 to 4 paths."; return true; }
            rip.MaximumPaths = limit;
        }
        else if (_mode == 5 && !IsNxos && t.Length >= 2 && t[0] == "redistribute" && t[1] is "eigrp" or "bgp")
        {
            bool bgp = t[1] == "bgp";
            if (t.Length < 3 || !int.TryParse(t[2], out int asn) || asn is < 1 or > 65535)
            { response = bgp ? "% Specify a BGP AS from 1 to 65535." : "% Specify an EIGRP AS from 1 to 65535."; return true; }
            if (no && t.Length == 3)
            {
                if (bgp && rip.BgpImport?.Source == asn) rip.BgpImport = null;
                if (!bgp && rip.EigrpImport?.Source == asn) rip.EigrpImport = null;
            }
            else if (!no && t.Length == 7 && t[3] == "metric" && t[5] == "route-map" &&
                int.TryParse(t[4], out int metric) && metric is >= 1 and <= 15)
            {
                var import = new TopologyIgpImport { Source = asn, Metric = metric, RouteMap = t[6] };
                if (bgp) rip.BgpImport = import;
                else rip.EigrpImport = import;
            }
            else { response = $"% Use redistribute {t[1]} <as> metric <1-15> route-map <name>."; return true; }
        }
        else if (_mode == 5 && !IsNxos && t.Length >= 2 && t[0] == "redistribute" && t[1] == "ospf")
        {
            if (t.Length < 3 || !int.TryParse(t[2], out int process) || process is < 1 or > 65535)
            { response = "% Specify an OSPF process from 1 to 65535."; return true; }
            if (no && t.Length == 3)
            {
                if (rip.OspfImport?.Source == process) rip.OspfImport = null;
            }
            else if (!no && t.Length == 7 && t[3] == "metric" && t[5] == "route-map" &&
                int.TryParse(t[4], out int metric) && metric is >= 1 and <= 15)
                rip.OspfImport = new() { Source = process, Metric = metric, RouteMap = t[6] };
            else { response = "% Use redistribute ospf <process> metric <1-15> route-map <name>."; return true; }
        }
        else if (_mode == 5 && !IsNxos && t.Length >= 2 && t[0] == "redistribute" && t[1] == "isis")
        {
            if (no && t.Length == 3)
            {
                if (rip.IsisImport?.IsisTag.Equals(t[2], StringComparison.OrdinalIgnoreCase) == true)
                    rip.IsisImport = null;
            }
            else if (!no && t.Length == 7 && t[3] == "metric" && t[5] == "route-map" &&
                int.TryParse(t[4], out int metric) && metric is >= 1 and <= 15)
                rip.IsisImport = new() { IsisTag = t[2], Metric = metric, RouteMap = t[6] };
            else { response = "% Use redistribute isis <tag> metric <1-15> route-map <name>."; return true; }
        }
        else if(_mode==5&&t.Length>=2&&t[0]=="timers"&&t[1]=="basic")
        {
            if(no){rip.Update=30;rip.Invalid=180;rip.Holddown=180;rip.Flush=240;}
            else
            {
                var values=t.Skip(2).Select(x=>int.TryParse(x,out int n)?n:-1).ToArray();
                if(values.Length!=4||values[0]<1||values[1]<1||values[2]<0||values[3]<1||values.Any(n=>n>2147483)||values[1]<values[0]||values[3]<values[1])
                {response="% Timers require update >= 1, invalid >= update, holddown >= 0, flush >= invalid (maximum 2147483 seconds).";return true;}
                (rip.Update,rip.Invalid,rip.Holddown,rip.Flush)=(values[0],values[1],values[2],values[3]);
            }
        }
        else if(_mode==5&&t.Length==2&&t[0]=="passive-interface")
        {var ports=InterfaceOptions(t[1]);if(ports.Length!=1){response="% Invalid or ambiguous interface.";return true;}string port=ports[0];if(no)rip.Passive.Remove(port);else rip.Passive.Add(port);}
        else if(_mode==3&&t.Length>=2&&t[0]=="ip"&&(t[1]=="split-horizon"||t.Length>=3&&t[1]=="rip"&&t[2]=="split-horizon"||t.Length>=4&&t[1]=="rip"&&t[2]=="authentication"))
        {
            var iface=rip.Interfaces.GetValueOrDefault(_iface)??new();
            if(t[1]=="split-horizon"||t[1]=="rip"&&t[2]=="split-horizon")
            {
                bool reverse=t[^1]=="poisoned-reverse";
                iface.SplitHorizon=reverse?true:!no;iface.PoisonReverse=reverse&&!no;
            }
            else if(t[3]=="mode")iface.Mode=no?"text":t[4];
            else if(t[3]=="key-chain") {if(!no)iface.Chain=t[4];else if(t.Length==4||t[4]==iface.Chain)iface.Chain="";}
            else return false;
            if(iface.Mode=="text"&&iface.Chain==""&&iface.SplitHorizon&&!iface.PoisonReverse)rip.Interfaces.Remove(_iface);else rip.Interfaces[_iface]=iface;
        }
        else return false;
        ConfigurationChanged?.Invoke();return true;
    }
    private static void AppendRip(StringBuilder sb,TopologyRoutingFeatures f,bool enabled)
    {
        var r=f.Rip;
        if(enabled&&(r.Update!=30||r.Invalid!=180||r.Holddown!=180||r.Flush!=240||r.Passive.Count>0||r.IsisImport!=null||r.OspfImport!=null||r.EigrpImport!=null||r.BgpImport!=null))
        {
            sb.Append("\nrouter rip");
            if(r.Update!=30||r.Invalid!=180||r.Holddown!=180||r.Flush!=240)sb.Append($"\n timers basic {r.Update} {r.Invalid} {r.Holddown} {r.Flush}");
            if (r.BgpImport is { } bgp) sb.Append($"\n redistribute bgp {bgp.Source} metric {bgp.Metric} route-map {bgp.RouteMap}");
            if (r.EigrpImport is { } eigrp) sb.Append($"\n redistribute eigrp {eigrp.Source} metric {eigrp.Metric} route-map {eigrp.RouteMap}");
            if (r.OspfImport is { } ospf) sb.Append($"\n redistribute ospf {ospf.Source} metric {ospf.Metric} route-map {ospf.RouteMap}");
            if (r.IsisImport is { } import) sb.Append($"\n redistribute isis {import.IsisTag} metric {import.Metric} route-map {import.RouteMap}");
            foreach(var port in r.Passive.OrderBy(x=>x))sb.Append("\n passive-interface "+port);
            sb.Append("\n!");
        }
        foreach(var p in r.Interfaces.OrderBy(x=>x.Key))
        {
            sb.Append("\ninterface "+p.Key);
            if(p.Value.Mode!="text")sb.Append("\n ip rip authentication mode "+p.Value.Mode);
            if(p.Value.Chain!="")sb.Append("\n ip rip authentication key-chain "+p.Value.Chain);
            if(!p.Value.SplitHorizon)sb.Append("\n no ip split-horizon");
            else if(p.Value.PoisonReverse)sb.Append("\n ip rip split-horizon poisoned-reverse");
            sb.Append("\n!");
        }
    }
}

