using System;
using System.Linq;
using System.Text;
using System.Collections.Generic;
using System.Numerics;
namespace CertExamStudio_V2._0;

public sealed class TopologyEigrpControls
{
    public string Name {get;set;}="";
    public int[] Weights {get;set;}=new[]{1,0,1,0,0};
    public Dictionary<string,string> Filters {get;set;}=new(StringComparer.OrdinalIgnoreCase);
    public Dictionary<string,bool> Passive {get;set;}=new(StringComparer.OrdinalIgnoreCase);
    internal static bool IsPassive(TopologyDevice d,string port)
    {
        var c=d.Cli.RoutingFeatures.EigrpControls;
        return c.Passive.TryGetValue(port,out bool value)?value:d.Cli.EigrpPassiveInterfaces.Contains(port,StringComparer.OrdinalIgnoreCase)||c.Passive.GetValueOrDefault("default");
    }
    internal static long Metric(long bandwidth,long delay,int[] k)
    {
        double bw=10000000L/Math.Max(1,bandwidth);
        double metric=k[0]*bw+k[1]*bw/255d+k[2]*delay;
        if(k[4]!=0)metric*=k[4]/(255d+k[3]);
        return (long)Math.Min(int.MaxValue,Math.Max(0,256d*metric));
    }
    internal static bool Permits(TopologyDevice d,string port,string direction,uint network,uint mask)
    {
        var c=d.Cli.RoutingFeatures.EigrpControls;
        return new[]{direction+"|",direction+"|"+port}.All(key=>!c.Filters.TryGetValue(key,out var name)||TopologyRedistribution.PrefixPermits(d.Cli,name,network,BitOperations.PopCount(mask)));
    }
    internal static (int Metric,uint NextHop,string Port)? ExternalPath(TopologyDevice boundary,TopologyDevice target,NetworkTopologyData t,uint network,uint mask)
    {
        var pending=new List<(TopologyDevice Device,int Cost,uint Hop,string Port)>{(boundary,0,0,"")};var best=new Dictionary<string,int>{{boundary.Id,0}};
        while(pending.Count>0)
        {
            pending.Sort((a,b)=>a.Cost.CompareTo(b.Cost));var item=pending[0];pending.RemoveAt(0);
            if(item.Cost>best[item.Device.Id])continue;
            if(item.Device.Id==target.Id)return item.Hop==0?null:(item.Cost,item.Hop,item.Port);
            if(item.Device.Cli.RoutingFeatures.EigrpStub)continue;
            foreach(var n in TopologyEigrpRouting.Neighbors(item.Device,t))
            {
                var reverse=TopologyEigrpRouting.Neighbors(n.Peer,t).FirstOrDefault(x=>x.Peer.Id==item.Device.Id);
                if(reverse.Peer==null||!Permits(item.Device,n.Local,"out",network,mask)||!Permits(n.Peer,reverse.Local,"in",network,mask))continue;
                int cost=(int)Math.Min(int.MaxValue,(long)item.Cost+TopologyEigrpRouting.ConnectedMetric(n.Peer.Cli.Running[reverse.Local]));
                if(best.TryGetValue(n.Peer.Id,out int old)&&cost>=old)continue;best[n.Peer.Id]=cost;
                pending.Add((n.Peer,cost,n.Peer.Id==target.Id?reverse.NextHop:0,n.Peer.Id==target.Id?reverse.Local:""));
            }
        }
        return null;
    }
    internal static void Append(StringBuilder sb,TopologyEigrpControls c,int asn)
    {
        if(asn<=0)return;
        if(!c.Weights.SequenceEqual(new[]{1,0,1,0,0})||c.Filters.Count>0)
        {
            sb.Append("\nrouter eigrp "+asn);
            if(!c.Weights.SequenceEqual(new[]{1,0,1,0,0}))sb.Append("\n metric weights 0 "+string.Join(" ",c.Weights));
            foreach(var f in c.Filters.OrderBy(x=>x.Key))
            {var p=f.Key.Split('|');sb.Append("\n distribute-list prefix "+f.Value+" "+p[0]+(p[1]==""?"":" "+p[1]));}
        }
    }
    internal static string NamedConfiguration(string text,TopologyEigrpControls c,int asn,bool enabled,TopologyRoutingAuthentication auth,
        List<TopologyEigrpVrfAddressFamily> vrfs, TopologyEigrpIpv6Settings ipv6)
    {
        if(c.Name=="")return text;
        var lines=text.Split('\n').ToList();var router=new List<string>();bool inRouter=false;
        var output=new List<string>();var af=new SortedDictionary<string,List<string>>(StringComparer.OrdinalIgnoreCase);
        void Add(string port,string value){if(!af.TryGetValue(port,out var list))af[port]=list=new();if(!list.Contains(value))list.Add(value);}
        string currentPort="";
        foreach(var line in lines)
        {
            if(line=="router eigrp "+asn){inRouter=true;continue;}
            if(inRouter&&line.StartsWith(' ')){router.Add(line.Trim());continue;}
            if(!line.StartsWith(' '))inRouter=false;
            if(line.StartsWith("interface "))currentPort=line[10..];
            else if(!line.StartsWith(' ')&&line!="!")currentPort="";
            string trim=line.Trim();
            if(currentPort!=""&&(trim.StartsWith("ip authentication mode eigrp "+asn+" ")||trim.StartsWith("ip authentication key-chain eigrp "+asn+" ")))
            {
                var p=trim.Split(' ');Add(currentPort,p[2]=="mode"?"authentication mode md5":"authentication key-chain "+p[^1]);continue;
            }
            if(currentPort!=""&&trim.StartsWith("ip summary-address eigrp "+asn+" ")){Add(currentPort,"summary-address "+string.Join(" ",trim.Split(' ').Skip(4)));continue;}
            output.Add(line);
        }
        foreach(var p in c.Passive)Add(p.Key,p.Value?"passive-interface":"no passive-interface");
        foreach(var p in router.Where(x=>x.StartsWith("passive-interface ")).ToArray()){Add(p[18..],"passive-interface");router.Remove(p);}
        if(auth.EigrpInterfaces.TryGetValue("default",out var byAs)&&byAs.TryGetValue(asn,out var defaults))
        {if(defaults.Md5)Add("default","authentication mode md5");if(defaults.Chain!="")Add("default","authentication key-chain "+defaults.Chain);}
        foreach(var port in auth.EigrpInterfaces)if(port.Value.TryGetValue(asn,out var authSettings)&&authSettings.Sha256Secret!="")Add(port.Key,"authentication mode hmac-sha-256 "+authSettings.Sha256Secret);
        output.Add("router eigrp "+c.Name);
        if(enabled)
        {
            output.Add(" address-family ipv4 unicast autonomous-system "+asn);
            foreach(var p in router.Where(x=>!TopologyCommand(x)))output.Add("  "+p);
            foreach(var p in af){output.Add("  af-interface "+p.Key);foreach(var v in p.Value)output.Add("   "+v);output.Add("  exit-af-interface");}
            var topology=router.Where(TopologyCommand).ToList();if(topology.Count>0){output.Add("  topology base");foreach(var p in topology)output.Add("   "+p);output.Add("  exit-af-topology");}
            output.Add(" exit-address-family");
        }
        foreach (var family in vrfs.OrderBy(family => family.Vrf, StringComparer.OrdinalIgnoreCase))
        {
            output.Add($" address-family ipv4 unicast vrf {family.Vrf} autonomous-system {family.Asn}");
            foreach (string network in family.Networks) output.Add("  network " + network);
            output.Add(" exit-address-family");
        }
        TopologyEigrpIpv6.AppendFamily(output, ipv6);
        output.Add("!");return string.Join("\n",output);
    }
    private static bool TopologyCommand(string c)=>c.StartsWith("distribute-list ")||c.StartsWith("redistribute ")||c.StartsWith("default-metric ")||c.StartsWith("variance ")||c.StartsWith("maximum-paths ")||c.StartsWith("traffic-share ");
}

public sealed partial class TopologyCliEngine
{
    private static string[][] ClassicEigrpRouterGrammar() =>
        [ ["eigrp", "router-id", "<ipv4>"], ["no", "eigrp", "router-id"], ["no", "auto-summary"],
          ["redistribute", "static"],
          ["redistribute", "static", "metric", "<bandwidth>", "<delay>", "<reliability>", "<load>", "<mtu>"],
          ["no", "redistribute", "static"], ["exit"], ["end"] ];

    private bool ExecuteClassicEigrpRouter(string[] tokens, out string response)
    {
        response = "";
        if (_mode != 7) return false;
        var features = _state.RoutingFeatures;
        if (tokens is ["no", "auto-summary"])
            features.EigrpNoAutoSummaryConfigured = true;
        else if (tokens is ["redistribute", "static"] or ["no", "redistribute", "static"])
        {
            features.EigrpRedistributeStatic = tokens[0] != "no";
            features.EigrpStaticSeed = null;
        }
        else if (tokens is ["redistribute", "static", "metric", .. var metric] && metric.Length == 5)
        {
            var seed = metric.Select(value => int.TryParse(value, out int number) ? number : -1).ToList();
            if (!TopologyIgpRedistribution.ValidSeed(seed))
            {
                response = "% Invalid EIGRP redistribution seed metric.";
                return true;
            }
            features.EigrpStaticSeed = seed;
            features.EigrpRedistributeStatic = true;
        }
        else return ExecuteClassicEigrpRouterId(tokens, out response);
        ConfigurationChanged?.Invoke();
        return true;
    }

    private bool ExecuteClassicEigrpRouterId(string[] tokens, out string response)
    {
        response = "";
        string id = "";
        if (tokens is ["eigrp", "router-id", var value])
        {
            if (!TopologyStaticRouting.ParseIp(value, out uint address) || address == 0)
            {
                response = "% Configure a nonzero IPv4-format router ID.";
                return true;
            }
            id = TopologyStaticRouting.Format(address);
        }
        else if (tokens is not ["no", "eigrp", "router-id"]) return false;
        _state.RoutingFeatures.ClassicEigrpRouterId = id;
        ConfigurationChanged?.Invoke();
        return true;
    }

    private string _eigrpAfPort="";
    private IEnumerable<string[]> EigrpControlsGrammar(int mode)
    {
        if(mode==1)foreach(var s in new[]{"clear ip eigrp neighbors","show ip eigrp controls","show ip eigrp transport","debug eigrp transport ack suppress","debug eigrp transport update suppress","undebug eigrp transport ack","undebug eigrp transport update","undebug eigrp transport all","debug eigrp transport timers <seconds> <attempts>","undebug eigrp transport timers"})yield return s.Split(' ');
        if(mode==7)
        {
            yield return "metric weights 0 <k1> <k2> <k3> <k4> <k5>".Split(' ');yield return "no metric weights".Split(' ');
            foreach(string direction in new[]{"in","out"})foreach(string suffix in new[]{""," <interface>"})foreach(string no in new[]{"","no "})yield return (no+"distribute-list prefix <name> "+direction+suffix).Split(' ');
        }
    }
    private IEnumerable<string[]> EigrpNamedGrammar(int mode)
    {
        var forms=mode switch{
            21=>new[]{"address-family ipv4 unicast autonomous-system <as>","no address-family ipv4 unicast autonomous-system <as>",
                "address-family ipv4 unicast vrf <name> autonomous-system <as>","no address-family ipv4 unicast vrf <name> autonomous-system <as>",
                "address-family ipv4 vrf <name> autonomous-system <as>","no address-family ipv4 vrf <name> autonomous-system <as>","exit","end"},
            27=>new[]{"network <network>","network <network> <wildcard>","no network <network>","no network <network> <wildcard>","exit-address-family","exit","end"},
            23=>new[]{"passive-interface","no passive-interface","authentication mode md5","no authentication mode md5","authentication mode hmac-sha-256 <secret>","no authentication mode hmac-sha-256","authentication key-chain <name>","no authentication key-chain","summary-address <ip> <mask>","no summary-address <ip> <mask>","exit-af-interface","exit","end"},
            EigrpIpv6FamilyMode or EigrpIpv6InterfaceMode => Array.Empty<string>(),
            _=>new[]{"exit-address-family","exit-af-topology","exit","end"}};
        foreach(var f in forms)yield return f.Split(' ');
        if(mode is 22 or 24)foreach(var rule in GrammarForMode(7).Where(r=>r[0] is not ("exit" or "end" or "do")&&(mode!=24||new[]{"variance","maximum-paths","traffic-share","distribute-list","redistribute","default-metric"}.Contains(r[0]=="no"?r[1]:r[0]))))yield return rule;
        if(mode==22){yield return new[]{"af-interface","<interface>"};yield return new[]{"topology","base"};}
        foreach(var rule in GrammarForMode(1).Where(r=>r[0] is "show" or "write" or "ping" || r.SequenceEqual(new[]{"clear","ip","eigrp","neighbors"})))yield return new[]{"do"}.Concat(rule).ToArray();
    }
    private bool ExecuteEigrpControls(string[] tokens,out string response)
    {
        response="";var c=_state.RoutingFeatures.EigrpControls;bool no=tokens[0]=="no";var t=no?tokens.Skip(1).ToArray():tokens;
        if (_mode == 1 && tokens.SequenceEqual(new[] { "clear", "ip", "eigrp", "neighbors" }))
        {
            if (_topology == null) { response = "% Topology unavailable."; return true; }
            int count = TopologyEigrpRouting.ClearNeighbors(_topology, _device);
            count += TopologyEigrpWire.ClearNeighbors(_topology, _device);
            response = count == 0 ? "No IPv4 EIGRP neighbors to clear." : $"Cleared {count} IPv4 EIGRP neighbor(s).";
            return true;
        }
        if(_mode==1&&t.SequenceEqual(new[]{"show","ip","eigrp","controls"}))
        {response=$"EIGRP IPv4 {(_state.EigrpEnabled?"enabled":"disabled")}; AS {_state.EigrpAs}; configuration {(c.Name==""?"classic":c.Name)}\\nK values {string.Join(" ",c.Weights)}; native classic metric (link reliability 255/load 1); logical transport\\n".Replace("\\n","\n")+string.Join("\n",c.Filters.Select(x=>x.Key+" prefix-list "+x.Value));return true;}
        if(_mode==1&&t.SequenceEqual(new[]{"show","ip","eigrp","transport"}))
        {response=_topology==null?"% Topology unavailable.":TopologyEigrpReliable.Show(_topology,_device);return true;}
        if(_mode==1&&t.Length>=3&&t[0] is "show" or "debug" or "undebug"&&t[1]=="eigrp"&&t[2]=="transport")
        {if(_topology==null){response="% Topology unavailable.";return true;}if(t[0]=="show")response=TopologyEigrpReliable.Show(_topology,_device);else if(t[3]=="timers"){int seconds=5,attempts=3;if(t[0]=="debug"&&(!int.TryParse(t[4],out seconds)||seconds<1||seconds>60||!int.TryParse(t[5],out attempts)||attempts<1||attempts>20)){response="% Retry seconds 1..60 and attempts 1..20 required.";return true;}TopologyEigrpReliable.Timers(_topology,seconds,attempts);response="Simulator topology-wide EIGRP transport timers updated; runtime only.";}else{TopologyEigrpReliable.Fault(_topology,_device,t[3],t[0]=="debug");response="Simulator EIGRP transport fault updated; runtime only.";}return true;}
        if(_mode==2&&t.Length==3&&t[0]=="router"&&t[1]=="eigrp")
        {
            if(int.TryParse(t[2],out _))
            {if(c.Name!=""){response="% Remove the named EIGRP process before selecting classic mode.";return true;}return false;}
            if(_device.Kind is not ("Router" or "Layer3Switch")||!System.Text.RegularExpressions.Regex.IsMatch(t[2],@"^[A-Za-z][A-Za-z0-9_-]{0,31}$")){response="% Invalid named EIGRP process.";return true;}
            if(c.Name!=""&&c.Name!=t[2]){response="% One IPv4 EIGRP process is supported per device.";return true;}
            if(no){if(c.Name!=t[2]){response="% EIGRP name is not configured.";return true;}RemoveEigrp();_state.RoutingFeatures.EigrpVrfAddressFamilies.Clear();_state.RoutingFeatures.EigrpIpv6=new();}
            else{c.Name=t[2];_mode=21;}ConfigurationChanged?.Invoke();return true;
        }
        if (_mode == 27)
        {
            if (t[0] is "exit" or "exit-address-family") { _mode = 21; return true; }
            if (t[0] != "network") return false;
            response = ConfigureEigrpVrfNetwork(t, no);
            return true;
        }
        if(_mode==21&&t[0]=="address-family")
        {
            if (t.Length >= 6) { response = ConfigureEigrpVrf(t, no); return true; }
            if(!int.TryParse(t[^1],out int asn)||asn<1||asn>65535||_state.EigrpEnabled&&_state.EigrpAs!=asn){response="% Invalid AS or another IPv4 AS is already active.";return true;}
            if(no){string name=c.Name;RemoveEigrp();_state.RoutingFeatures.EigrpControls.Name=name;}else{_state.EigrpAs=asn;_state.EigrpEnabled=true;_mode=22;}ConfigurationChanged?.Invoke();return true;
        }
        if(_mode is >=21 and <=24)
        {
            if(tokens[0] is "exit" or "exit-address-family" or "exit-af-interface" or "exit-af-topology")
            {_mode=_mode==21?2:_mode==22?21:22;return true;}
            if(tokens[0]=="end")return false;
            if(_mode==22&&t[0]=="af-interface")
            {if(!EigrpPort(t[1],true,out _eigrpAfPort)){response="% Interface not found or ambiguous.";return true;}_mode=23;return true;}
            if(_mode==22&&t[0]=="topology"){_mode=24;return true;}
            if(tokens[0]=="do")return false;
            if(_mode==23)
            {
                if(t[0]=="passive-interface"){c.Passive[_eigrpAfPort]=!no;ConfigurationChanged?.Invoke();return true;}
                if(t.Length>=3&&t[0]=="authentication"&&t[1]=="mode"&&t[2]=="hmac-sha-256")
                {
                    if(!no&&(t[3].Length==0||Encoding.UTF8.GetByteCount(t[3])>80)){response="% Secret must contain 1 through 80 bytes.";return true;}
                    var auth=_state.RoutingFeatures.Authentication;if(!auth.EigrpInterfaces.TryGetValue(_eigrpAfPort,out var byAs))auth.EigrpInterfaces[_eigrpAfPort]=byAs=new();
                    if(!byAs.TryGetValue(_state.EigrpAs,out var settings))byAs[_state.EigrpAs]=settings=new();settings.Sha256Secret=no?"":t[3];settings.Md5=false;
                    if(settings.Sha256Secret==""&&settings.Chain=="")byAs.Remove(_state.EigrpAs);if(byAs.Count==0)auth.EigrpInterfaces.Remove(_eigrpAfPort);
                    ConfigurationChanged?.Invoke();return true;
                }
                string mapped=t[0]=="authentication"?"ip authentication "+(t[1]=="mode"?"mode eigrp "+_state.EigrpAs+" md5":"key-chain eigrp "+_state.EigrpAs+(no?"":" "+t[2])):"ip summary-address eigrp "+_state.EigrpAs+" "+string.Join(" ",t.Skip(1));
                if(_eigrpAfPort=="default"&&t[0]=="summary-address"){response="% Summary requires a specific interface.";return true;}
                int oldMode=_mode;string oldPort=_iface;_mode=3;_iface=_eigrpAfPort;try{response=ExecuteCore((no?"no ":"")+mapped);}finally{_mode=oldMode;_iface=oldPort;}return true;
            }
            if(_mode is 22 or 24){int mode=_mode;_mode=7;try{response=ExecuteCore(string.Join(" ",tokens));}finally{_mode=mode;}return true;}
        }
        if(_mode==7&&t[0]=="metric")
        {
            int[] k=new[]{1,0,1,0,0};if(!no){var parsed=t.Skip(3).Select(v=>int.TryParse(v,out int n)?n:-1).ToArray();if(parsed.Length!=5||parsed.Any(n=>n<0||n>255)||parsed.All(n=>n==0)){response="% K values must be 0 through 255 with a nonzero metric.";return true;}k=parsed;}c.Weights=k;
        }
        else if(_mode==7&&t[0]=="distribute-list")
        {
            string port="";if(t.Length==5&&!EigrpPort(t[4],false,out port)){response="% Interface not found or ambiguous.";return true;}
            string key=t[3]+"|"+port;if(no){if(c.Filters.GetValueOrDefault(key)==t[2])c.Filters.Remove(key);}else c.Filters[key]=t[2];
        }
        else return false;
        ConfigurationChanged?.Invoke();return true;
    }
    private bool EigrpPort(string name,bool defaults,out string port)
    {port="";if(defaults&&name=="default"){port=name;return true;}var options=InterfaceOptions(name).Where(p=>_state.Running.ContainsKey(p)).ToArray();if(options.Length!=1)return false;port=options[0];return true;}
    private void RemoveEigrp()
    {
        _state.RoutingFeatures.ClassicEigrpRouterId = "";
        _state.RoutingFeatures.EigrpNoAutoSummaryConfigured = false;
        _state.RoutingFeatures.EigrpStaticSeed = null;
        _state.RoutingFeatures.EigrpRedistributeStatic = false;
        _state.RoutingFeatures.EigrpBfdAllInterfaces=false;_state.RoutingFeatures.EigrpBfdInterfaces.Clear();_state.EigrpEnabled=false;_state.EigrpNetworks.Clear();_state.EigrpPassiveInterfaces.Clear();_state.EigrpRedistributeBgp=false;_state.RoutingFeatures.EigrpControls=new();_state.RoutingFeatures.EigrpOspfImport=new();_state.RoutingFeatures.EigrpIsisImport=null;_state.RoutingFeatures.EigrpRipImport=null;_state.RoutingFeatures.EigrpDefaultMetric=null;_state.RoutingFeatures.EigrpSummaries.Clear();_state.RoutingFeatures.EigrpStub=false;_state.RoutingFeatures.EigrpMinimumTrafficShare=false;_state.RoutingFeatures.EigrpVariance=1;_state.RoutingFeatures.EigrpMaximumPaths=4;if(_topology!=null)TopologyEigrpReliable.Reset(_topology,_device);}
}

