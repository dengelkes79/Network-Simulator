using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace CertExamStudio_V2._0;

public sealed class TopologyAsaInterface
{
    public string Name { get; set; } = "";
    public int? SecurityLevel { get; set; }
    public int EffectiveLevel => SecurityLevel ?? (Name.Equals("inside",StringComparison.OrdinalIgnoreCase)?100:0);
}
public sealed class TopologyAsaSettings
{
    public Dictionary<string,TopologyAsaInterface> Interfaces { get; set; } = new(StringComparer.OrdinalIgnoreCase);
    public Dictionary<string,TopologyAsaObject> Objects {get;set;}=new();
    public Dictionary<string,List<string>> NetworkGroups { get; set; } = new();
    public List<string> AccessRules { get; set; } = new();
    public Dictionary<string,string> AccessGroups { get; set; } = new();
    public bool InspectIcmp { get; set; }
    public bool GlobalPolicy { get; set; }
    public bool SameInter { get; set; }
    public bool SameIntra { get; set; }
    public TopologyAsaSettings Clone()=>JsonSerializer.Deserialize<TopologyAsaSettings>(JsonSerializer.Serialize(this))!;
}

public sealed partial class TopologyCliEngine
{
    private bool IsAsa => _device.Kind=="Firewall";
    private TopologyAsaInterface AsaInterface(string port)
    {
        if(!_state.Asa.Interfaces.TryGetValue(port,out var value))_state.Asa.Interfaces[port]=value=new();
        return value;
    }
    private IEnumerable<string[]> AsaRules()
    {
        foreach(var rule in AsaGroupRules())yield return rule;
        foreach(var rule in AsaDiagnosticRules())yield return rule;
        foreach(var rule in AsaNatRules())yield return rule;
        foreach(var rule in AsaPolicyRules())yield return rule;
        foreach(string text in new[]{"enable","disable","configure terminal","show version","show firewall","show interface ip brief","show nameif","show route","show running-config","show running-config interface <port>","show startup-config","ping <address>","write","write memory","copy running-config startup-config","write erase","reload","exit"})yield return text.Split(' ');
        if(_mode>=2)foreach(string text in new[]{"end","hostname <name>","interface <port>","route <name> <network> <mask> <gateway>","route <name> <network> <mask> <gateway> <distance>","no route <name> <network> <mask> <gateway>","no route <name> <network> <mask> <gateway> <distance>"})yield return text.Split(' ');
        if(_mode==3)foreach(string text in new[]{"nameif <name>","no nameif","security-level <level>","no security-level","ip address <address> <mask>","no ip address","description <text>","shutdown","no shutdown"})yield return text.Split(' ');
    }
    private string[] AsaCandidates(string text,bool next)
    {
        var w=Words(text);int count=next?w.Length:Math.Max(0,w.Length-1);
        return AsaRules().Where(r=>r.Length>count && Enumerable.Range(0,Math.Min(count,w.Length)).All(i=>Parameter(r[i])||r[i].StartsWith(w[i],StringComparison.OrdinalIgnoreCase)))
            .Select(r=>r[count]).Where(x=>next||w.Length==0||Parameter(x)||x.StartsWith(w[^1],StringComparison.OrdinalIgnoreCase)).Distinct().ToArray();
    }
    private string ExecuteAsa(string raw)
    {
        if(BootInProgress || _state.IsBooting)return "% Device is booting.";
        if(raw.EndsWith('?'))return Help(raw[..^1]);
        var w=Words(raw);if(w.Length==0)return "";
        if(ExecuteAsaGroups(w,out string groupResult))return groupResult;
        if(ExecuteAsaDiagnostic(w,out string diagnosticResult))return diagnosticResult;
        if(ExecuteAsaNat(w,out string natResult))return natResult;
        if(ExecuteAsaPolicy(w,out string policyResult))return policyResult;
        var rules=AsaRules().Where(r=>r.Length==w.Length && r.Select((v,i)=>Parameter(v)||v.StartsWith(w[i],StringComparison.OrdinalIgnoreCase)).All(x=>x)).ToList();
        if(rules.Count!=1)return rules.Count>1?"% Ambiguous ASA command.":"% Unsupported ASA command. Type ? for supported commands.";
        var t=rules[0].Select((v,i)=>Parameter(v)?w[i]:v).ToArray();string c=string.Join(" ",t);
        if(c=="write")return ExecuteIosCore("write memory");
        if(c=="enable"||c=="disable"||c=="exit"||c=="end"||c=="configure terminal"||c=="reload"||c=="write erase"||c=="write memory"||c=="copy running-config startup-config"||t[0]=="hostname")
            return ExecuteIosCore(c);
        if(_mode==0)return "% Privileged mode required. Enter enable.";
        if(c=="show version")return "Cisco ASA educational simulation\nASA 9.18-style CLI subset - Stage 5\nFirewall mode: Router\nSecurity-level forwarding, interface ACLs and simulated flow tracking enabled. Object static NAT, static PAT and interface PAT enabled.";
        if(c=="show firewall")return "Firewall mode: Router";
        if(c=="show running-config")return AsaConfig(false);
        if(c=="show startup-config")return _state.Startup.Count==0?"Startup configuration is not present.":AsaConfig(true);
        if(t.Length==4&&t[0]=="show"&&t[1]=="running-config")
        {
            var p=InterfaceOptions(t[3]);return p.Length==1?SelectConfigSection(AsaConfig(false),"^interface "+Regex.Escape(p[0])+"$"):"% Invalid or ambiguous ASA interface.";
        }
        if(c=="show route")
        {
            string result=TopologyStaticRouting.Show(_device,_topology);
            foreach(var i in _state.Asa.Interfaces.OrderByDescending(x=>x.Key.Length))if(i.Value.Name.Length>0)result=result.Replace(i.Key,i.Value.Name,StringComparison.Ordinal);
            return result;
        }
        if(c=="show nameif")return "Interface  Name  Security\n"+string.Join("\n",_state.Asa.Interfaces.Where(x=>x.Value.Name.Length>0).Select(x=>$"{x.Key}  {x.Value.Name}  {x.Value.EffectiveLevel}"));
        if(c=="show interface ip brief")return "Interface  Name  IP address  Status\n"+string.Join("\n",_state.Running.Select(x=>$"{x.Key}  {_state.Asa.Interfaces.GetValueOrDefault(x.Key)?.Name ?? ""}  {x.Value.Address}  {(x.Value.AdminUp?(_topology!=null&&TopologyLinkRuntime.IsOperational(_topology,_device,x.Key)?"up":"down"):"administratively down")}"));
        if(t[0]=="ping")return TopologyPingSimulator.Ping(_device,_topology,t[1]);
        if(_mode<2)return "% Enter configure terminal first.";
        if(t[0]=="interface")
        {
            var ports=InterfaceOptions(t[1]).Where(p=>_device.Interfaces.Contains(p)).ToArray();
            if(ports.Length!=1)return "% Invalid or ambiguous ASA interface.";
            _iface=ports[0];_mode=3;AsaInterface(_iface);return "";
        }
        bool no=t[0]=="no";int off=no?1:0;
        if(t[off]=="route")
        {
            var port=_state.Asa.Interfaces.FirstOrDefault(x=>x.Value.Name.Equals(t[off+1],StringComparison.OrdinalIgnoreCase));
            if(port.Key==null)return "% Unknown nameif. Configure the named interface first.";
            if(!TopologyStaticRouting.ParseIp(t[off+2],out uint network)||!TopologyStaticRouting.ParseMask(t[off+3],out uint mask)||(network&mask)!=network||!TopologyDhcpServer.Unicast(t[off+4],out uint gateway))return "% Invalid ASA route network, mask or next hop.";
            int distance=1;if(t.Length>off+5&&(!int.TryParse(t[off+5],out distance)||distance<1||distance>254))return "% Route distance must be 1 through 254.";
            var cfg=_state.Running[port.Key];
            if(!no&&(!TopologyStaticRouting.ParseIp(cfg.Address,out uint own)||!TopologyStaticRouting.ParseMask(cfg.Mask,out uint ownMask)||(gateway&ownMask)!=(own&ownMask)||gateway==own))return "% Next hop must be another address on the named interface subnet.";
            var old=_state.StaticRoutes.Where(x=>x.Network==t[off+2]&&x.Mask==t[off+3]&&x.ExitInterface==port.Key&&x.NextHop==t[off+4]&&x.Distance==distance).ToArray();
            if(no){foreach(var r in old)_state.StaticRoutes.Remove(r);}
            else if(old.Length==0)_state.StaticRoutes.Add(new(){Network=t[off+2],Mask=t[off+3],NextHop=t[off+4],ExitInterface=port.Key,Distance=distance});
            ConfigurationChanged?.Invoke();return "";
        }
        if(_mode!=3)return "% Select an interface first.";
        var current=AsaInterface(_iface);var state=_state.Running[_iface];
        if(t[off]=="nameif")
        {
            if(no){current.Name="";current.SecurityLevel=null;}
            else
            {
                string value=t[1];if(!Regex.IsMatch(value,"^[A-Za-z][A-Za-z0-9_-]{0,47}$"))return "% Invalid interface name.";
                if(_state.Asa.Interfaces.Any(x=>x.Key!=_iface&&x.Value.Name.Equals(value,StringComparison.OrdinalIgnoreCase)))return "% Interface name is already assigned.";
                current.Name=value;
            }
        }
        else if(t[off]=="security-level")
        {if(no)current.SecurityLevel=null;else {if(!int.TryParse(t[1],out int level)||level<0||level>100)return "% Security level must be 0 through 100.";current.SecurityLevel=level;}}
        else if(t[off]=="shutdown")state.AdminUp=no;
        else if(t[off]=="description")state.Description=t[1];
        else if(t[off]=="ip")
        {
            if(no){state.Address="unassigned";state.Mask="";}
            else
            {
                if(!TopologyDhcpServer.Unicast(t[2],out uint ip)||!TopologyStaticRouting.ParseMask(t[3],out uint mask)||mask==0||mask==uint.MaxValue||(mask!=0xfffffffe && ((ip&~mask)==0||(ip&~mask)==~mask)))return "% Enter a valid interface IPv4 host address and mask.";
                foreach(var i in _state.Running.Where(x=>x.Key!=_iface))
                    if(TopologyStaticRouting.ParseIp(i.Value.Address,out uint other)&&TopologyStaticRouting.ParseMask(i.Value.Mask,out uint otherMask)&&(ip&(mask&otherMask))==(other&(mask&otherMask)))return "% ASA routed interfaces must use separate subnets.";
                state.Address=t[2];state.Mask=t[3];
            }
        }
        else return "% Unsupported ASA interface command.";
        ConfigurationChanged?.Invoke();return "";
    }
    private string AsaConfig(bool startup)
    {
        var a=startup?_state.StartupAsa:_state.Asa;var interfaces=startup?_state.Startup:_state.Running;
        var sb=new StringBuilder("! CertExam Studio simulated Cisco ASA - Stage 5\nhostname "+(startup?_state.StartupHostname:_state.Hostname));
        foreach(var i in interfaces)
        {
            sb.Append("\n!\ninterface ").Append(i.Key);var cfg=a.Interfaces.GetValueOrDefault(i.Key);
            if(cfg?.Name.Length>0)sb.Append("\n nameif ").Append(cfg.Name).Append("\n security-level ").Append(cfg.EffectiveLevel);
            else if(cfg?.SecurityLevel!=null)sb.Append("\n security-level ").Append(cfg.SecurityLevel);
            if(i.Value.Description.Length>0)sb.Append("\n description ").Append(i.Value.Description);
            if(i.Value.Address!="unassigned")sb.Append("\n ip address ").Append(i.Value.Address).Append(' ').Append(i.Value.Mask);
            sb.Append(i.Value.AdminUp?"\n no shutdown":"\n shutdown");
        }
        foreach(var r in startup?_state.StartupStaticRoutes:_state.StaticRoutes)
            sb.Append("\n!\nroute ").Append(a.Interfaces.GetValueOrDefault(r.ExitInterface)?.Name ?? r.ExitInterface).Append(' ').Append(r.Network).Append(' ').Append(r.Mask).Append(' ').Append(r.NextHop).Append(' ').Append(r.Distance);
        TopologyAsaNat.Append(sb,a);
        TopologyAsaGroups.Append(sb,a);
        AppendAsaPolicy(sb,a);
        return sb.Append("\n!").ToString();
    }
}
