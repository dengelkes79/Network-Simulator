using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Text.Json.Serialization;

namespace CertExamStudio_V2._0;

public sealed class TopologyAccessList
{
    public string Name {get;set;}="";
    public bool Extended {get;set;}
    public List<TopologyAccessRule> Rules {get;set;}=new();
    [JsonIgnore] public long ImplicitDenies {get;set;}
}
public sealed class TopologyAccessRule
{
    public int Sequence {get;set;}
    public bool Permit {get;set;}
    public string Protocol {get;set;}="ip";
    public uint Source {get;set;}
    public uint SourceWildcard {get;set;}=uint.MaxValue;
    public uint Destination {get;set;}
    public uint DestinationWildcard {get;set;}=uint.MaxValue;
    public int? SourcePort {get;set;}
    public int? DestinationPort {get;set;}
    public string IcmpType {get;set;}="";
    [JsonIgnore] public long Matches {get;set;}
}
public sealed class TopologyAccessBinding
{
    public string In {get;set;}="";
    public string Out {get;set;}="";
}
internal static class TopologyAccessLists
{
    internal readonly record struct Packet(uint Source,uint Destination,string Protocol="icmp",int SourcePort=0,int DestinationPort=0,string IcmpType="echo", QuotedFlow? Quote=null, int Dscp=0);
    internal sealed record QuotedFlow(uint Source,uint Destination,string Protocol,int SourcePort,int DestinationPort);
    internal static bool Permit(TopologyDevice device,string port,bool inbound,Packet packet,bool count=false,bool local=false)
    {
        // Classic IOS routed-interface ACLs exempt locally generated outbound packets.
        if(local&&!inbound&&(device.Kind=="Router"||device.Kind=="Layer3Switch"))return true;
        var f=device.Cli.RoutingFeatures;
        if(!f.AccessBindings.TryGetValue(port,out var binding))return true;
        string name=inbound?binding.In:binding.Out;
        if(name.Length==0)return true;
        var acl=f.AccessLists.FirstOrDefault(a=>a.Name.Equals(name,StringComparison.OrdinalIgnoreCase));
        // An undefined or empty traffic ACL permits traffic in this modeled IOS subset.
        if(acl==null||acl.Rules.Count==0)return true;
        return Evaluate(acl,packet,count);
    }
    internal static bool MatchesPolicy(TopologyDevice device,string name,Packet packet) =>
        device.Cli.RoutingFeatures.AccessLists.FirstOrDefault(a=>a.Name.Equals(name,StringComparison.OrdinalIgnoreCase)) is {} acl &&
        Evaluate(acl,packet,false);

    private static bool Evaluate(TopologyAccessList acl,Packet packet,bool count)
    {
        foreach(var r in acl.Rules.OrderBy(r=>r.Sequence))
        {
            if((packet.Source&~r.SourceWildcard)!=(r.Source&~r.SourceWildcard))continue;
            if(acl.Extended&&((packet.Destination&~r.DestinationWildcard)!=(r.Destination&~r.DestinationWildcard)||
                r.Protocol!="ip"&&r.Protocol!=packet.Protocol&&!(r.Protocol=="41"&&packet.Protocol=="ipv6")||r.SourcePort.HasValue&&r.SourcePort!=packet.SourcePort||
                r.DestinationPort.HasValue&&r.DestinationPort!=packet.DestinationPort||r.IcmpType.Length>0&&r.IcmpType!=packet.IcmpType))continue;
            if(count)r.Matches++;
            return r.Permit;
        }
        if(count)acl.ImplicitDenies++;
        return false;
    }
    internal static bool ControlPair(TopologyDevice a,string ap,TopologyDevice b,string bp,string protocol,string multicast,int port=0)
    {
        if(a.Cli.RoutingFeatures.AccessBindings.Count==0&&b.Cli.RoutingFeatures.AccessBindings.Count==0)return true;
        if(!TopologyStaticRouting.ParseIp(a.Cli.Running[ap].Address,out uint ai)||!TopologyStaticRouting.ParseIp(b.Cli.Running[bp].Address,out uint bi)||
           !TopologyStaticRouting.ParseIp(multicast,out uint group))return false;
        return Permit(b,bp,true,new(ai,group,protocol,port,port))&&Permit(a,ap,true,new(bi,group,protocol,port,port))&&
            Permit(b,bp,true,new(ai,bi,protocol,port,port))&&Permit(a,ap,true,new(bi,ai,protocol,port,port));
    }
    internal static string Address(uint value,uint wildcard)=>wildcard==uint.MaxValue?"any":wildcard==0?"host "+TopologyStaticRouting.Format(value):TopologyStaticRouting.Format(value)+" "+TopologyStaticRouting.Format(wildcard);
    internal static string RuleText(TopologyAccessRule r,bool extended)=>$"{r.Sequence} {(r.Permit?"permit":"deny")} "+
        (extended?r.Protocol+" ":"")+Address(r.Source,r.SourceWildcard)+
        (extended?(r.SourcePort.HasValue?" eq "+r.SourcePort:"")+" "+Address(r.Destination,r.DestinationWildcard)+
            (r.DestinationPort.HasValue?" eq "+r.DestinationPort:"")+(r.IcmpType.Length>0?" "+r.IcmpType:""):"");
    internal static void Append(StringBuilder sb,TopologyRoutingFeatures f)
    {
        foreach(var a in f.AccessLists.OrderBy(a=>a.Name,StringComparer.OrdinalIgnoreCase))
        {
            sb.Append($"\nip access-list {(a.Extended?"extended":"standard")} {a.Name}");
            foreach(var r in a.Rules.OrderBy(r=>r.Sequence))sb.Append("\n "+RuleText(r,a.Extended));
            sb.Append("\n!");
        }
        foreach(var p in f.AccessBindings.OrderBy(p=>p.Key))
        {if(p.Value.In.Length+p.Value.Out.Length==0)continue;sb.Append("\ninterface "+p.Key);
            if(p.Value.In.Length>0)sb.Append("\n ip access-group "+p.Value.In+" in");
            if(p.Value.Out.Length>0)sb.Append("\n ip access-group "+p.Value.Out+" out");}
    }
}

public sealed partial class TopologyCliEngine
{
    private string _accessListName="";
    private IEnumerable<string[]> AccessGrammar(int mode)
    {
        if(mode==1)
        {foreach(var s in new[]{"show access-lists","show access-lists <name>","show ip access-lists","show ip access-lists <name>","clear access-list counters","clear access-list counters <name>","show ip interface <interface>"})yield return s.Split(' ');yield break;}
        if(mode==2)
        {
            foreach(var s in new[]{"ip access-list standard <name>","ip access-list extended <name>","no ip access-list standard <name>","no ip access-list extended <name>"})yield return s.Split(' ');
            yield return new[]{"no","access-list","<number>"};
            foreach(bool extended in new[]{false,true})
            foreach(var rule in AccessRuleGrammar(extended,false))
                yield return new[]{"access-list","<number>"}.Concat(rule).ToArray();
            yield break;
        }
        if(mode==3)
        {foreach(var direction in new[]{"in","out"}){yield return new[]{"ip","access-group","<name>",direction};yield return new[]{"no","ip","access-group","<name>",direction};}yield break;}
        if(mode!=12)yield break;
        yield return new[]{"end"};yield return new[]{"exit"};yield return new[]{"no","<sequence>"};
        var acl=_state.RoutingFeatures.AccessLists.FirstOrDefault(a=>a.Name.Equals(_accessListName,StringComparison.OrdinalIgnoreCase));
        foreach(var rule in AccessRuleGrammar(acl?.Extended==true,true))yield return rule;
    }
    private static IEnumerable<string[]> AccessRuleGrammar(bool extended,bool sequences)
    {
        var addresses=new[]{"any","host <ip>","<ip> <wildcard>"};
        var prefixes=sequences?new[]{"","<sequence> "}:new[]{""};
        foreach(var prefix in prefixes)
        foreach(var action in new[]{"permit","deny"})
        {
            if(!extended)
            {
                foreach(var src in addresses.Append("<ip>"))yield return (prefix+action+" "+src).Split(' ');
                continue;
            }
            foreach(var src in addresses)
            foreach(var proto in new[]{"ip","icmp","tcp","udp","ospf","eigrp","41"})
            foreach(var dst in addresses)
            foreach(var sp in proto is "tcp" or "udp"?new[]{""," eq <port>"}:new[]{""})
            foreach(var suffix in proto=="icmp"?new[]{""," echo"," echo-reply"," time-exceeded"," unreachable"}:proto is "tcp" or "udp"?new[]{""," eq <port>"}:new[]{""})
                yield return (prefix+action+" "+proto+" "+src+sp+" "+dst+suffix).Split(' ');
        }
    }
    private static bool StandardAclNumber(int n)=>n is >=1 and <=99 or >=1300 and <=1999;
    private static bool ExtendedAclNumber(int n)=>n is >=100 and <=199 or >=2000 and <=2699;

    private bool ExecuteAccess(string[] t,out string response)
    {
        response="";var f=_state.RoutingFeatures;
        bool show=t.Length>=2&&t[0]=="show"&&(t[1]=="access-lists"||t.Length>=3&&t[1]=="ip"&&t[2]=="access-lists");
        if(show)
        {
            int at=t[1]=="ip"?3:2;var lists=f.AccessLists.Where(a=>t.Length==at||a.Name.Equals(t[at],StringComparison.OrdinalIgnoreCase));
            response=string.Join("\n",lists.Select(a=>$"{(a.Extended?"Extended":"Standard")} IP access list {a.Name}\n"+
                string.Join("\n",a.Rules.OrderBy(r=>r.Sequence).Select(r=>" "+TopologyAccessLists.RuleText(r,a.Extended)+$" ({r.Matches} matches)"))+$"\n Implicit deny: {a.ImplicitDenies} matches (simulated)"));
            if(response.Length==0)response="No matching IP access lists.";return true;
        }
        if(t.Length>=3&&t[0]=="clear"&&t[1]=="access-list"&&t[2]=="counters")
        {foreach(var a in f.AccessLists.Where(a=>t.Length==3||a.Name.Equals(t[3],StringComparison.OrdinalIgnoreCase))){a.ImplicitDenies=0;foreach(var r in a.Rules)r.Matches=0;}return true;}
        if(t.Length==4&&t[0]=="show"&&t[1]=="ip"&&t[2]=="interface"&&t[3]!="brief")
        {
            var ports=InterfaceOptions(t[3]);if(ports.Length!=1){response="% Specify an unambiguous interface.";return true;}
            var b=f.AccessBindings.GetValueOrDefault(ports[0],new());response=$"{ports[0]}\n Inbound access list is {(b.In.Length>0?b.In:"not set")}\n Outgoing access list is {(b.Out.Length>0?b.Out:"not set")}";return true;
        }
        bool no=t[0]=="no";var w=no?t.Skip(1).ToArray():t;
        if(w.Length>=2&&w[0]=="access-list"&&_mode>=2)
        {
            if(_device.Kind is not ("Router" or "Layer3Switch")){response="% Routed ACLs require a router or Layer 3 switch.";return true;}
            if(!int.TryParse(w[1],out int number)||!StandardAclNumber(number)&&!ExtendedAclNumber(number))
            {response="% Specify a valid standard or extended IPv4 ACL number.";return true;}
            string name=number.ToString();
            var acl=f.AccessLists.FirstOrDefault(a=>a.Name==name);
            if(no)f.AccessLists.RemoveAll(a=>a.Name==name);
            else
            {
                var list=acl??new TopologyAccessList{Name=name,Extended=ExtendedAclNumber(number)};
                if(!AddAccessRule(list,w.Skip(2).ToArray(),out response))return true;
                if(acl==null)f.AccessLists.Add(list);
            }
        }
        else if(_mode==2&&w.Length==4&&w[0]=="ip"&&w[1]=="access-list")
        {
            if(_device.Kind is not ("Router" or "Layer3Switch")){response="% Routed ACLs require a router or Layer 3 switch.";return true;}
            bool extended=w[2]=="extended";string name=w[3];
            if(int.TryParse(name,out int number)&&!(extended?ExtendedAclNumber(number):StandardAclNumber(number)))
            {response="% ACL number is outside the selected type range.";return true;}
            var acl=f.AccessLists.FirstOrDefault(a=>a.Name.Equals(name,StringComparison.OrdinalIgnoreCase));
            if(acl!=null&&acl.Extended!=extended){response="% An access list with that name has a different type.";return true;}
            if(no)f.AccessLists.RemoveAll(a=>a.Name.Equals(name,StringComparison.OrdinalIgnoreCase));
            else {if(acl==null)f.AccessLists.Add(new(){Name=name,Extended=extended});_accessListName=name;_mode=12;}
        }
        else if(_mode==3&&w.Length==4&&w[0]=="ip"&&w[1]=="access-group")
        {
            if(_device.Kind is not ("Router" or "Layer3Switch" or "Switch") ||
                IsSwitch && !_iface.StartsWith("Vlan",StringComparison.OrdinalIgnoreCase) &&
                (_state.Running.GetValueOrDefault(_iface)?.RoutedPort == true ? _device.Kind != "Layer3Switch" : IsNxos || w[3] != "in"))
            {response="% Use a routed interface or an IOS switchport ingress ACL.";return true;}
            var b=f.AccessBindings.GetValueOrDefault(_iface,new());string old=w[3]=="in"?b.In:b.Out;
            if(no&&!old.Equals(w[2],StringComparison.OrdinalIgnoreCase))return true;
            if(w[3]=="in")b.In=no?"":w[2];else b.Out=no?"":w[2];
            if(b.In.Length+b.Out.Length==0)f.AccessBindings.Remove(_iface);else f.AccessBindings[_iface]=b;
        }
        else if(_mode==12)
        {
            if(t[0] is "end" or "exit" or "do")return false;
            var acl=f.AccessLists.FirstOrDefault(a=>a.Name.Equals(_accessListName,StringComparison.OrdinalIgnoreCase));
            if(acl==null){response="% No active access list.";return true;}
            if(no){if(t.Length!=2||!int.TryParse(t[1],out int n)||n<1){response="% Specify a positive sequence.";return true;}acl.Rules.RemoveAll(r=>r.Sequence==n);}
            else if(!AddAccessRule(acl,t,out response))return true;
        }
        else return false;
        ConfigurationChanged?.Invoke();return true;
    }
    private static bool AddAccessRule(TopologyAccessList acl,string[] t,out string response)
    {
        response="";
        int at=0,seq=acl.Rules.Count==0?10:acl.Rules.Max(r=>r.Sequence)+10;
        if(t.Length>0&&int.TryParse(t[at],out int explicitSequence)){seq=explicitSequence;at++;}
        if(seq<1||seq>int.MaxValue-10){response="% Invalid ACL sequence.";return false;}
        if(at>=t.Length || t[at] is not ("permit" or "deny")){response="% Specify permit or deny.";return false;}
        var rule=new TopologyAccessRule{Sequence=seq,Permit=t[at++]=="permit"};
        if(acl.Extended)
        {
            if(at>=t.Length || t[at] is not ("ip" or "icmp" or "tcp" or "udp" or "ospf" or "eigrp" or "41"))
            {response="% Specify an IPv4 protocol for an extended ACL.";return false;}
            rule.Protocol=t[at++];
        }
        bool Address(out uint ip,out uint wildcard)
        {
            ip=0;wildcard=uint.MaxValue;if(at>=t.Length)return false;
            if(t[at]=="any"){at++;return true;}
            if(t[at]=="host"){at++;wildcard=0;return at<t.Length&&TopologyStaticRouting.ParseIp(t[at++],out ip);}
            if(!TopologyStaticRouting.ParseIp(t[at++],out ip))return false;
            if(!acl.Extended&&at==t.Length){wildcard=0;return true;}
            return at<t.Length&&TopologyStaticRouting.ParseIp(t[at++],out wildcard);
        }
        bool Port(out int? value){value=null;if(at>=t.Length||t[at]!="eq")return true;at++;if(at>=t.Length)return false;
            string port=t[at++];int n=port switch{"ssh"=>22,"telnet"=>23,"www"=>80,"https"=>443,"domain"=>53,"bgp"=>179,_=>int.TryParse(port,out int parsed)?parsed:-1};if(n<0||n>65535)return false;value=n;return true;}
        if(!Address(out uint src,out uint sw)){response="% Invalid source address or wildcard.";return false;}rule.Source=src;rule.SourceWildcard=sw;
        if(acl.Extended)
        {
            if(rule.Protocol is "tcp" or "udp"){if(!Port(out int? sp)){response="% Invalid source port.";return false;}rule.SourcePort=sp;}
            if(!Address(out uint dst,out uint dw)){response="% Invalid destination address or wildcard.";return false;}rule.Destination=dst;rule.DestinationWildcard=dw;
            if(rule.Protocol is "tcp" or "udp"){if(!Port(out int? dp)){response="% Invalid destination port.";return false;}rule.DestinationPort=dp;}
            else if(rule.Protocol=="icmp"&&at<t.Length)rule.IcmpType=t[at++];
        }
        if(at!=t.Length){response="% Unsupported ACL rule syntax.";return false;}
        acl.Rules.RemoveAll(r=>r.Sequence==seq);acl.Rules.Add(rule);
        return true;
    }
}

