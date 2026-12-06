using System;
using System.Collections.Generic;
using System.Linq;
using System.Runtime.CompilerServices;
using System.Text;
using System.Text.Json;

namespace CertExamStudio_V2._0;

// A bounded simulator flow table; this does not implement TCP sequence/flag validation.
internal static class TopologyAsaPolicy
{
    internal static Func<DateTime> Clock=()=>DateTime.UtcNow;
    private sealed record Flow(TopologyAccessLists.Packet Packet,string In,string Out,DateTime Expires);
    private sealed class Runtime
    {
        internal string Config="";
        internal List<Flow> Flows=new();
        internal Dictionary<string,long> Hits=new();
    }
    private static readonly ConditionalWeakTable<TopologyCliState,Runtime> States=new();
    private static Runtime State(TopologyDevice d)
    {
        var r=States.GetOrCreateValue(d.Cli);
        string config=JsonSerializer.Serialize(d.Cli.Asa)+JsonSerializer.Serialize(d.Cli.Running)+JsonSerializer.Serialize(d.Cli.StaticRoutes);
        if(r.Config!=config){r.Config=config;r.Flows.Clear();}
        r.Flows.RemoveAll(f=>f.Expires<=Clock());
        return r;
    }
    private sealed class QueryScope : IDisposable
    {
        private readonly List<(TopologyCliState Key,Runtime Value)> _saved=new();
        internal QueryScope(NetworkTopologyData t){foreach(var d in t.Devices.Where(d=>d.Kind=="Firewall")){var r=State(d);_saved.Add((d.Cli,r));States.Remove(d.Cli);States.Add(d.Cli,new Runtime{Config=r.Config,Flows=new(r.Flows),Hits=new(r.Hits)});}}
        public void Dispose(){foreach(var item in _saved){States.Remove(item.Key);States.Add(item.Key,item.Value);}}
    }
    internal static IDisposable Query(NetworkTopologyData t)=>new QueryScope(t);
    internal static void Clear(TopologyDevice d)=>States.Remove(d.Cli);
    internal static void ClearConnections(TopologyDevice d)=>State(d).Flows.Clear();
    internal static string Connections(TopologyDevice d)
    {
        var r=State(d);
        return $"{r.Flows.Count} simulated connections\n"+string.Join("\n",r.Flows.Select(f=>$"{f.Packet.Protocol} {f.In} {TopologyStaticRouting.Format(f.Packet.Source)}:{f.Packet.SourcePort} -> {f.Out} {TopologyStaticRouting.Format(f.Packet.Destination)}:{f.Packet.DestinationPort}"));
    }
    internal static string Access(TopologyDevice d,string name="")
    {
        var r=State(d);return string.Join("\n",d.Cli.Asa.AccessRules.Where(x=>name.Length==0||x.Split(' ')[1]==name).Select(x=>x+$" (hitcnt={r.Hits.GetValueOrDefault(x)})"));
    }
    internal static void ClearCounters(TopologyDevice d)=>State(d).Hits.Clear();
    internal static bool Parse(string text,out TopologyAccessRule rule,TopologyAsaSettings? settings=null,TopologyAccessLists.Packet? packet=null)
    {
        rule=new();var result=rule;var t=text.Split(' ',StringSplitOptions.RemoveEmptyEntries);int at=3;bool source=true;
        if(t.Length<7||t[0]!="access-list"||t[2]!="extended"||t[3] is not ("permit" or "deny")||t[4] is not ("ip" or "icmp" or "tcp" or "udp"))return false;
        result.Permit=t[at++]=="permit";result.Protocol=t[at++];
        bool Address(out uint ip,out uint wc)
        {
            ip=0;wc=uint.MaxValue;if(at>=t.Length)return false;
            if(t[at] is "object-group" or "object")
            {
                string kind=t[at++];if(at>=t.Length||settings==null)return false;string name=t[at++];
                if(kind=="object-group"?!settings.NetworkGroups.ContainsKey(name):!settings.Objects.TryGetValue(name,out var obj)||obj.Address.Length==0)return false;
                if(packet.HasValue){uint address=source?packet.Value.Source:packet.Value.Destination;if(!TopologyAsaGroups.Matches(settings,kind,name,address))return false;ip=address;wc=0;}
                return true;
            }
            if(t[at]=="any"){at++;return true;}
            if(t[at]=="host"){at++;wc=0;return at<t.Length&&TopologyDhcpServer.Unicast(t[at++],out ip);}
            if(at+1>=t.Length||!TopologyStaticRouting.ParseIp(t[at++],out ip)||!TopologyStaticRouting.ParseMask(t[at++],out uint mask)||(ip&mask)!=ip)return false;
            wc=~mask;return true;
        }
        bool Port(out int? port)
        {
            port=null;if(at>=t.Length||t[at]!="eq")return true;at++;if(at>=t.Length)return false;
            string v=t[at++];int n=v switch{"ssh"=>22,"telnet"=>23,"www"=>80,"https"=>443,"domain"=>53,_=>int.TryParse(v,out int num)?num:-1};
            if(n<0||n>65535)return false;port=n;return true;
        }
        if(!Address(out uint src,out uint sw))return false;result.Source=src;result.SourceWildcard=sw;
        if(result.Protocol is "tcp" or "udp"){if(!Port(out int? sp))return false;result.SourcePort=sp;}
        source=false;
        if(!Address(out uint dst,out uint dw))return false;result.Destination=dst;result.DestinationWildcard=dw;
        if(result.Protocol is "tcp" or "udp"){if(!Port(out int? dp))return false;result.DestinationPort=dp;}
        else if(result.Protocol=="icmp"&&at<t.Length){string v=t[at++];if(v is not ("echo" or "echo-reply" or "time-exceeded" or "unreachable"))return false;result.IcmpType=v;}
        return at==t.Length;
    }
    private static bool Match(TopologyAccessRule r,TopologyAccessLists.Packet p)=>(p.Source&~r.SourceWildcard)==r.Source && (p.Destination&~r.DestinationWildcard)==r.Destination && (r.Protocol=="ip"||r.Protocol==p.Protocol) && (!r.SourcePort.HasValue||r.SourcePort==p.SourcePort) && (!r.DestinationPort.HasValue||r.DestinationPort==p.DestinationPort) && (r.IcmpType.Length==0||r.IcmpType==p.IcmpType);
    private static bool Acl(TopologyDevice d,Runtime runtime,string name,TopologyAccessLists.Packet p,bool count,out string detail)
    {
        detail="ACL "+name+" implicit deny";
        foreach(var text in d.Cli.Asa.AccessRules.Where(x=>x.Split(' ')[1]==name))
            if(Parse(text,out var rule,d.Cli.Asa,p)&&Match(rule,p)){detail=text;if(count)runtime.Hits[text]=runtime.Hits.GetValueOrDefault(text)+1;return rule.Permit;}
        if(count)runtime.Hits["implicit "+name]=runtime.Hits.GetValueOrDefault("implicit "+name)+1;
        return false; // An empty/undefined applied ASA ACL fails closed.
    }
    internal static bool Permit(TopologyDevice d,string input,string output,TopologyAccessLists.Packet p,bool count)=>Permit(d,input,output,p,count,out _,out _);
    internal static bool Permit(TopologyDevice d,string input,string output,TopologyAccessLists.Packet p,bool count,out string reason,out string detail)
    {
        reason="unconfigured-interface";detail="Both interfaces require nameif.";
        var a=d.Cli.Asa;var runtime=State(d);
        if(!a.Interfaces.TryGetValue(input,out var i)||!a.Interfaces.TryGetValue(output,out var o)||i.Name.Length==0||o.Name.Length==0)return false;
        if(input==output?!a.SameIntra:i.EffectiveLevel==o.EffectiveLevel&&!a.SameInter){reason="same-security";detail="Same-security interface permission is disabled.";return false;}
        var reverse=runtime.Flows.FirstOrDefault(f=>f.In==output&&f.Out==input&&f.Packet.Source==p.Destination&&f.Packet.Destination==p.Source&&f.Packet.Protocol==p.Protocol&&
            (p.Protocol=="icmp"?p.IcmpType=="echo-reply"&&f.Packet.SourcePort==p.DestinationPort:f.Packet.SourcePort==p.DestinationPort&&f.Packet.DestinationPort==p.SourcePort));
        bool established=reverse!=null;
        detail="Existing simulated flow";reason="acl-drop";
        bool forward=runtime.Flows.Any(f=>f.In==input&&f.Out==output&&f.Packet==p);
        if(!established&&!forward)
        {
            detail=$"Security levels {i.EffectiveLevel} -> {o.EffectiveLevel}";
            bool allowed=a.AccessGroups.TryGetValue("in:"+input,out string? acl)?Acl(d,runtime,acl,p,count,out detail):i.EffectiveLevel>o.EffectiveLevel||(input==output?a.SameIntra:i.EffectiveLevel==o.EffectiveLevel&&a.SameInter);
            if(!allowed){if(!a.AccessGroups.ContainsKey("in:"+input))reason="security-level";return false;}
        }
        if(a.AccessGroups.TryGetValue("out:"+output,out string? outbound)&&!established&&!forward&&!Acl(d,runtime,outbound,p,count,out detail))return false;
        {
            if(established&&p.Protocol=="icmp")runtime.Flows.Remove(reverse!);
            else if(!established&&!forward&&(p.Protocol is "tcp" or "udp"||p.Protocol=="icmp"&&p.IcmpType=="echo"&&a.InspectIcmp&&a.GlobalPolicy))
            {
                if(runtime.Flows.Count>=4096)runtime.Flows.RemoveAt(0);
                runtime.Flows.Add(new(p,input,output,Clock().AddSeconds(p.Protocol=="icmp"?10:p.Protocol=="udp"?120:300)));
            }
        }
        return true;
    }
}

public sealed partial class TopologyCliEngine
{
    private IEnumerable<string[]> AsaPolicyRules()
    {
        foreach(string s in new[]{"show access-list","show access-list <name>","show conn","clear conn","clear access-list counters"})yield return s.Split(' ');
        if(_mode>=2)
        {
            foreach(string s in new[]{"policy-map global_policy","service-policy global_policy global","no service-policy global_policy global","same-security-traffic permit inter-interface","no same-security-traffic permit inter-interface","same-security-traffic permit intra-interface","no same-security-traffic permit intra-interface"})yield return s.Split(' ');
            foreach(string dir in new[]{"in","out"})foreach(string prefix in new[]{"","no "})yield return ($"{prefix}access-group <name> {dir} interface <nameif>").Split(' ');
            foreach(string addr in new[]{"any any","host <source> any","any host <destination>","host <source> host <destination>","<network> <mask> any"})
                foreach(string action in new[]{"permit","deny"})foreach(string protocol in new[]{"ip","icmp","tcp","udp"})yield return ($"access-list <name> extended {action} {protocol} {addr}").Split(' ');
        }
        if(_mode==14)yield return "class inspection_default".Split(' ');
        if(_mode==15){yield return "inspect icmp".Split(' ');yield return "no inspect icmp".Split(' ');}
    }
    private bool ExecuteAsaPolicy(string[] w,out string result)
    {
        result="";
        var matches=AsaPolicyRules().Where(r=>r.Length==w.Length&&r.Select((v,i)=>Parameter(v)||v.StartsWith(w[i],StringComparison.OrdinalIgnoreCase)).All(x=>x)).ToArray();
        if(matches.Length==1)w=matches[0].Select((v,i)=>Parameter(v)?w[i]:v).ToArray();
        string c=string.Join(" ",w);bool no=w[0]=="no";int off=no?1:0;
        if(w.Length<=off)return false;
        bool policy=w[off] is "access-list" or "access-group" or "policy-map" or "service-policy" or "same-security-traffic" or "inspect" or "class" || c.StartsWith("show conn")||c.StartsWith("show access-list")||c.StartsWith("clear conn")||c=="clear access-list counters";
        if(c=="exit"&&_mode is 14 or 15){_mode=_mode==15?14:2;return true;}
        if(!policy)return false;
        if(_mode==0){result="% Privileged mode required. Enter enable.";return true;}
        if(c=="show conn"){result=TopologyAsaPolicy.Connections(_device);return true;}
        if(w.Length is 2 or 3&&w[0]=="show"&&w[1]=="access-list"){result=TopologyAsaPolicy.Access(_device,w.Length==3?w[2]:"");return true;}
        if(c=="clear conn"){TopologyAsaPolicy.ClearConnections(_device);return true;}
        if(c=="clear access-list counters"){TopologyAsaPolicy.ClearCounters(_device);return true;}
        if(_mode<2){result="% Enter configure terminal first.";return true;}
        var a=_state.Asa;bool ok=false;
        if(w[off]=="access-list")
        {
            string text=string.Join(" ",w.Skip(off));
            if(TopologyAsaPolicy.Parse(text,out _,a)){if(no)a.AccessRules.Remove(text);else if(!a.AccessRules.Contains(text))a.AccessRules.Add(text);ok=true;}
        }
        else if(w.Length==off+5&&w[off]=="access-group"&&w[off+2] is "in" or "out"&&w[off+3]=="interface")
        {
            var port=a.Interfaces.FirstOrDefault(x=>x.Value.Name==w[off+4]);
            if(port.Key!=null){string key=w[off+2]+":"+port.Key;if(no){if(a.AccessGroups.GetValueOrDefault(key)==w[off+1])a.AccessGroups.Remove(key);}else a.AccessGroups[key]=w[off+1];ok=true;}
        }
        else if(c=="policy-map global_policy"){_mode=14;ok=true;}
        else if(c=="class inspection_default"&&_mode==14){_mode=15;ok=true;}
        else if((c=="inspect icmp"||c=="no inspect icmp")&&_mode==15){a.InspectIcmp=!no;ok=true;}
        else if(c=="service-policy global_policy global"||c=="no service-policy global_policy global"){a.GlobalPolicy=!no;ok=true;}
        else if(c=="same-security-traffic permit inter-interface"||c=="no same-security-traffic permit inter-interface"){a.SameInter=!no;ok=true;}
        else if(c=="same-security-traffic permit intra-interface"||c=="no same-security-traffic permit intra-interface"){a.SameIntra=!no;ok=true;}
        if(!ok)result="% Unsupported ASA policy syntax or mode. Use extended ACLs, subnet masks and the global_policy inspection_default ICMP subset.";
        else {TopologyAsaPolicy.Clear(_device);ConfigurationChanged?.Invoke();}
        return true;
    }
    private static void AppendAsaPolicy(StringBuilder sb,TopologyAsaSettings a)
    {
        foreach(var rule in a.AccessRules)sb.Append('\n').Append(rule);
        foreach(var pair in a.AccessGroups){var key=pair.Key.Split(':');sb.Append("\naccess-group ").Append(pair.Value).Append(' ').Append(key[0]).Append(" interface ").Append(a.Interfaces.GetValueOrDefault(key[1])?.Name ?? key[1]);}
        if(a.SameInter)sb.Append("\nsame-security-traffic permit inter-interface");
        if(a.SameIntra)sb.Append("\nsame-security-traffic permit intra-interface");
        if(a.InspectIcmp)sb.Append("\npolicy-map global_policy\n class inspection_default\n  inspect icmp");
        if(a.GlobalPolicy)sb.Append("\nservice-policy global_policy global");
    }
}
