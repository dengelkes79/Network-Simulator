using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Text.RegularExpressions;

namespace CertExamStudio_V2._0;

// Network groups retain references; matching walks a bounded graph without expanding ACLs.
internal static class TopologyAsaGroups
{
    internal static bool References(string text,string kind,string name)
    {
        var t=text.Split(' ',StringSplitOptions.RemoveEmptyEntries);
        return Enumerable.Range(0,Math.Max(0,t.Length-1)).Any(i=>t[i]==kind&&t[i+1]==name);
    }
    internal static bool ObjectUsed(TopologyAsaSettings a,string name)=>a.AccessRules.Any(x=>References(x,"object",name))||a.NetworkGroups.Values.Any(g=>g.Contains("network-object object "+name));
    internal static bool GroupUsed(TopologyAsaSettings a,string name)=>a.AccessRules.Any(x=>References(x,"object-group",name))||a.NetworkGroups.Values.Any(g=>g.Contains("group-object "+name));
    internal static bool Reaches(TopologyAsaSettings a,string from,string target)
    {
        var pending=new Stack<string>();var seen=new HashSet<string>();pending.Push(from);
        while(pending.Count>0){string n=pending.Pop();if(n==target)return true;if(!seen.Add(n)||!a.NetworkGroups.TryGetValue(n,out var members))continue;foreach(var m in members.Where(m=>m.StartsWith("group-object ")))pending.Push(m[13..]);}
        return false;
    }
    internal static bool Matches(TopologyAsaSettings a,string kind,string name,uint address)
    {
        bool Object(string key)=>a.Objects.TryGetValue(key,out var o)&&TopologyStaticRouting.ParseIp(o.Address,out uint ip)&&TopologyStaticRouting.ParseMask(o.Mask,out uint mask)&&(address&mask)==ip;
        if(kind=="object")return Object(name);
        var pending=new Stack<string>();var seen=new HashSet<string>();pending.Push(name);
        while(pending.Count>0)
        {
            string n=pending.Pop();if(!seen.Add(n)||!a.NetworkGroups.TryGetValue(n,out var members))continue;
            foreach(string member in members)
            {
                var t=member.Split(' ');
                if(t[0]=="group-object"){pending.Push(t[1]);continue;}
                if(t[1]=="object"){if(Object(t[2]))return true;continue;}
                string ipText=t[1]=="host"?t[2]:t[1],maskText=t[1]=="host"?"255.255.255.255":t[2];
                if(TopologyStaticRouting.ParseIp(ipText,out uint ip)&&TopologyStaticRouting.ParseMask(maskText,out uint mask)&&(address&mask)==ip)return true;
            }
        }
        return false;
    }
    internal static void Append(StringBuilder sb,TopologyAsaSettings a,string name="")
    {
        // Child groups precede parents so the generated configuration can be pasted back.
        var seen=new HashSet<string>();
        void Emit(string key)
        {
            if(!seen.Add(key)||!a.NetworkGroups.TryGetValue(key,out var members))return;
            foreach(var m in members.Where(m=>m.StartsWith("group-object ")))Emit(m[13..]);
            sb.Append("\nobject-group network ").Append(key);foreach(string m in members)sb.Append("\n ").Append(m);
        }
        foreach(string key in a.NetworkGroups.Keys.OrderBy(k=>k,StringComparer.Ordinal))if(name.Length==0||key==name)Emit(key);
    }
}

public sealed partial class TopologyCliEngine
{
    private string _asaGroup="";
    private IEnumerable<string[]> AsaGroupRules()
    {
        foreach(string s in new[]{"show object-group","show object-group id <name>","show running-config object-group"})yield return s.Split(' ');
        if(_mode>=2)foreach(string s in new[]{"object-group network <name>","no object-group network <name>"})yield return s.Split(' ');
        if(_mode==17)foreach(string prefix in new[]{"","no "})foreach(string member in new[]{"network-object host <address>","network-object <network> <mask>","network-object object <name>","group-object <name>"})yield return (prefix+member).Split(' ');
        if(_mode>=2)foreach(string prefix in new[]{"","no "})foreach(string action in new[]{"permit","deny"})foreach(string protocol in new[]{"ip","icmp","tcp","udp"})
            foreach(string src in new[]{"any","host <source>","<network> <mask>","object <source>","object-group <source>"})foreach(string dst in new[]{"any","host <destination>","<network> <mask>","object <destination>","object-group <destination>"})
            {string rule=$"{prefix}access-list <name> extended {action} {protocol} {src} {dst}";yield return rule.Split(' ');if(protocol is "tcp" or "udp")yield return (rule+" eq <port>").Split(' ');}
    }
    private bool ExecuteAsaGroups(string[] w,out string result)
    {
        result="";
        // Exact object is a different ASA keyword, not an abbreviation of object-group.
        if(w[0]=="object"||w.Length>1&&w[0]=="no"&&w[1]=="object"||w[0]=="show"&&w[^1]=="object")return false;
        var matches=AsaGroupRules().Where(r=>r.Length==w.Length&&r.Select((v,i)=>Parameter(v)||v.StartsWith(w[i],StringComparison.OrdinalIgnoreCase)).All(x=>x)).ToArray();
        if(matches.Length==1)w=matches[0].Select((v,i)=>Parameter(v)?w[i]:v).ToArray();
        string c=string.Join(" ",w);bool no=w[0]=="no";int off=no?1:0;if(w.Length<=off)return false;
        if(c=="exit"&&_mode==17){_mode=2;_asaGroup="";return true;}
        bool show=c=="show object-group"||c=="show running-config object-group"||w.Length==4&&w[0]=="show"&&w[1]=="object-group"&&w[2]=="id";
        if(!show&&w[off] is not ("object-group" or "network-object" or "group-object"))return false;
        if(_mode==0){result="% Privileged mode required. Enter enable.";return true;}
        var a=_state.Asa;
        if(show){string name=w.Length==4?w[3]:"";if(name.Length>0&&!a.NetworkGroups.ContainsKey(name)){result="% Unknown network object-group.";return true;}var sb=new StringBuilder();TopologyAsaGroups.Append(sb,a,name);result=sb.Length==0?"No network object-groups configured.":sb.ToString().TrimStart();return true;}
        if(_mode<2){result="% Enter configure terminal first.";return true;}
        if(w.Length==off+3&&w[off]=="object-group"&&w[off+1]=="network")
        {
            string name=w[off+2];if(!Regex.IsMatch(name,"^[A-Za-z][A-Za-z0-9_-]{0,47}$")){result="% Invalid object-group name.";return true;}
            if(no)
            {
                if(TopologyAsaGroups.GroupUsed(a,name)){result="% Object-group is referenced by an ACL or another group.";return true;}
                a.NetworkGroups.Remove(name);if(_asaGroup==name){_asaGroup="";_mode=2;}
            }
            else
            {
                if(!a.NetworkGroups.ContainsKey(name)){if(a.NetworkGroups.Count>=256){result="% Network object-group limit is 256.";return true;}a.NetworkGroups[name]=new();}
                _asaGroup=name;_mode=17;
            }
        }
        else if(_mode==17&&a.NetworkGroups.TryGetValue(_asaGroup,out var members))
        {
            bool valid=false;string member=string.Join(" ",w.Skip(off));
            if(w.Length==off+2&&w[off]=="group-object")valid=a.NetworkGroups.ContainsKey(w[off+1])&&(no||!TopologyAsaGroups.Reaches(a,w[off+1],_asaGroup));
            if(w.Length==off+3&&w[off]=="network-object")
            {
                if(w[off+1]=="object")valid=a.Objects.TryGetValue(w[off+2],out var obj)&&obj.Address.Length>0;
                else if(w[off+1]=="host")valid=TopologyDhcpServer.Unicast(w[off+2],out _);
                else valid=TopologyStaticRouting.ParseIp(w[off+1],out uint ip)&&TopologyStaticRouting.ParseMask(w[off+2],out uint mask)&&(ip&mask)==ip;
            }
            if(!valid){result="% Invalid member, unknown reference or cyclic group nesting.";return true;}
            if(no)members.Remove(member);else if(!members.Contains(member)){if(members.Count>=256){result="% Network object-group member limit is 256.";return true;}members.Add(member);}
        }
        else {result="% Select object-group network NAME before editing members.";return true;}
        TopologyAsaPolicy.Clear(_device);ConfigurationChanged?.Invoke();return true;
    }
}
