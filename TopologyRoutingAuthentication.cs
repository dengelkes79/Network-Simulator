using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;

namespace CertExamStudio_V2._0;

public sealed class TopologyRoutingAuthentication
{
    public Dictionary<string,Dictionary<int,TopologyKeyWindows>> KeyLifetimes {get;set;}=new(StringComparer.Ordinal);
    public Dictionary<int,string> OspfAreas {get;set;}=new();
    public Dictionary<string,TopologyOspfAuthInterface> OspfInterfaces {get;set;}=new(StringComparer.OrdinalIgnoreCase);
    public Dictionary<string,Dictionary<int,TopologyEigrpAuthInterface>> EigrpInterfaces {get;set;}=new(StringComparer.OrdinalIgnoreCase);
    public Dictionary<string,Dictionary<int,string>> KeyChains {get;set;}=new(StringComparer.Ordinal);
    internal static string Mode(TopologyDevice d,string port,int area)=>d.Cli.RoutingFeatures.Authentication.OspfInterfaces.GetValueOrDefault(port)?.Mode is string mode&&mode!=""?mode:d.Cli.RoutingFeatures.Authentication.OspfAreas.GetValueOrDefault(area,"null");
    internal static bool OspfMatches(TopologyDevice a,string ap,int area,TopologyDevice b,string bp)
    {
        string mode=Mode(a,ap,area);if(mode!=Mode(b,bp,area))return false;if(mode=="null")return true;
        var ac=a.Cli.RoutingFeatures.Authentication.OspfInterfaces.GetValueOrDefault(ap);var bc=b.Cli.RoutingFeatures.Authentication.OspfInterfaces.GetValueOrDefault(bp);
        if(ac==null||bc==null)return false;
        if(mode=="text")return ac.TextKey.Length>0&&ac.TextKey==bc.TextKey;
        // Shared key-ID/secret eligibility only; no cryptographic packet transport is implied.
        return ac.DigestKeys.Any(k=>k.Value.Length>0&&bc.DigestKeys.GetValueOrDefault(k.Key)==k.Value);
    }
    internal static bool EigrpMatches(TopologyDevice a,string ap,TopologyDevice b,string bp,int asn)
    {
        TopologyEigrpAuthInterface Get(TopologyDevice d,string port)=>d.Cli.RoutingFeatures.Authentication.EigrpInterfaces.GetValueOrDefault(port)?.GetValueOrDefault(asn)??d.Cli.RoutingFeatures.Authentication.EigrpInterfaces.GetValueOrDefault("default")?.GetValueOrDefault(asn)??new();
        return EigrpMatches(a, Get(a, ap), b, Get(b, bp));
    }

    internal static bool EigrpMatches(TopologyDevice a, TopologyEigrpAuthInterface ac,
        TopologyDevice b, TopologyEigrpAuthInterface bc)
    {
        if(ac.Sha256Secret!=""||bc.Sha256Secret!="")return !ac.Md5&&!bc.Md5&&ac.Sha256Secret!=""&&ac.Sha256Secret==bc.Sha256Secret;
        if(ac.Md5!=bc.Md5)return false;if(!ac.Md5)return true;
        Dictionary<int,string> Keys(TopologyDevice d,string name)=>d.Cli.RoutingFeatures.Authentication.KeyChains.GetValueOrDefault(name,new());
        var ak=Keys(a,ac.Chain);var bk=Keys(b,bc.Chain);
        var sa=ak.Where(k=>k.Value.Length>0&&TopologyKeyLifetimes.Active(a,ac.Chain,k.Key,true)).OrderBy(k=>k.Key).FirstOrDefault();var sb=bk.Where(k=>k.Value.Length>0&&TopologyKeyLifetimes.Active(b,bc.Chain,k.Key,true)).OrderBy(k=>k.Key).FirstOrDefault();
        return sa.Value!=null&&sb.Value!=null&&bk.GetValueOrDefault(sa.Key)==sa.Value&&ak.GetValueOrDefault(sb.Key)==sb.Value&&TopologyKeyLifetimes.Active(b,bc.Chain,sa.Key,false)&&TopologyKeyLifetimes.Active(a,ac.Chain,sb.Key,false);
    }
    internal static void Append(StringBuilder sb,TopologyRoutingAuthentication auth,int ospf)
    {
        TopologyKeyLifetimes.Append(sb,auth);
        foreach(var chain in auth.KeyChains.OrderBy(c=>c.Key,StringComparer.Ordinal))
        {sb.Append("\nkey chain "+chain.Key);foreach(var key in chain.Value.OrderBy(k=>k.Key)){sb.Append($"\n key {key.Key}");if(key.Value!="")sb.Append("\n  key-string "+key.Value);}sb.Append("\n!");}
        if(ospf>0&&auth.OspfAreas.Count>0){sb.Append($"\nrouter ospf {ospf}");foreach(var a in auth.OspfAreas.OrderBy(x=>x.Key))sb.Append($"\n area {a.Key} authentication"+(a.Value=="md5"?" message-digest":""));}
        foreach(var p in auth.OspfInterfaces.OrderBy(x=>x.Key))
        {var v=p.Value;if(v.Mode==""&&v.TextKey==""&&v.DigestKeys.Count==0)continue;sb.Append("\ninterface "+p.Key);if(v.Mode!="")sb.Append("\n ip ospf authentication"+(v.Mode=="md5"?" message-digest":v.Mode=="null"?" null":""));if(v.TextKey!="")sb.Append("\n ip ospf authentication-key "+v.TextKey);foreach(var key in v.DigestKeys.OrderBy(k=>k.Key))sb.Append($"\n ip ospf message-digest-key {key.Key} md5 {key.Value}");}
        foreach(var p in auth.EigrpInterfaces.Where(x=>x.Key!="default").OrderBy(x=>x.Key))foreach(var a in p.Value.OrderBy(x=>x.Key))
        {if(!a.Value.Md5&&a.Value.Chain=="")continue;sb.Append("\ninterface "+p.Key);if(a.Value.Md5)sb.Append($"\n ip authentication mode eigrp {a.Key} md5");if(a.Value.Chain!="")sb.Append($"\n ip authentication key-chain eigrp {a.Key} {a.Value.Chain}");}
    }
}
public sealed class TopologyOspfAuthInterface
{
    public string Mode {get;set;}="";
    public string TextKey {get;set;}="";
    public Dictionary<int,string> DigestKeys {get;set;}=new();
}
public sealed class TopologyEigrpAuthInterface
{
    public string Sha256Secret {get;set;}="";
    public bool Md5 {get;set;}
    public string Chain {get;set;}="";
}

public sealed partial class TopologyCliEngine
{
    private string _authChain="";private int _authKey;
    private IEnumerable<string[]> AuthenticationGrammar(int mode)
    {
        string[] forms=mode switch {
            1=>new[]{"show key chain","show key chain <name>","show isis wire"},
            2=>new[]{"key chain <name>","no key chain <name>"},
            18=>new[]{"key <id>","no key <id>"},
            19=>new[]{"key-string <secret>","no key-string"},
            6=>new[]{"area <area> authentication","area <area> authentication message-digest","no area <area> authentication","no area <area> authentication message-digest"},
            3=>new[]{"ip ospf authentication","ip ospf authentication message-digest","ip ospf authentication null","no ip ospf authentication","no ip ospf authentication message-digest","no ip ospf authentication null","ip ospf authentication-key <secret>","no ip ospf authentication-key","ip ospf message-digest-key <id> md5 <secret>","no ip ospf message-digest-key <id>","ip authentication mode eigrp <as> md5","no ip authentication mode eigrp <as> md5","ip authentication key-chain eigrp <as> <name>","no ip authentication key-chain eigrp <as>","no ip authentication key-chain eigrp <as> <name>"},
            _=>Array.Empty<string>()};
        var rules=forms.Select(s=>s.Split(' ')).ToList();
        rules.AddRange(IsisAuthenticationGrammar(mode));
        rules.AddRange(IsisLanGrammar(mode));
        rules.AddRange(IsisAdvancedGrammar(mode));
        if(mode==19)foreach(var kind in new[]{"send-lifetime","accept-lifetime"})
        {rules.Add(new[]{"no",kind});rules.Add((kind+" <time> <month> <day> <year> infinite").Split(' '));rules.Add((kind+" <time> <month> <day> <year> duration <seconds>").Split(' '));rules.Add((kind+" <time> <month> <day> <year> <end-time> <end-month> <end-day> <end-year>").Split(' '));}
        return rules;
    }
    private bool ExecuteAuthentication(string[] tokens,out string response)
    {
        if(ExecuteIsisAdvanced(tokens,out response))return true;
        if(ExecuteIsisLan(tokens,out response))return true;
        if(ExecuteIsisAuthentication(tokens,out response))return true;
        response="";bool no=tokens[0]=="no";var t=no?tokens.Skip(1).ToArray():tokens;var a=_state.RoutingFeatures.Authentication;
        bool Number(string v,int min,int max,out int n)=>int.TryParse(v,out n)&&n>=min&&n<=max;
        bool Secret(string v,int max)=>v.Length>0&&Encoding.UTF8.GetByteCount(v)<=max;
        if(t.Length>=3&&t[0]=="show"&&t[1]=="key"&&t[2]=="chain")
        {response=string.Join("\n",a.KeyChains.Where(p=>t.Length==3||p.Key==t[3]).Select(p=>"Key chain "+p.Key+": "+string.Join(", ",p.Value.OrderBy(k=>k.Key).Select(k=>$"key {k.Key} ({(k.Value==""?"unset":"configured")})"))));if(response=="")response="No matching key chains.";
            response+="\nLifetime clock: UTC";
            foreach(var chain in a.KeyLifetimes.Where(x=>t.Length==3||x.Key==t[3]))foreach(var key in chain.Value)
                response+=$"\n{chain.Key} key {key.Key}: send {(TopologyKeyLifetimes.Active(_device,chain.Key,key.Key,true)?"active":"inactive")}, accept {(TopologyKeyLifetimes.Active(_device,chain.Key,key.Key,false)?"active":"inactive")}";
            return true;}
        if(_mode==2&&t.Length==3&&t[0]=="key"&&t[1]=="chain")
        {if(_device.Kind is not ("Router" or "Layer3Switch")){response="% Routing authentication requires a router or Layer 3 switch.";return true;}if(no){a.KeyChains.Remove(t[2]);a.KeyLifetimes.Remove(t[2]);}else{a.KeyChains.TryAdd(t[2],new());_authChain=t[2];_mode=18;}}
        else if(_mode==18&&t.Length==2&&t[0]=="key")
        {if(!Number(t[1],0,int.MaxValue,out int id)){response="% Invalid key ID.";return true;}if(!a.KeyChains.TryGetValue(_authChain,out var chain)){response="% Key chain no longer exists.";return true;}if(no){chain.Remove(id);a.KeyLifetimes.GetValueOrDefault(_authChain)?.Remove(id);}else{chain.TryAdd(id,"");_authKey=id;_mode=19;}}
        else if(_mode==19&&t[0] is "send-lifetime" or "accept-lifetime")
        {
            if(!a.KeyChains.GetValueOrDefault(_authChain,new()).ContainsKey(_authKey)){response="% Key no longer exists.";return true;}
            TopologyKeyWindow? window=null;if(!no&&!TopologyKeyLifetimes.Parse(t,out window)){response="% Invalid lifetime; use UTC time Month day year and infinite, duration seconds, or a later end date.";return true;}
            if(!a.KeyLifetimes.TryGetValue(_authChain,out var chain))a.KeyLifetimes[_authChain]=chain=new();
            if(!chain.TryGetValue(_authKey,out var windows))chain[_authKey]=windows=new();
            if(t[0]=="send-lifetime")windows.Send=window;else windows.Accept=window;
            if(windows.Send==null&&windows.Accept==null)chain.Remove(_authKey);if(chain.Count==0)a.KeyLifetimes.Remove(_authChain);
        }
        else if(_mode==19&&t[0]=="key-string")
        {if(!a.KeyChains.TryGetValue(_authChain,out var chain)||!chain.ContainsKey(_authKey)){response="% Key no longer exists.";return true;}if(!no&&!Secret(t[1],80)){response="% Key string must contain 1 through 80 bytes.";return true;}chain[_authKey]=no?"":t[1];}
        else if(_mode==6&&t.Length>=3&&t[0]=="area"&&t[2]=="authentication")
        {if(!Number(t[1],0,int.MaxValue,out int area)){response="% Invalid area.";return true;}if(no)a.OspfAreas.Remove(area);else a.OspfAreas[area]=t.Length==4?"md5":"text";}
        else if(_mode==3&&t.Length>=3&&t[0]=="ip"&&t[1]=="ospf"&&t[2] is "authentication" or "authentication-key" or "message-digest-key")
        {
            var v=a.OspfInterfaces.GetValueOrDefault(_iface,new());
            if(t[2]=="authentication")v.Mode=no?"":t.Length==3?"text":t[3]=="message-digest"?"md5":"null";
            else if(t[2]=="authentication-key") {if(!no&&!Secret(t[3],8)){response="% OSPF text key must contain 1 through 8 bytes.";return true;}v.TextKey=no?"":t[3];}
            else {if(!Number(t[3],1,255,out int id)){response="% OSPF digest key ID must be 1 through 255.";return true;}if(no)v.DigestKeys.Remove(id);else{if(!Secret(t[5],16)){response="% OSPF MD5 key must contain 1 through 16 bytes.";return true;}v.DigestKeys[id]=t[5];}}
            if(v.Mode==""&&v.TextKey==""&&v.DigestKeys.Count==0)a.OspfInterfaces.Remove(_iface);else a.OspfInterfaces[_iface]=v;
        }
        else if(_mode==3&&t.Length>=5&&t[0]=="ip"&&t[1]=="authentication"&&t[3]=="eigrp")
        {
            if(!Number(t[4],1,65535,out int asn)){response="% EIGRP AS must be 1 through 65535.";return true;}
            var byAs=a.EigrpInterfaces.GetValueOrDefault(_iface,new());var v=byAs.GetValueOrDefault(asn,new());
            if(t[2]=="mode"){v.Md5=!no;v.Sha256Secret="";}else if(no){if(t.Length==5||t[5]==v.Chain)v.Chain="";}else v.Chain=t[5];
            if(!v.Md5&&v.Chain==""&&v.Sha256Secret=="")byAs.Remove(asn);else byAs[asn]=v;if(byAs.Count==0)a.EigrpInterfaces.Remove(_iface);else a.EigrpInterfaces[_iface]=byAs;
        }
        else return false;
        ConfigurationChanged?.Invoke();return true;
    }
}


