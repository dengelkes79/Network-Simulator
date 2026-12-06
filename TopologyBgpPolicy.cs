using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;

namespace CertExamStudio_V2._0;

public sealed class TopologyCommunityRule
{
    public bool Permit {get;set;}
    public List<string> Values {get;set;}=new();
}
internal static class TopologyBgpPolicy
{
    internal static bool Community(string raw,out string value)
    {
        value=raw.ToLowerInvariant();if(value is "no-export" or "no-advertise" or "internet")return true;
        var parts=raw.Split(':');uint n;
        if(parts.Length==2&&ushort.TryParse(parts[0],out ushort a)&&ushort.TryParse(parts[1],out ushort b))n=((uint)a<<16)|b;
        else if(parts.Length==1&&uint.TryParse(raw,out uint number))n=number;else return false;
        value=n switch{0xffffff01=>"no-export",0xffffff02=>"no-advertise",0=>"internet",_=>$"{n>>16}:{n&65535}"};return true;
    }
    internal static bool CommunityPermits(TopologyRoutingFeatures f,string name,IReadOnlyCollection<string>? values,bool exact)
    {
        if(!f.CommunityLists.TryGetValue(name,out var rules))return false;values??=Array.Empty<string>();
        foreach(var rule in rules)
            if(rule.Values.All(values.Contains)&&(!exact||rule.Values.Distinct().Count()==values.Distinct().Count()))return rule.Permit;
        return false;
    }
    internal static List<string> Communities(IReadOnlyCollection<string> original,TopologyRouteMapEntry? clause)
    {
        if(clause?.SetCommunities==null)return original.ToList();
        return (clause.CommunityAdditive?original.Concat(clause.SetCommunities):clause.SetCommunities).Distinct().OrderBy(x=>x,StringComparer.Ordinal).ToList();
    }
    internal static void Append(StringBuilder sb,TopologyRoutingFeatures f,int bgp)
    {
        foreach(var list in f.CommunityLists.OrderBy(x=>x.Key,StringComparer.OrdinalIgnoreCase))foreach(var rule in list.Value)
            sb.Append($"\nip community-list standard {list.Key} {(rule.Permit?"permit":"deny")} "+string.Join(" ",rule.Values));
        if(bgp>0)foreach(var peer in f.BgpNeighbors.Where(p=>p.Value.SendCommunity).OrderBy(p=>p.Key))sb.Append($"\nrouter bgp {bgp}\n neighbor {peer.Key} send-community");
    }
    internal static void AppendMap(StringBuilder sb,TopologyRouteMapEntry m)
    {
        if(m.MatchCommunityList!="")sb.Append("\n match community "+m.MatchCommunityList+(m.CommunityExact?" exact-match":""));
        if(m.SetLocalPreference.HasValue)sb.Append("\n set local-preference "+m.SetLocalPreference.Value);
        if(m.SetWeight.HasValue)sb.Append("\n set weight "+m.SetWeight.Value);
        if(m.PrependAs.Count>0)sb.Append("\n set as-path prepend "+string.Join(" ",m.PrependAs));
        if(m.SetCommunities!=null)sb.Append("\n set community "+(m.SetCommunities.Count==0?"none":string.Join(" ",m.SetCommunities))+(m.CommunityAdditive?" additive":""));
    }
    internal static string Detail(TopologyDevice d,NetworkTopologyData t,string prefix)
    {
        var parts=prefix.Split('/');if(parts.Length!=2||!TopologyStaticRouting.ParseIp(parts[0],out uint ip)||!int.TryParse(parts[1],out int length)||length<0||length>32)return "% Specify an IPv4 prefix with length 0 through 32.";
        uint mask=length==0?0:uint.MaxValue<<(32-length);prefix=TopologyStaticRouting.Format(ip&mask)+"/"+length;
        var paths=BgpRoutingR82.Paths(d,t).Where(p=>p.Prefix==prefix).ToArray();var best=BgpRoutingR82.Best(d,t).GetValueOrDefault(prefix);
        return paths.Length==0?"No BGP paths for "+prefix+".":"BGP paths for "+prefix+" (simulated)\n"+string.Join("\n",paths.Select(p=>$"  From {(p.Local?"local":p.PeerAddress)}, next hop {p.NextHop}, {(best!=null&&p.PeerAddress==best.PeerAddress&&p.Local==best.Local?"best":"alternative")}, {(p.NextHopReachable?"valid":"unreachable")}\n    AS path: {(p.AsPath.Count==0?"local":string.Join(" ",p.AsPath))}; MED {p.Metric}; local preference {p.LocalPreference}; weight {p.Weight}\n    Aggregate: {(p.AtomicAggregate?$"atomic-aggregate, aggregator AS {p.AggregatorAs} {p.AggregatorId}":"no")}; advertisement {(p.Suppressed?"suppressed":"eligible under policy")}\n    Originator: {(p.OriginatorId.Length==0?"none":p.OriginatorId)}; Cluster list: {(p.ClusterList.Count==0?"none":string.Join(" ",p.ClusterList))}\n    Community: {(p.Communities.Count==0?"none":string.Join(" ",p.Communities))}"));
    }
}
public sealed partial class TopologyCliEngine
{
    private IEnumerable<string[]> BgpPolicyGrammar(int mode)
    {
        string[] basic=mode switch
        {
            1=>new[]{"show ip bgp <prefix>","show ip community-list","show ip community-list <name>"},
            2=>new[]{"no ip community-list standard <name>"},
            9=>new[]{"neighbor <ip> send-community","neighbor <ip> send-community standard","no neighbor <ip> send-community","no neighbor <ip> send-community standard"},
            10=>new[]{"set local-preference <value>","no set local-preference","set weight <value>","no set weight","no set as-path prepend","set community none","no set community","match community <name>","match community <name> exact-match","no match community"},
            _=>Array.Empty<string>()
        };
        foreach(var line in basic)yield return line.Split(' ');
        if(mode==2)foreach(string action in new[]{"permit","deny"})for(int n=1;n<=8;n++)yield return new[]{"ip","community-list","standard","<name>",action}.Concat(Enumerable.Repeat("<community>",n)).ToArray();
        if(mode==10)for(int n=1;n<=8;n++)
        {
            yield return new[]{"set","as-path","prepend"}.Concat(Enumerable.Repeat("<asn>",n)).ToArray();
            yield return new[]{"set","community"}.Concat(Enumerable.Repeat("<community>",n)).ToArray();
            yield return new[]{"set","community"}.Concat(Enumerable.Repeat("<community>",n)).Concat(new[]{"additive"}).ToArray();
        }
    }
    private bool ExecuteBgpPolicy(string[] tokens,out string response)
    {
        response="";bool no=tokens[0]=="no";var v=no?tokens.Skip(1).ToArray():tokens;var f=_state.RoutingFeatures;
        if(v.Length==4&&v[0]=="show"&&v[1]=="ip"&&v[2]=="bgp"&&v[3] is not ("neighbors" or "summary"))
        {response=_topology==null?"% Topology unavailable":TopologyBgpPolicy.Detail(_device,_topology,v[3]);return true;}
        if(v.Length>=3&&v[0]=="show"&&v[1]=="ip"&&v[2]=="community-list")
        {var sb=new StringBuilder();var subset=new TopologyRoutingFeatures{CommunityLists=f.CommunityLists.Where(p=>v.Length==3||p.Key.Equals(v[3],StringComparison.OrdinalIgnoreCase)).ToDictionary(p=>p.Key,p=>p.Value)};TopologyBgpPolicy.Append(sb,subset,0);response=sb.Length==0?"No matching community lists.":sb.ToString().Trim();return true;}
        if(_mode==2&&v.Length>=4&&v[0]=="ip"&&v[1]=="community-list"&&v[2]=="standard")
        {
            if(no)f.CommunityLists.Remove(v[3]);else
            {
                var values=new List<string>();foreach(var token in v.Skip(5)){if(!TopologyBgpPolicy.Community(token,out string value)){response="% Invalid standard community.";return true;}values.Add(value);}values=values.Distinct().OrderBy(x=>x,StringComparer.Ordinal).ToList();
                if(!f.CommunityLists.TryGetValue(v[3],out var list))f.CommunityLists[v[3]]=list=new();
                if(!list.Any(r=>r.Permit==(v[4]=="permit")&&r.Values.SequenceEqual(values)))list.Add(new(){Permit=v[4]=="permit",Values=values});
            }
        }
        else if(_mode==9&&v.Length>=3&&v[0]=="neighbor"&&v[2]=="send-community")
        {if(!TopologyStaticRouting.ParseIp(v[1],out _)){response="% Invalid neighbor IPv4 address.";return true;}var o=f.BgpNeighbors.GetValueOrDefault(v[1],new());o.SendCommunity=!no;f.BgpNeighbors[v[1]]=o;}
        else if(_mode==10&&(v[0]=="set"&&v[1] is "local-preference" or "weight" or "as-path" or "community"||v[0]=="match"&&v[1]=="community"))
        {
            var map=_state.RouteMaps.FirstOrDefault(m=>m.Name.Equals(_routeMapName,StringComparison.OrdinalIgnoreCase)&&m.Sequence==_routeMapSequence);if(map==null){response="% No active route-map sequence.";return true;}
            if(v[0]=="match"){map.MatchCommunityList=no?"":v[2];map.CommunityExact=!no&&v.Length==4;}
            else if(v[1] is "local-preference" or "weight")
            {int? value=null;if(!no){if(!int.TryParse(v[2],out int n)||n<0||v[1]=="weight"&&n>65535){response="% Invalid BGP policy value.";return true;}value=n;}if(v[1]=="weight")map.SetWeight=value;else map.SetLocalPreference=value;}
            else if(v[1]=="as-path")
            {var path=new List<int>();if(!no)foreach(var token in v.Skip(3)){if(!int.TryParse(token,out int n)||n<1){response="% AS numbers must be 1 through 2147483647.";return true;}path.Add(n);}map.PrependAs=path;}
            else
            {
                var values=new List<string>();bool additive=v.Last()=="additive";
                if(!no&&v[2]!="none")foreach(var token in v.Skip(2).Take(v.Length-2-(additive?1:0))){if(!TopologyBgpPolicy.Community(token,out string value)){response="% Invalid standard community.";return true;}values.Add(value);}
                if(v[2..].Contains("none")&&v.Length!=3){response="% Use set community none without additional values.";return true;}
                map.SetCommunities=no?null:values.Distinct().OrderBy(x=>x,StringComparer.Ordinal).ToList();map.CommunityAdditive=!no&&additive;
            }
        }
        else return false;
        ConfigurationChanged?.Invoke();return true;
    }
}

