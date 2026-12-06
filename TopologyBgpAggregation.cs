using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
namespace CertExamStudio_V2._0;
public sealed class TopologyBgpAggregate
{
    public string Network {get;set;}="";
    public string Mask {get;set;}="";
    public bool SummaryOnly {get;set;}
}
internal static class TopologyBgpAggregation
{
    internal static int Length(string mask) {TopologyStaticRouting.ParseMask(mask,out uint m);return System.Numerics.BitOperations.PopCount(m);}
    internal static string Prefix(TopologyBgpAggregate a)=>a.Network+"/"+Length(a.Mask);
    internal static bool Covers(string aggregate,string specific)
    {
        var a=aggregate.Split('/');var s=specific.Split('/');
        if(a.Length!=2||s.Length!=2||!int.TryParse(a[1],out int al)||!int.TryParse(s[1],out int sl)||sl<=al||!TopologyStaticRouting.ParseIp(a[0],out uint an)||!TopologyStaticRouting.ParseIp(s[0],out uint sn))return false;
        uint mask=al==0?0:uint.MaxValue<<(32-al);return (an&mask)==(sn&mask);
    }
    internal static List<BgpRoutingR82.Route> Create(TopologyDevice d,IEnumerable<BgpRoutingR82.Route> selected)
    {
        var result=new List<BgpRoutingR82.Route>();if(!d.Cli.BgpEnabled||d.Cli.IsBooting)return result;
        var work=selected.Where(r=>!r.Aggregate).ToList();
        foreach(var a in d.Cli.RoutingFeatures.BgpAggregates.OrderByDescending(a=>Length(a.Mask)))
        {
            string prefix=Prefix(a);var contributors=work.Where(r=>r.NextHopReachable&&Covers(prefix,r.Prefix)).ToList();
            if(contributors.Count==0)continue;
            var route=new BgpRoutingR82.Route {Prefix=prefix,NextHop="0.0.0.0",Local=true,Aggregate=true,AtomicAggregate=true,AggregatorAs=d.Cli.BgpAs,AggregatorId=BgpRoutingR82.RouterId(d),SourceId=d.Id,Weight=32768,LocalPreference=d.Cli.RoutingFeatures.BgpLocalPreference,
                Origin=contributors.Any(r=>r.Origin=="?")?"?":contributors.Any(r=>r.Origin=="e")?"e":"i",
                RedistributionPath=contributors.SelectMany(r=>r.RedistributionPath).Distinct().ToList()};
            result.Add(route);work.Add(route);
        }
        return result;
    }
    internal static bool Suppressed(TopologyDevice d,string prefix,IEnumerable<BgpRoutingR82.Route> selected)
        =>d.Cli.RoutingFeatures.BgpAggregates.Any(a=>a.SummaryOnly&&Covers(Prefix(a),prefix)&&selected.Any(r=>r.Aggregate&&r.Prefix==Prefix(a)));
    internal static void Append(StringBuilder sb,TopologyRoutingFeatures f,int bgp)
    {
        if(bgp<=0||f.BgpAggregates.Count==0)return;sb.Append($"\nrouter bgp {bgp}");
        foreach(var a in f.BgpAggregates.OrderBy(a=>a.Network).ThenBy(a=>Length(a.Mask)))sb.Append($"\n aggregate-address {a.Network} {a.Mask}"+(a.SummaryOnly?" summary-only":""));
    }
}
public sealed partial class TopologyCliEngine
{
    private IEnumerable<string[]> BgpAggregateGrammar(int mode)
    {
        if(mode!=9)yield break;
        foreach(string no in new[]{"","no "})foreach(string option in new[]{""," summary-only"})yield return (no+"aggregate-address <ip> <mask>"+option).Split(' ');
    }
    private bool ExecuteBgpAggregate(string[] tokens,out string response)
    {
        response="";bool no=tokens[0]=="no";var v=no?tokens.Skip(1).ToArray():tokens;
        if(_mode!=9||v[0]!="aggregate-address")return false;
        if(v.Length is not (3 or 4)||!TopologyStaticRouting.ParseIp(v[1],out uint ip)||!TopologyStaticRouting.ParseMask(v[2],out uint mask)||(ip&mask)!=ip)
        {response="% Specify an aligned IPv4 aggregate network and contiguous mask.";return true;}
        var aggregates=_state.RoutingFeatures.BgpAggregates;
        aggregates.RemoveAll(a=>a.Network==v[1]&&a.Mask==v[2]);
        if(!no)aggregates.Add(new(){Network=v[1],Mask=v[2],SummaryOnly=v.Length==4});
        ConfigurationChanged?.Invoke();return true;
    }
}
