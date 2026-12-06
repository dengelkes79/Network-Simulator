using System;
using System.Linq;
using System.Text;
using System.Collections.Generic;
using System.Globalization;
using System.Runtime.CompilerServices;
namespace CertExamStudio_V2._0;
public sealed class TopologyKeyWindow
{
    public DateTime StartUtc {get;set;}
    public DateTime? EndUtc {get;set;}
    public string Statement {get;set;}="";
    internal bool Active(DateTime now)=>now>=StartUtc&&(!EndUtc.HasValue||now<EndUtc.Value);
}
public sealed class TopologyKeyWindows
{
    public TopologyKeyWindow? Send {get;set;}
    public TopologyKeyWindow? Accept {get;set;}
}
internal static class TopologyKeyLifetimes
{
    private sealed class Clock {internal Func<DateTime> Now=()=>DateTime.UtcNow;}
    private static readonly ConditionalWeakTable<TopologyDevice,Clock> Clocks=new();
    internal static void SetClock(TopologyDevice d,Func<DateTime> now)=>Clocks.GetOrCreateValue(d).Now=now;
    internal static DateTime Now(TopologyDevice d)=>Clocks.GetOrCreateValue(d).Now();
    internal static bool Active(TopologyDevice d,string chain,int key,bool send)
    {var windows=d.Cli.RoutingFeatures.Authentication.KeyLifetimes.GetValueOrDefault(chain)?.GetValueOrDefault(key);return (send?windows?.Send:windows?.Accept)?.Active(Now(d))??true;}
    internal static bool Parse(string[] tokens,out TopologyKeyWindow window)
    {
        window=new();
        bool Date(int start,out DateTime date)=>DateTime.TryParseExact(string.Join(" ",tokens.Skip(start).Take(4)),new[]{"HH:mm:ss MMM d yyyy","HH:mm:ss d MMM yyyy"},CultureInfo.InvariantCulture,DateTimeStyles.AssumeUniversal|DateTimeStyles.AdjustToUniversal,out date);
        if(tokens.Length<6||!Date(1,out var from)||from.Year<1993)return false;
        DateTime? until=null;
        if(tokens.Length==6&&tokens[5]=="infinite"){}
        else if(tokens.Length==7&&tokens[5]=="duration"&&int.TryParse(tokens[6],out int seconds)&&seconds>0)
        {try{until=from.AddSeconds(seconds);}catch(ArgumentOutOfRangeException){return false;}}
        else if(tokens.Length==9&&Date(5,out var end)&&end>from)until=end;
        else return false;
        window=new(){StartUtc=from,EndUtc=until,Statement=string.Join(" ",tokens.Skip(1))};return true;
    }
    internal static void Append(StringBuilder sb,TopologyRoutingAuthentication a)
    {
        foreach(var chain in a.KeyLifetimes.OrderBy(x=>x.Key))
        {
            if(!a.KeyChains.TryGetValue(chain.Key,out var keys))continue;
            foreach(var key in chain.Value.OrderBy(x=>x.Key))
            {if(!keys.ContainsKey(key.Key)||key.Value.Send==null&&key.Value.Accept==null)continue;sb.Append("\nkey chain "+chain.Key+"\n key "+key.Key);if(key.Value.Send!=null)sb.Append("\n  send-lifetime "+key.Value.Send.Statement);if(key.Value.Accept!=null)sb.Append("\n  accept-lifetime "+key.Value.Accept.Statement);sb.Append("\n!");}
        }
    }
}
