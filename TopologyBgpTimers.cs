using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.Runtime.CompilerServices;
using System.Text;

namespace CertExamStudio_V2._0;

public sealed class TopologyBgpTimerSettings
{
    public int Keepalive { get; set; } = 60;
    public int Hold { get; set; } = 180;
}

// Runtime belongs to one topology, never the saved configuration or another lab.
// Logical KEEPALIVE scheduling only: no TCP, UPDATE receive stream or wire packets.
internal static class TopologyBgpTimers
{
    private sealed class Session
    {
        internal string A="", B="", Aip="", Bip="", Signature="";
        internal double LastA, LastB, Started;
        internal int Hold, SendA, SendB;
        internal bool Expired;
    }
    private sealed class Runtime
    {
        internal readonly object Gate=new();
        internal readonly Dictionary<string,Session> Sessions=new();
        internal readonly HashSet<string> Suppressed=new();
        internal Func<double> Now=()=>Stopwatch.GetTimestamp()/(double)Stopwatch.Frequency;
    }
    private static readonly ConditionalWeakTable<NetworkTopologyData,Runtime> States=new();
    private static string Endpoint(TopologyDevice d,string peer)=>d.Id+"|"+peer;
    internal static TopologyBgpTimerSettings Configured(TopologyDevice d,string peer)=>
        d.Cli.RoutingFeatures.BgpNeighbors.GetValueOrDefault(peer)?.Timers??d.Cli.RoutingFeatures.BgpTimers??new();
    private static int Interval(int configured,int hold)=>hold==0?0:Math.Min(configured,Math.Max(1,hold/3));
    internal static void SetClock(NetworkTopologyData t,Func<double> now)
    {
        var r=States.GetOrCreateValue(t);lock(r.Gate){r.Sessions.Clear();r.Now=now;}
    }
    internal static void Reset(NetworkTopologyData t,TopologyDevice d)
    {
        var r=States.GetOrCreateValue(t);lock(r.Gate)
        {
            r.Suppressed.RemoveWhere(x=>x.StartsWith(d.Id+"|",StringComparison.Ordinal));
            foreach(var key in r.Sessions.Where(x=>x.Value.A==d.Id||x.Value.B==d.Id).Select(x=>x.Key).ToArray())r.Sessions.Remove(key);
        }
    }
    internal static void Suppress(NetworkTopologyData t,TopologyDevice d,string peer,bool enabled)
    {
        var r=States.GetOrCreateValue(t);lock(r.Gate)
        {
            if(enabled)r.Suppressed.Add(Endpoint(d,peer));else r.Suppressed.Remove(Endpoint(d,peer));
            // Restart the resumed sender's schedule at now; do not invent messages during a fault.
            foreach(var s in r.Sessions.Values)
                if(!enabled){if(s.A==d.Id&&s.Bip==peer)s.LastA=r.Now();if(s.B==d.Id&&s.Aip==peer)s.LastB=r.Now();}
        }
    }
    internal static List<(TopologyDevice peer,string localIp,string remoteIp)> Filter(TopologyDevice d,NetworkTopologyData t,List<(TopologyDevice peer,string localIp,string remoteIp)> candidates)
    {
        var r=States.GetOrCreateValue(t);lock(r.Gate)
        {
            foreach(var key in r.Sessions.Where(x=>
                (x.Value.A==d.Id&&!candidates.Any(c=>c.peer.Id==x.Value.B&&c.localIp==x.Value.Aip&&c.remoteIp==x.Value.Bip))||
                (x.Value.B==d.Id&&!candidates.Any(c=>c.peer.Id==x.Value.A&&c.localIp==x.Value.Bip&&c.remoteIp==x.Value.Aip))).Select(x=>x.Key).ToArray())r.Sessions.Remove(key);
            return candidates.Where(c=>Eligible(r,d,c.peer,c.localIp,c.remoteIp)).ToList();
        }
    }
    private static bool Eligible(Runtime r,TopologyDevice local,TopologyDevice remote,string localIp,string remoteIp)
    {
        bool forward=string.CompareOrdinal(local.Id,remote.Id)<0;
        var a=forward?local:remote;var b=forward?remote:local;string ai=forward?localIp:remoteIp,bi=forward?remoteIp:localIp;
        string key=a.Id+"|"+ai+"|"+b.Id+"|"+bi;
        var ac=Configured(a,bi);var bc=Configured(b,ai);int hold=Math.Min(ac.Hold,bc.Hold);
        string signature=$"{a.Cli.BgpAs}/{b.Cli.BgpAs}/{ac.Keepalive}/{ac.Hold}/{bc.Keepalive}/{bc.Hold}";
        double now=r.Now();bool sa=r.Suppressed.Contains(Endpoint(a,bi)),sb=r.Suppressed.Contains(Endpoint(b,ai));
        if(!r.Sessions.TryGetValue(key,out var s)||s.Signature!=signature)
        {
            s=new(){A=a.Id,B=b.Id,Aip=ai,Bip=bi,Signature=signature,Hold=hold,SendA=Interval(ac.Keepalive,hold),SendB=Interval(bc.Keepalive,hold),LastA=now,LastB=now,Started=now,Expired=hold>0&&(sa||sb)};r.Sessions[key]=s;
        }
        if(s.Expired)
        {
            if(sa||sb||s.SendA==0||s.SendB==0)return false;
            s.Expired=false;s.Started=now;s.LastA=s.LastB=now;
        }
        if(hold==0)return true;
        // Catch up scheduled logical messages across slow display polling. Suppressed
        // senders never advance, and a configured zero keepalive sends no messages.
        if(!sa&&s.SendA>0)s.LastA+=Math.Floor(Math.Max(0,now-s.LastA)/s.SendA)*s.SendA;
        if(!sb&&s.SendB>0)s.LastB+=Math.Floor(Math.Max(0,now-s.LastB)/s.SendB)*s.SendB;
        if(now-s.LastA>=hold||now-s.LastB>=hold){s.Expired=true;return false;}
        return true;
    }
    internal static string Detail(NetworkTopologyData t,TopologyDevice d,string peer)
    {
        var r=States.GetOrCreateValue(t);lock(r.Gate)
        {
            var c=Configured(d,peer);var s=r.Sessions.Values.FirstOrDefault(s=>s.A==d.Id&&s.Bip==peer||s.B==d.Id&&s.Aip==peer);
            string line=$"Configured keepalive {c.Keepalive}s, hold {c.Hold}s";
            if(s!=null)
            {
                bool a=s.A==d.Id;double remaining=s.Hold-Math.Max(0,r.Now()-(a?s.LastB:s.LastA));
                line+=$"; negotiated hold {s.Hold}s, local keepalive {(a?s.SendA:s.SendB)}s";
                line+=s.Expired?"; Hold timer expired (simulated)":s.Hold==0?"; hold expiry disabled":$"; hold remaining {Math.Max(0,Math.Ceiling(remaining))}s";
            }
            if(r.Suppressed.Contains(Endpoint(d,peer)))line+="; outgoing KEEPALIVE suppression ON (simulator fault)";
            return line;
        }
    }
    internal static bool CanObserve(NetworkTopologyData t,TopologyDevice d,string peer)
    {
        var r=States.GetOrCreateValue(t);lock(r.Gate)
        {
            var s=r.Sessions.Values.FirstOrDefault(s=>s.A==d.Id&&s.Bip==peer||s.B==d.Id&&s.Aip==peer);
            return s!=null&&!s.Expired&&!r.Suppressed.Contains(Endpoint(d,peer))&&(s.A==d.Id?s.SendA:s.SendB)>0;
        }
    }
    internal static string DownReason(NetworkTopologyData t,TopologyDevice d,string peer)=>
        Detail(t,d,peer).Contains("Hold timer expired")?"Hold timer expired (simulated KEEPALIVE loss)":"reciprocal peering or connectivity lost";
}

public sealed partial class TopologyCliEngine
{
    private IEnumerable<string[]> BgpTimerGrammar(int mode)=>(mode switch
    {
        1=>new[]{"debug bgp keepalives <ip> suppress","undebug bgp keepalives <ip>"},
        9=>new[]{"timers bgp <keepalive> <hold>","no timers bgp","neighbor <ip> timers <keepalive> <hold>","no neighbor <ip> timers"},
        _=>Array.Empty<string>()
    }).Select(x=>x.Split(' '));
    private bool ExecuteBgpTimer(string[] tokens,out string response)
    {
        response="";bool no=tokens[0]=="no";var v=no?tokens.Skip(1).ToArray():tokens;
        if(_mode==1&&v.Length>=4&&v[0] is "debug" or "undebug"&&v[1]=="bgp"&&v[2]=="keepalives")
        {
            if(_topology==null||!_state.BgpPeers.ContainsKey(v[3])){response="% Specify a configured BGP neighbor.";return true;}
            ObserveBgpAdjacencies();TopologyBgpTimers.Suppress(_topology,_device,v[3],v[0]=="debug");ObserveBgpAdjacencies();
            response="Simulator fault: outgoing BGP KEEPALIVE suppression "+(v[0]=="debug"?"ON":"OFF")+" for "+v[3]+". Not a Cisco IOS debug command.";return true;
        }
        if(_mode!=9)return false;
        bool global=v.Length>=2&&v[0]=="timers"&&v[1]=="bgp";
        bool neighbor=v.Length>=3&&v[0]=="neighbor"&&v[2]=="timers";
        if(!global&&!neighbor)return false;
        if(neighbor&&!TopologyStaticRouting.ParseIp(v[1],out _)){response="% Invalid neighbor IPv4 address.";return true;}
        TopologyBgpTimerSettings? timer=null;
        if(!no)
        {
            int offset=global?2:3;
            if(!int.TryParse(v[offset],out int keep)||keep<0||keep>65535||!int.TryParse(v[offset+1],out int hold)||hold<0||hold>65535||hold is 1 or 2)
            {response="% Keepalive must be 0 through 65535; hold must be 0 or 3 through 65535 seconds.";return true;}
            timer=new(){Keepalive=keep,Hold=hold};
        }
        if(global)_state.RoutingFeatures.BgpTimers=timer;
        else
        {
            var f=_state.RoutingFeatures;var option=f.BgpNeighbors.GetValueOrDefault(v[1],new());option.Timers=timer;
            if(!option.Bfd&&timer==null&&option.UpdateSource==""&&!option.NextHopSelf&&option.Multihop==1&&option.Weight==0&&!option.HasFilters&&!option.SendCommunity)f.BgpNeighbors.Remove(v[1]);else f.BgpNeighbors[v[1]]=option;
        }
        ConfigurationChanged?.Invoke();return true;
    }
    private static void AppendBgpTimers(StringBuilder sb,TopologyRoutingFeatures f,int bgp)
    {
        if(bgp<=0)return;
        if(f.BgpTimers!=null)sb.Append($"\nrouter bgp {bgp}\n timers bgp {f.BgpTimers.Keepalive} {f.BgpTimers.Hold}");
        foreach(var p in f.BgpNeighbors.Where(p=>p.Value.Timers!=null).OrderBy(p=>p.Key))
            sb.Append($"\nrouter bgp {bgp}\n neighbor {p.Key} timers {p.Value.Timers!.Keepalive} {p.Value.Timers.Hold}");
    }
}

