using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
namespace CertExamStudio_V2._0;

public sealed class TopologyOspfExtensions
{
    public List<TopologyOspfVirtualLink> VirtualLinks {get;set;}=new();
    public Dictionary<string,int> NbmaNeighbors {get;set;}=new();
    public HashSet<int> NssaAlways {get;set;}=new();
    public HashSet<int> NssaSuppressFa {get;set;}=new();
    public bool Mospf {get;set;}
    public Dictionary<string,List<string>> Groups {get;set;}=new(StringComparer.OrdinalIgnoreCase);
}
public sealed class TopologyOspfVirtualLink
{
    public int Area {get;set;}
    public string Peer {get;set;}="";
    public int Hello {get;set;}=10;
    public int Dead {get;set;}=40;
    public string Authentication {get;set;}="";
    public string Key {get;set;}="";
    public Dictionary<int,string> DigestKeys {get;set;}=new();
}
// Logical virtual backbone edges. The data path keeps the real first-hop interface.
internal static class TopologyOspfVirtual
{
    internal static string AuthMode(TopologyDevice d,TopologyOspfVirtualLink v)=>v.Authentication!=""?v.Authentication:d.Cli.RoutingFeatures.Authentication.OspfAreas.GetValueOrDefault(0,"null");
    internal sealed record Path(TopologyDevice Peer,string Local,string Remote,uint Hop,int Cost,int Area);
    internal static HashSet<int> PhysicalAreas(TopologyDevice d,NetworkTopologyData t)=>d.Cli.Running.Where(p=>p.Value.AdminUp&&
        (p.Key.StartsWith("Loopback",StringComparison.OrdinalIgnoreCase)||TopologyLinkRuntime.IsOperational(t,d,p.Key))&&
        TopologyOspfRouting.Active(d,p.Key,p.Value.Address,out _)).Select(p=>{TopologyOspfRouting.Active(d,p.Key,p.Value.Address,out int a);return a;}).ToHashSet();
    internal static Path? Transit(TopologyDevice source,TopologyDevice target,int area,NetworkTopologyData t)
    {
        var queue=new PriorityQueue<(TopologyDevice D,string Port,uint Hop,int Cost),int>();
        var seen=new Dictionary<string,int>();queue.Enqueue((source,"",0,0),0);
        while(queue.TryDequeue(out var s,out _))
        {
            if(seen.TryGetValue(s.D.Id,out int old)&&old<=s.Cost)continue;seen[s.D.Id]=s.Cost;
            if(TopologyOspfAreaPolicy.Kind(s.D,area)!="")continue;
            if(s.D.Id==target.Id)
            {
                var reverse=TopologyOspfRouting.Nearest(target,t,area,true,false).FirstOrDefault(e=>seen.ContainsKey(e.Peer.Id));
                return reverse.Peer==null?null:new(target,s.Port,reverse.Local,s.Hop,s.Cost,area);
            }
            foreach(var e in TopologyOspfRouting.Nearest(s.D,t,area,true,false))
            {
                int cost=s.Cost+TopologyOspfRouting.Cost(s.D,e.Local);if(cost>65535)continue;
                queue.Enqueue((e.Peer,s.Port==""?e.Local:s.Port,s.Port==""?e.NextHop:s.Hop,cost),cost);
            }
        }
        return null;
    }
    internal static IEnumerable<Path> Eligible(TopologyDevice d,NetworkTopologyData t)
    {
        if(!d.Cli.OspfEnabled||d.Cli.IsBooting)yield break;
        foreach(var v in d.Cli.RoutingFeatures.OspfExtensions.VirtualLinks)
        {
            if(v.Area==0||TopologyOspfAreaPolicy.Kind(d,v.Area)!="")continue;
            var peers=t.Devices.Where(x=>x.Id!=d.Id&&!x.Cli.IsBooting&&x.Cli.OspfEnabled&&TopologyOspfRouting.RouterId(x)==v.Peer).ToArray();
            if(peers.Length!=1)continue;var peer=peers[0];
            var other=peer.Cli.RoutingFeatures.OspfExtensions.VirtualLinks.FirstOrDefault(x=>x.Area==v.Area&&x.Peer==TopologyOspfRouting.RouterId(d));
            if(other==null||v.Hello!=other.Hello||v.Dead!=other.Dead||AuthMode(d,v)!=AuthMode(peer,other)||
                (AuthMode(d,v)=="text"&&(v.Key.Length==0||v.Key!=other.Key))||
                (AuthMode(d,v)=="md5"&&!v.DigestKeys.Any(k=>k.Value.Length>0&&other.DigestKeys.GetValueOrDefault(k.Key)==k.Value)))continue;
            if(!PhysicalAreas(d,t).Contains(0)&&!PhysicalAreas(peer,t).Contains(0))continue;
            var forward=Transit(d,peer,v.Area,t);var reverse=Transit(peer,d,v.Area,t);
            if(forward==null||reverse==null){TopologyOspfVirtualTimers.Forget(t,d,peer,v.Area);continue;}
            if(TopologyOspfVirtualTimers.Alive(t,d,peer,v,forward,reverse))yield return forward with {Remote=reverse.Local};
        }
    }
    internal static string Show(TopologyDevice d,NetworkTopologyData t)=>string.Join("\n",d.Cli.RoutingFeatures.OspfExtensions.VirtualLinks.Select(v=>
    {
        var e=Eligible(d,t).FirstOrDefault(p=>p.Area==v.Area&&TopologyOspfRouting.RouterId(p.Peer)==v.Peer);
        bool full=e!=null&&TopologyOspfRouting.Nearest(d,t,0,true).Any(p=>p.Peer.Id==e.Peer.Id&&p.Local==e.Local);
        return $"Virtual link to {v.Peer} transit area {v.Area}: {(e==null?"DOWN":full?"FULL":"FORMING")}"+(e==null?"; requires reciprocal configuration and a normal-area FULL transit path and matching timers/authentication":$"; Hello {v.Hello} sec; Dead {v.Dead} sec; authentication {AuthMode(d,v)}; cost {e.Cost}; physical outgoing {e.Local}; next hop {TopologyStaticRouting.Format(e.Hop)}")+TopologyOspfVirtualTimers.Status(t,d,v);
    }));
}

public sealed partial class TopologyCliEngine
{
    private IEnumerable<string[]> OspfExtensionGrammar(int mode)=>(mode switch {
        1=>new[]{"show ip ospf database core","show ip ospf core retransmission-list","debug ospf database sequence max","debug ospf virtual-link <area> <router-id> suppress","undebug ospf virtual-link <area> <router-id>","debug ospf database timers <refresh> <maxage> <retry>","undebug ospf database timers","show ip ospf database lifecycle","show ip ospf retransmission-list","debug ospf database ack suppress","undebug ospf database ack","debug ospf database flood suppress","undebug ospf database flood","show ip ospf virtual-links","show ip ospf database asbr-summary","show ip ospf database group-membership","show ip mospf groups","test mospf <source-ip> <group>"},
        6=>new[]{"neighbor <ip>","neighbor <ip> poll-interval <seconds>","no neighbor <ip>","area <area> nssa translate type7 always","no area <area> nssa translate type7 always","area <area> nssa translate type7 suppress-fa","no area <area> nssa translate type7 suppress-fa","area <area> virtual-link <router-id>","no area <area> virtual-link <router-id>","area <area> virtual-link <router-id> hello-interval <seconds>","area <area> virtual-link <router-id> dead-interval <seconds>","area <area> virtual-link <router-id> authentication","area <area> virtual-link <router-id> authentication null","area <area> virtual-link <router-id> authentication message-digest","area <area> virtual-link <router-id> message-digest-key <id> md5 <secret>","no area <area> virtual-link <router-id> message-digest-key <id>","area <area> virtual-link <router-id> authentication-key <secret>","no area <area> virtual-link <router-id> hello-interval","no area <area> virtual-link <router-id> dead-interval","no area <area> virtual-link <router-id> authentication","no area <area> virtual-link <router-id> authentication-key","mospf","no mospf"},
        3=>new[]{"ip mospf join-group <group>","no ip mospf join-group <group>"},
        _=>Array.Empty<string>()}).Select(x=>x.Split(' '));
    private bool ExecuteOspfExtension(string[] tokens,out string response)
    {
        response="";bool no=tokens[0]=="no";var t=no?tokens.Skip(1).ToArray():tokens;var f=_state.RoutingFeatures.OspfExtensions;
        if(_mode==1&&(t.SequenceEqual(new[]{"show","ip","ospf","database","core"})||t.SequenceEqual(new[]{"show","ip","ospf","core","retransmission-list"})))
        {response=_topology==null?"No topology.":TopologyOspfLsdb.Show(_topology,_device,t[3]=="core");return true;}
        if(_mode==1&&t.SequenceEqual(new[]{"debug","ospf","database","sequence","max"}))
        {response=_topology==null?"% No topology.":TopologyOspfDatabase.ForceMaxSequence(_topology,_device);return true;}
        if(_mode==1&&t.Length>=4&&t[0] is "debug" or "undebug"&&t[1]=="ospf"&&t[2]=="database"&&t[3]=="timers")
        {if(_topology==null){response="% No topology.";return true;}int refresh=1800,age=3600,retry=5;if(t[0]=="debug"&&(t.Length!=7||!int.TryParse(t[4],out refresh)||!int.TryParse(t[5],out age)||!int.TryParse(t[6],out retry))){response="% Invalid simulator timer values.";return true;}response=TopologyOspfDatabase.Timers(_topology,refresh,age,retry);return true;}
        if(_mode==1&&t.Length>=4&&t[0] is "debug" or "undebug"&&t[1]=="ospf"&&t[2]=="database")
        {if(_topology==null){response="% No topology.";return true;}TopologyOspfDatabase.Fault(_topology,_device,t[3],t[0]=="debug");response="Simulator database fault updated; not a Cisco IOS debug command.";return true;}
        if(_mode==1&&t.Length>=5&&t[0] is "debug" or "undebug"&&t[1]=="ospf"&&t[2]=="virtual-link")
        {
            if(_topology==null||!int.TryParse(t[3],out int faultArea)||!f.VirtualLinks.Any(v=>v.Area==faultArea&&v.Peer==t[4]))
            {response="% Specify a configured virtual link by transit area and peer router ID.";return true;}
            // Observe the schedule before applying the fault; no retrospective loss.
            TopologyOspfVirtual.Eligible(_device,_topology).ToArray();
            TopologyOspfVirtualTimers.Suppress(_topology,_device,faultArea,t[4],t[0]=="debug");
            response="Simulator fault: outgoing virtual-link Hello suppression "+(t[0]=="debug"?"ON":"OFF")+". Not a Cisco IOS debug command.";return true;
        }
        if(_mode==1&&t.Length>=3&&t[0]=="show"&&t[1]=="ip")
        {
            if(t.SequenceEqual(new[]{"show","ip","ospf","database","lifecycle"})||t.SequenceEqual(new[]{"show","ip","ospf","retransmission-list"}))response=_topology==null?"No topology.":TopologyOspfDatabase.Show(_topology,_device,t.Length==4);
            else if(t.SequenceEqual(new[]{"show","ip","ospf","virtual-links"}))response=_topology==null?"No topology.":TopologyOspfVirtual.Show(_device,_topology);
            else if(t.SequenceEqual(new[]{"show","ip","mospf","groups"}))response=_topology==null?"No topology.":TopologyMospf.Show(_device,_topology);
            else if(t.Length==5&&t[2]=="ospf"&&t[3]=="database"&&t[4] is "asbr-summary" or "group-membership")
                response=_topology==null?"No topology.":string.Join("\n",TopologyOspfLsaObservation.Capture(_topology).Values.Where(s=>s.Observer.Id==_device.Id&&s.Type==(t[4]=="asbr-summary"?4:6)).Select(s=>s.Detail));
            else return false;
            if(response=="")response="No matching modeled entries.";return true;
        }
        if(_mode==1&&t.Length==4&&t[0]=="test"&&t[1]=="mospf")
        {response=_topology==null?"No topology.":TopologyMospf.Probe(_device,_topology,t[2],t[3]);return true;}
        if(_mode==6&&t.Length>=2&&t[0]=="neighbor")
        {
            if(!TopologyStaticRouting.ParseIp(t[1],out uint ip)||ip==0||ip>=0xe0000000){response="% Use a unicast neighbor address.";return true;}
            int interval=120;
            if(t.Length!=2&&(no||t.Length!=4||t[2]!="poll-interval"||!int.TryParse(t[3],out interval)||interval<1||interval>65535)){response="% Poll interval must be 1 through 65535 seconds.";return true;}
            if(no)f.NbmaNeighbors.Remove(t[1]);else f.NbmaNeighbors[t[1]]=interval;
        }
        else if(_mode==6&&t.Length==6&&t[0]=="area"&&t[2]=="nssa"&&t[3]=="translate"&&t[4]=="type7")
        {
            if(!int.TryParse(t[1],out int area)||area<1||t[5] is not ("always" or "suppress-fa")){response="% Invalid NSSA translator option.";return true;}
            var set=t[5]=="always"?f.NssaAlways:f.NssaSuppressFa;if(no)set.Remove(area);else{set.Add(area);if(!TopologyOspfAreaPolicy.IsNssa(_device,area))_state.RoutingFeatures.OspfAreaTypes[area]="nssa";}
        }
        else if(_mode==6&&t.Length==1&&t[0]=="mospf")f.Mospf=!no;
        else if(_mode==6&&t.Length>=4&&t[0]=="area"&&t[2]=="virtual-link")
        {
            if(!int.TryParse(t[1],out int area)||area<1||!TopologyStaticRouting.ParseIp(t[3],out uint rid)||rid==0||rid>=0xe0000000)
            {response="% Virtual link requires nonzero transit area and unicast router ID.";return true;}
            if(!no&&(_state.RoutingFeatures.OspfAreaTypes.ContainsKey(area)||t[3]==TopologyOspfRouting.RouterId(_device)))
            {response="% Virtual link requires a normal transit area and a different peer router ID.";return true;}
            var v=f.VirtualLinks.FirstOrDefault(x=>x.Area==area&&x.Peer==t[3]);
            if(t.Length==4){if(no)f.VirtualLinks.RemoveAll(x=>x.Area==area&&x.Peer==t[3]);else if(v==null)f.VirtualLinks.Add(new(){Area=area,Peer=t[3]});}
            else
            {
                var candidate=v??new TopologyOspfVirtualLink{Area=area,Peer=t[3]};
                string option=t[4];
                if(option is "hello-interval" or "dead-interval")
                {
                    int seconds=option=="hello-interval"?10:40;
                    if((no&&t.Length!=5)||(!no&&(t.Length!=6||!int.TryParse(t[5],out seconds)||seconds<1||seconds>65535)))
                    {response="% Interval must be 1 through 65535 seconds.";return true;}
                    if(option=="hello-interval")candidate.Hello=seconds;else candidate.Dead=seconds;
                }
                else if(option=="authentication"&&(t.Length==5||(!no&&t.Length==6&&t[5] is "null" or "message-digest")))candidate.Authentication=no?"":t.Length==5?"text":t[5]=="message-digest"?"md5":"null";
                else if(option=="message-digest-key"&&int.TryParse(t.ElementAtOrDefault(5),out int id)&&id>=1&&id<=255&&
                    ((no&&t.Length==6)||(!no&&t.Length==8&&t[6]=="md5"&&Encoding.UTF8.GetByteCount(t[7]) is >0 and <=16)))
                {if(no)candidate.DigestKeys.Remove(id);else candidate.DigestKeys[id]=t[7];}
                else if(option=="authentication-key"&&((no&&t.Length==5)||(!no&&t.Length==6&&Encoding.UTF8.GetByteCount(t[5]) is >0 and <=8)))candidate.Key=no?"":t[5];
                else {response="% Invalid virtual-link option or key. Text keys use 1 through 8 bytes; MD5 keys use 1 through 16 bytes and IDs 1 through 255.";return true;}
                if(v==null&&!no)f.VirtualLinks.Add(candidate);
            }
        }
        else if(_mode==3&&t.Length==4&&t[0]=="ip"&&t[1]=="mospf"&&t[2]=="join-group")
        {
            if(!TopologyMospf.Group(t[3])){response="% Use multicast group 224.0.1.0 through 239.255.255.255.";return true;}
            var groups=f.Groups.GetValueOrDefault(_iface)??new();groups.Remove(t[3]);if(!no)groups.Add(t[3]);if(groups.Count==0)f.Groups.Remove(_iface);else f.Groups[_iface]=groups;
        }
        else return false;
        if(_topology!=null)TopologyOspfVirtualTimers.Reset(_topology,_device,false);
        ConfigurationChanged?.Invoke();return true;
    }
    private static void AppendOspfExtensions(StringBuilder sb,TopologyRoutingFeatures f,int process)
    {
        var x=f.OspfExtensions;
        if(process>0&&(x.Mospf||x.VirtualLinks.Count>0||x.NbmaNeighbors.Count>0||x.NssaAlways.Count>0||x.NssaSuppressFa.Count>0))
        {sb.Append($"\nrouter ospf {process}");if(x.Mospf)sb.Append("\n mospf");foreach(var n in x.NbmaNeighbors.OrderBy(x=>x.Key))sb.Append($"\n neighbor {n.Key}"+(n.Value==120?"":$" poll-interval {n.Value}"));foreach(var a in x.NssaAlways.OrderBy(x=>x))sb.Append($"\n area {a} nssa translate type7 always");foreach(var a in x.NssaSuppressFa.OrderBy(x=>x))sb.Append($"\n area {a} nssa translate type7 suppress-fa");foreach(var v in x.VirtualLinks.OrderBy(v=>v.Area).ThenBy(v=>v.Peer))
            {string prefix=$"\n area {v.Area} virtual-link {v.Peer}";sb.Append(prefix);if(v.Hello!=10)sb.Append(prefix+" hello-interval "+v.Hello);if(v.Dead!=40)sb.Append(prefix+" dead-interval "+v.Dead);if(v.Authentication!="")sb.Append(prefix+" authentication"+(v.Authentication=="md5"?" message-digest":v.Authentication=="null"?" null":""));foreach(var k in v.DigestKeys.OrderBy(k=>k.Key))sb.Append(prefix+$" message-digest-key {k.Key} md5 {k.Value}");if(v.Key!="")sb.Append(prefix+" authentication-key "+v.Key);}sb.Append("\n!");}
        foreach(var p in x.Groups.OrderBy(x=>x.Key)){sb.Append("\ninterface "+p.Key);foreach(var g in p.Value.OrderBy(x=>x))sb.Append("\n ip mospf join-group "+g);sb.Append("\n!");}
    }
}

// Monotonic virtual-link Hello scheduling. Runtime and fault injection never persist.
internal static class TopologyOspfVirtualTimers
{
    private sealed class Session
    {
        internal string A="",B="",Signature="";
        internal double LastA,LastB;
        internal long SentA,SentB;
        internal bool Expired;
    }
    private sealed class Runtime
    {
        internal readonly Dictionary<string,Session> Sessions=new();
        internal readonly HashSet<string> Suppressed=new();
        internal Func<double> Now=()=>System.Diagnostics.Stopwatch.GetTimestamp()/(double)System.Diagnostics.Stopwatch.Frequency;
    }
    private static readonly System.Runtime.CompilerServices.ConditionalWeakTable<NetworkTopologyData,Runtime> States=new();
    private static string Fault(TopologyDevice d,int area,string peer)=>d.Id+"|"+area+"|"+peer;
    internal static void SetClock(NetworkTopologyData t,Func<double> now)
    {var r=States.GetOrCreateValue(t);r.Sessions.Clear();r.Now=now;}
    internal static void Reset(NetworkTopologyData t,TopologyDevice d,bool faults=true)
    {
        var r=States.GetOrCreateValue(t);
        foreach(var k in r.Sessions.Where(p=>p.Value.A==d.Id||p.Value.B==d.Id).Select(p=>p.Key).ToArray())r.Sessions.Remove(k);
        var configured=d.Cli.RoutingFeatures.OspfExtensions.VirtualLinks.Select(v=>Fault(d,v.Area,v.Peer)).ToHashSet();
        r.Suppressed.RemoveWhere(k=>k.StartsWith(d.Id+"|",StringComparison.Ordinal)&&(faults||!configured.Contains(k)));
    }
    internal static void Forget(NetworkTopologyData t,TopologyDevice a,TopologyDevice b,int area)
    {
        var r=States.GetOrCreateValue(t);string first=string.CompareOrdinal(a.Id,b.Id)<0?a.Id:b.Id,second=first==a.Id?b.Id:a.Id;
        r.Sessions.Remove(first+"|"+second+"|"+area);
    }
    internal static void Suppress(NetworkTopologyData t,TopologyDevice d,int area,string peer,bool on)
    {
        var r=States.GetOrCreateValue(t);string key=Fault(d,area,peer);
        if(on)r.Suppressed.Add(key);else r.Suppressed.Remove(key);
        // A resumed sender sends on its next poll, without filling the lost interval.
        string peerId=t.Devices.FirstOrDefault(x=>TopologyOspfRouting.RouterId(x)==peer)?.Id??"";
        if(!on)foreach(var s in r.Sessions.Where(p=>p.Key.EndsWith("|"+area,StringComparison.Ordinal)&&
            ((p.Value.A==d.Id&&p.Value.B==peerId)||(p.Value.B==d.Id&&p.Value.A==peerId))).Select(p=>p.Value))
        {if(s.A==d.Id)s.LastA=double.NegativeInfinity;if(s.B==d.Id)s.LastB=double.NegativeInfinity;}
        ProtocolEventJournal.Record(t,d,"OSPF",$"virtual-link peer {peer} transit area {area}; outgoing Hello suppression {(on?"ON":"OFF")}");
    }
    internal static bool Alive(NetworkTopologyData t,TopologyDevice local,TopologyDevice remote,TopologyOspfVirtualLink v,TopologyOspfVirtual.Path path,TopologyOspfVirtual.Path reverse)
    {
        var r=States.GetOrCreateValue(t);bool order=string.CompareOrdinal(local.Id,remote.Id)<0;
        var a=order?local:remote;var b=order?remote:local;var ap=order?path:reverse;var bp=order?reverse:path;
        string key=a.Id+"|"+b.Id+"|"+v.Area;double now=r.Now();
        string signature=$"{v.Hello}/{v.Dead}/{v.Authentication}/{ap.Local}/{bp.Local}/{ap.Hop}/{bp.Hop}";
        if(!r.Sessions.TryGetValue(key,out var s)||s.Signature!=signature)
        {s=new(){A=a.Id,B=b.Id,Signature=signature,LastA=now,LastB=now};r.Sessions[key]=s;}
        void Send(TopologyDevice from,TopologyDevice to,TopologyOspfVirtual.Path outgoing,TopologyOspfVirtual.Path incoming,ref double last,ref long sent)
        {
            if(r.Suppressed.Contains(Fault(from,v.Area,TopologyOspfRouting.RouterId(to))))return;
            long count=double.IsNegativeInfinity(last)||sent==0?1:(long)Math.Floor((now-last)/v.Hello);
            if(count<1)return;
            last=double.IsNegativeInfinity(last)||sent==0?now:last+count*v.Hello;sent+=count;
            SimulatedSpanJournal.Observe(t,from,"VirtualLink via "+outgoing.Local,to,"VirtualLink via "+incoming.Local,"OSPF",
                from.Cli.Running[outgoing.Local].Address,to.Cli.Running[incoming.Local].Address,
                $"scheduled synthetic virtual-link unicast Hello; transit area {v.Area}; interval {v.Hello}s; {count} scheduled emission(s) since previous poll; not a direct physical link or wire packet");
        }
        Send(a,b,ap,bp,ref s.LastA,ref s.SentA);Send(b,a,bp,ap,ref s.LastB,ref s.SentB);
        bool expired=now-s.LastA>=v.Dead||now-s.LastB>=v.Dead;
        if(expired!=s.Expired)
        {
            string detail=$"virtual-link peers {a.DisplayHostname} and {b.DisplayHostname} transit area {v.Area}; "+(expired?"dead timer expired; virtual adjacency unavailable":"Hello reception restored; virtual adjacency may reform");
            ProtocolEventJournal.Record(t,a,"OSPF",detail);ProtocolEventJournal.Record(t,b,"OSPF",detail);s.Expired=expired;
        }
        return !expired;
    }
    internal static string Status(NetworkTopologyData t,TopologyDevice d,TopologyOspfVirtualLink v)
    {
        var r=States.GetOrCreateValue(t);var peerId=t.Devices.FirstOrDefault(x=>TopologyOspfRouting.RouterId(x)==v.Peer)?.Id??"";var s=r.Sessions.Where(p=>p.Key.EndsWith("|"+v.Area,StringComparison.Ordinal)&&((p.Value.A==d.Id&&p.Value.B==peerId)||(p.Value.B==d.Id&&p.Value.A==peerId))).Select(p=>p.Value).FirstOrDefault();
        if(s==null)return "";
        double received=s.A==d.Id?s.LastB:s.LastA;
        return $"; virtual Hello sent {(s.A==d.Id?s.SentA:s.SentB)}; receive dead remaining {Math.Max(0,v.Dead-(r.Now()-received)):0.0}s"+
            (s.Expired?"; dead timer expired":"")+(r.Suppressed.Contains(Fault(d,v.Area,v.Peer))?"; outgoing Hello suppression ON":"");
    }
}
