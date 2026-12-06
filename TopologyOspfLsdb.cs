using System;
using System.Linq;
using System.Text;
using System.Text.Json;
using System.Collections.Generic;
using System.Runtime.CompilerServices;
using System.Diagnostics;
namespace CertExamStudio_V2._0;

// Logical OSPF instances and message exchanges. Canonical payload checksums are
// for the simulator encoding, not an interoperable OSPF packet implementation.
internal static class TopologyOspfLsdb
{
    internal sealed record Link(string Peer,string Port,uint Hop,int Cost,string Transit="");
    internal sealed record Prefix(uint Network,uint Mask,int Cost);
    internal sealed record Body(Link[] Links,Prefix[] Prefixes,uint Network=0,uint Mask=0,int Metric=0,
        int MetricType=0,uint Tag=0,string Asbr="",string Forward="0.0.0.0",string Translator="",
        int OriginArea=-1,int ExtraCost=0,string[]? History=null,bool Bgp=false);
    internal sealed record Instance(string Key,int Type,int Area,string Origin,string Identity,int Sequence,
        ushort Checksum,Body Payload,double Born,bool Flush=false);
    private sealed class Origin {internal Instance Lsa=null!;internal bool Missing;}
    private sealed class Pending {internal Instance Lsa=null!;internal double Sent;internal int Retries;}
    private sealed class Session
    {
        internal TopologyDevice Local=null!,Peer=null!;internal string Port="",Remote="";internal int Area;
        internal bool Described;internal double LastDbd=double.NegativeInfinity;internal Dictionary<string,Pending> Queue=new();
    }
    private sealed class RouterDb {internal Dictionary<string,Instance> Items=new();}
    private sealed class Runtime
    {
        internal Dictionary<string,RouterDb> Routers=new();internal Dictionary<string,Origin> Origins=new();
        internal Dictionary<string,Session> Sessions=new();internal bool Busy;
        internal string Stamp="",ConfigStamp="";internal double Next;
        internal Func<double> Now=()=>Stopwatch.GetTimestamp()/(double)Stopwatch.Frequency;
        internal int Refresh=1800,MaxAge=3600,Retry=5;
    }
    private static readonly ConditionalWeakTable<NetworkTopologyData,Runtime> States=new();
    [ThreadStatic] internal static bool Building;
    private static readonly Body Empty=new(Array.Empty<Link>(),Array.Empty<Prefix>());
    private static RouterDb Db(Runtime r,string id)
    {if(!r.Routers.TryGetValue(id,out var db))r.Routers[id]=db=new();return db;}
    internal static void SetClock(NetworkTopologyData t,Func<double> now,int refresh=1800,int maxAge=3600,int retry=5)
    {States.Remove(t);var r=States.GetOrCreateValue(t);r.Now=now;r.Refresh=refresh;r.MaxAge=maxAge;r.Retry=retry;}
    internal static void Timers(NetworkTopologyData t,int refresh,int maxAge,int retry)
    {var r=States.GetOrCreateValue(t);r.Refresh=refresh;r.MaxAge=maxAge;r.Retry=retry;}
    internal static void Invalidate(NetworkTopologyData t)=>States.GetOrCreateValue(t).Stamp="";
    internal static void Reset(NetworkTopologyData t,TopologyDevice d)
    {
        var r=States.GetOrCreateValue(t);r.Stamp="";r.Routers.Remove(d.Id);
        foreach(var k in r.Sessions.Where(p=>p.Value.Local.Id==d.Id||p.Value.Peer.Id==d.Id).Select(p=>p.Key).ToArray())r.Sessions.Remove(k);
        foreach(var k in r.Origins.Where(p=>p.Value.Lsa.Origin==d.Id).Select(p=>p.Key).ToArray())r.Origins.Remove(k);
    }
    private static void Event(NetworkTopologyData t,TopologyDevice d,string message)=>ProtocolEventJournal.Record(t,d,"OSPF-LSA","core "+message);
    // Fletcher checksum of our canonical instance encoding. Age is excluded.
    internal static ushort Checksum(int type,int area,string origin,string identity,int sequence,Body body)
    {
        int a=0,b=0;foreach(byte x in Encoding.UTF8.GetBytes(JsonSerializer.Serialize(new{type,area,origin,identity,sequence,body})))
        {a=(a+x)%255;b=(b+a)%255;}return (ushort)((b<<8)|a);
    }
    private static bool Mask(uint n,uint m)=>((~m)&((~m)+1))==0&&(n&m)==n;
    private static bool Valid(Instance x)=>x.Type is 1 or 2 or 3 or 4 or 5 or 7&&x.Sequence!=int.MinValue&&
        x.Key==x.Type+"|"+x.Area+"|"+x.Origin+"|"+x.Identity&&x.Payload.Metric>=0&&x.Payload.ExtraCost>=0&&Mask(x.Payload.Network,x.Payload.Mask)&&
        x.Payload.Links.All(l=>l.Cost>0||x.Type==2&&l.Cost==0)&&x.Payload.Prefixes.All(p=>p.Cost>0&&Mask(p.Network,p.Mask))&&x.Checksum==Checksum(x.Type,x.Area,x.Origin,x.Identity,x.Sequence,x.Payload);
    internal static int Compare(Instance a,Instance b,double now,int maxAge=3600)
    {
        int c=a.Sequence.CompareTo(b.Sequence);if(c!=0)return c;c=a.Checksum.CompareTo(b.Checksum);if(c!=0)return c;
        bool af=a.Flush||now-a.Born>=maxAge,bf=b.Flush||now-b.Born>=maxAge;
        if(af!=bf)return af?1:-1;
        if(af)return 0;
        if(Math.Abs(a.Born-b.Born)>900)return a.Born.CompareTo(b.Born);
        return 0;
    }
    internal static bool Receive(NetworkTopologyData t,TopologyDevice receiver,Instance x)
    {
        var r=States.GetOrCreateValue(t);var db=Db(r,receiver.Id);
        if(!Valid(x)){Event(t,receiver,"LSU rejected invalid checksum or reserved sequence "+x.Key);return false;}
        if(db.Items.TryGetValue(x.Key,out var old)&&Compare(x,old,r.Now(),r.MaxAge)<=0)return false;
        if(x.Origin==receiver.Id&&r.Origins.TryGetValue(x.Key,out var local)&&Compare(x,local.Lsa,r.Now(),r.MaxAge)>0)
        {
            if(x.Sequence==int.MaxValue)local.Lsa=x with{Flush=true};
            else
            {
                int sequence=x.Sequence+1;var own=local.Lsa;
                local.Lsa=own with{Sequence=sequence,Checksum=Checksum(own.Type,own.Area,own.Origin,own.Identity,sequence,own.Payload),Born=r.Now(),Flush=false};
            }
            db.Items[x.Key]=local.Lsa;Event(t,receiver,"self-originated instance fightback "+x.Key);return true;
        }
        db.Items[x.Key]=x;Event(t,receiver,$"LSU installed Type {x.Type} area {x.Area} {x.Identity} sequence 0x{unchecked((uint)x.Sequence):X8} checksum 0x{x.Checksum:X4}"+(x.Flush?" MaxAge":""));return true;
    }
    private static bool Active(TopologyDevice d)=>d.Cli.OspfEnabled&&d.PoweredOn&&!d.Cli.IsBooting;
    private static HashSet<int> Areas(TopologyDevice d,NetworkTopologyData t)=>Active(d)?TopologyOspfAreaPolicy.Areas(d,t):new();
    private static bool Live(Instance x,Runtime r)=>!x.Flush&&r.Now()-x.Born<r.MaxAge;
    private static bool Scope(Instance x,Session s)=>x.Type==5?
        TopologyOspfAreaPolicy.Kind(s.Local,s.Area)==""&&TopologyOspfAreaPolicy.Kind(s.Peer,s.Area)=="":x.Area==s.Area;
    private static string SessionKey(TopologyDevice a,string port,TopologyDevice b,string remote,int area)=>a.Id+"|"+port+"|"+b.Id+"|"+remote+"|"+area;
    private static void Sessions(NetworkTopologyData t,Runtime r)
    {
        var live=new HashSet<string>();
        foreach(var d in t.Devices.Where(Active))
        foreach(var edge in TopologyOspfRouting.Nearest(d,t,null))
        {
            if(!TopologyOspfRouting.IsVirtual(d,edge.Local,edge.Area)&&!TopologyOspfBroadcast.FullRequired(d,edge.Local,edge.Peer,edge.Remote,t))continue;
            string key=SessionKey(d,edge.Local,edge.Peer,edge.Remote,edge.Area);live.Add(key);
            if(!r.Sessions.ContainsKey(key))r.Sessions[key]=new(){Local=d,Peer=edge.Peer,Port=edge.Local,Remote=edge.Remote,Area=edge.Area};
        }
        foreach(var key in r.Sessions.Keys.Except(live).ToArray())r.Sessions.Remove(key);
    }
    private static void Message(NetworkTopologyData t,Session s,string kind,bool reverse=false)
    {
        var from=reverse?s.Peer:s.Local;var to=reverse?s.Local:s.Peer;string lp=reverse?s.Remote:s.Port,rp=reverse?s.Port:s.Remote;
        if(!from.Cli.Running.TryGetValue(lp,out var local)||!to.Cli.Running.TryGetValue(rp,out var remote))return;
        bool logical=TopologyOspfRouting.IsVirtual(from,lp,s.Area);
        SimulatedSpanJournal.Observe(t,from,logical?"VirtualLink via "+lp:lp,to,logical?"VirtualLink via "+rp:rp,"OSPF",local.Address,remote.Address,$"synthetic core {kind}; area {s.Area}; logical database message, not an encoded wire packet");
    }
    private static bool Flood(NetworkTopologyData t,Runtime r)
    {
        bool changed=false;
        foreach(var s in r.Sessions.Values.ToArray())
        {
            var from=Db(r,s.Local.Id);var to=Db(r,s.Peer.Id);
            if(!s.Described)
            {
                if(r.Now()-s.LastDbd<r.Retry)continue;s.LastDbd=r.Now();
                Event(t,s.Local,$"DBD to {s.Peer.DisplayHostname} on {s.Port} area {s.Area}; master {new[]{TopologyOspfRouting.RouterId(s.Local),TopologyOspfRouting.RouterId(s.Peer)}.OrderByDescending(x=>TopologyStaticRouting.ParseIp(x,out uint n)?n:0).First()}; {from.Items.Values.Count(x=>Scope(x,s))} headers");Message(t,s,"DBD");
                if(TopologyOspfDatabase.Suppressed(t,s.Peer,"flood"))continue;s.Described=true;
            }
            foreach(var x in from.Items.Values.Where(x=>Scope(x,s)).ToArray())
            {
                if(to.Items.TryGetValue(x.Key,out var old)&&Compare(x,old,r.Now(),r.MaxAge)<=0)continue;
                if(!s.Queue.TryGetValue(x.Key,out var pending)||Compare(x,pending.Lsa,r.Now(),r.MaxAge)>0)
                {s.Queue[x.Key]=new(){Lsa=x,Sent=double.NegativeInfinity};Event(t,s.Peer,$"LSR to {s.Local.DisplayHostname} for {x.Key}");Message(t,s,"LSR",true);}
            }
            foreach(var pair in s.Queue.ToArray())
            {
                var p=pair.Value;bool due=r.Now()-p.Sent>=r.Retry;
                if(due)
                {
                    if(!double.IsNegativeInfinity(p.Sent)){p.Retries++;Event(t,s.Local,$"LSU retransmission {p.Retries} to {s.Peer.DisplayHostname} on {s.Port} for {p.Lsa.Key}"+(p.Lsa.Flush&&p.Lsa.Sequence==int.MaxValue?"; MaxSequence rollover awaiting acknowledgment":""));}
                    p.Sent=r.Now();Message(t,s,"LSU"+(p.Retries>0?" retransmission":""));
                    if(!TopologyOspfDatabase.Suppressed(t,s.Peer,"flood"))changed|=Receive(t,s.Peer,p.Lsa);
                }
                if(!TopologyOspfDatabase.Suppressed(t,s.Peer,"flood")&&!TopologyOspfDatabase.Suppressed(t,s.Peer,"ack")&&!TopologyOspfDatabase.Suppressed(t,s.Local,"ack")&&
                    to.Items.TryGetValue(p.Lsa.Key,out var ack)&&Compare(ack,p.Lsa,r.Now(),r.MaxAge)>=0)
                {s.Queue.Remove(pair.Key);Message(t,s,"LSAck",true);Event(t,s.Local,$"LSAck from {s.Peer.DisplayHostname} on {s.Port} for {p.Lsa.Key} sequence 0x{unchecked((uint)p.Lsa.Sequence):X8}"+(p.Lsa.Flush&&p.Lsa.Sequence==int.MaxValue?"; MaxSequence rollover flush acknowledged":""));}
            }
        }
        return changed;
    }
    private static void Originate(NetworkTopologyData t,Runtime r,TopologyDevice d,int type,int area,string identity,Body body,HashSet<string> wanted)
    {
        string key=type+"|"+area+"|"+d.Id+"|"+identity;wanted.Add(key);
        if(r.Origins.TryGetValue(key,out var o))
        {
            if(o.Lsa.Flush)return;
            if(o.Lsa.Sequence!=int.MinValue&&JsonSerializer.Serialize(o.Lsa.Payload)==JsonSerializer.Serialize(body)&&r.Now()-o.Lsa.Born<r.Refresh){Db(r,d.Id).Items[key]=o.Lsa;return;}
            if(o.Lsa.Sequence==int.MaxValue){o.Lsa=o.Lsa with{Flush=true};Db(r,d.Id).Items[key]=o.Lsa;Event(t,d,"MaxSequence MaxAge flush "+key);return;}
        }
        else r.Origins[key]=o=new();
        bool rollover=o.Lsa?.Sequence==int.MinValue;
        int seq=o.Lsa==null?unchecked((int)0x80000001):o.Lsa.Sequence+1;
        o.Lsa=new(key,type,area,d.Id,identity,seq,Checksum(type,area,d.Id,identity,seq,body),body,r.Now());o.Missing=false;
        Db(r,d.Id).Items[key]=o.Lsa;
        if(rollover)Event(t,d,$"MaxSequence rollover sequence restarted 0x80000001 after acknowledged flush; Type {type} area {area} {identity}");
        Event(t,d,$"originated Type {type} area {area} {identity} sequence 0x{unchecked((uint)seq):X8}");
    }
    private static string Transit(TopologyDevice d,string port,int area,NetworkTopologyData t)
    {
        if(TopologyOspfRouting.IsVirtual(d,port,area)||TopologyOspfBroadcast.Type(d,port)=="point-to-point")return "";
        var dr=TopologyOspfBroadcast.Designated(d,port,t);
        return dr==null?"":"2|"+area+"|"+dr.Device.Id+"|"+dr.Device.Cli.Running[dr.Port].Address;
    }
    private static bool TransitValid(Dictionary<string,Instance> db,Link edge,string from,Runtime r)
    {
        if(edge.Transit=="")return true;
        return db.TryGetValue(edge.Transit,out var network)&&Live(network,r)&&network.Payload.Links.Any(l=>l.Peer==from)&&network.Payload.Links.Any(l=>l.Peer==edge.Peer);
    }
    private static void Routers(NetworkTopologyData t,Runtime r,HashSet<string> wanted)
    {
        foreach(var d in t.Devices.Where(Active))foreach(int area in Areas(d,t))
        {
            var links=TopologyOspfRouting.Nearest(d,t,area,true).Select(e=>new Link(e.Peer.Id,e.Local,e.NextHop,TopologyOspfRouting.EdgeCost(d,e,t),Transit(d,e.Local,area,t))).OrderBy(x=>x.Peer).ThenBy(x=>x.Port).ToArray();
            var prefixes=d.Cli.Running.Where(p=>p.Value.AdminUp&&(p.Key.StartsWith("Loopback",StringComparison.OrdinalIgnoreCase)||TopologyLinkRuntime.IsOperational(t,d,p.Key))&&TopologyOspfRouting.Active(d,p.Key,p.Value.Address,out int a)&&a==area)
                .Select(p=>TopologyStaticRouting.ParseIp(p.Value.Address,out uint ip)&&TopologyStaticRouting.ParseMask(p.Value.Mask,out uint mask)?new Prefix(ip&mask,mask,TopologyOspfRouting.Cost(d,p.Key)):null).Where(x=>x!=null).Cast<Prefix>().OrderBy(x=>x.Network).ThenBy(x=>x.Mask).ToArray();
            Originate(t,r,d,1,area,TopologyOspfRouting.RouterId(d),new(links,prefixes),wanted);
            foreach(var port in links.Where(l=>l.Transit.StartsWith("2|"+area+"|"+d.Id+"|",StringComparison.Ordinal)).Select(l=>l.Port).Distinct())
            {
                var members=links.Where(l=>l.Port==port).Append(new Link(d.Id,port,0,0)).DistinctBy(l=>l.Peer).ToArray();
                Originate(t,r,d,2,area,d.Cli.Running[port].Address,new(members,Array.Empty<Prefix>()),wanted);
            }
        }
    }
    private sealed record Path(string Router,int Area,uint Hop,string Port,int Cost);
    private static IEnumerable<Path> Spf(NetworkTopologyData t,Runtime r,TopologyDevice source,int area)
    {
        var db=Db(r,source.Id);var routers=db.Items.Values.Where(x=>x.Type==1&&x.Area==area&&Live(x,r)).GroupBy(x=>x.Origin).ToDictionary(g=>g.Key,g=>g.First());
        if(!routers.TryGetValue(source.Id,out var own))yield break;
        var best=new Dictionary<(string,uint,string),int>();var q=new PriorityQueue<Path,int>();
        foreach(var edge in own.Payload.Links)
            if(TransitValid(db.Items,edge,source.Id,r)&&routers.TryGetValue(edge.Peer,out var other)&&other.Payload.Links.Any(l=>l.Peer==source.Id))q.Enqueue(new(edge.Peer,area,edge.Hop,edge.Port,edge.Cost),edge.Cost);
        while(q.TryDequeue(out var p,out _))
        {
            if(p.Router==source.Id||best.TryGetValue((p.Router,p.Hop,p.Port),out int old)&&old<=p.Cost)continue;
            best[(p.Router,p.Hop,p.Port)]=p.Cost;yield return p;
            foreach(var edge in routers[p.Router].Payload.Links)
                if(TransitValid(db.Items,edge,p.Router,r)&&routers.TryGetValue(edge.Peer,out var other)&&other.Payload.Links.Any(l=>l.Peer==p.Router))
                {int cost=p.Cost+edge.Cost;q.Enqueue(new(edge.Peer,area,p.Hop,p.Port,cost),cost);}
        }
    }
    private static List<Path> Paths(NetworkTopologyData t,Runtime r,TopologyDevice source)=>Areas(source,t).SelectMany(a=>Spf(t,r,source,a)).ToList();
    private static IEnumerable<(Prefix Prefix,int Area,Path Path)> Intra(NetworkTopologyData t,Runtime r,TopologyDevice d,bool local=false)
    {
        var db=Db(r,d.Id);
        foreach(var path in Paths(t,r,d))
        {
            var x=db.Items.Values.First(x=>x.Type==1&&x.Area==path.Area&&x.Origin==path.Router&&Live(x,r));
            foreach(var prefix in x.Payload.Prefixes)yield return(new(prefix.Network,prefix.Mask,path.Cost+prefix.Cost),path.Area,path);
        }
        if(local)foreach(var x in db.Items.Values.Where(x=>x.Type==1&&x.Origin==d.Id&&Live(x,r)))
            foreach(var prefix in x.Payload.Prefixes)yield return(prefix,x.Area,new(d.Id,x.Area,0,"",0));
    }
    private static IEnumerable<(Instance Lsa,Path Path)> Via(NetworkTopologyData t,Runtime r,TopologyDevice d,int type)
    {
        var paths=Paths(t,r,d);var areas=Areas(d,t);var backbone=areas.Contains(0);
        foreach(var x in Db(r,d.Id).Items.Values.Where(x=>x.Type==type&&x.Origin!=d.Id&&Live(x,r)))
        foreach(var p in paths.Where(p=>p.Router==x.Origin&&p.Area==x.Area&&(!backbone||p.Area==0)))yield return(x,p);
    }
    private static IEnumerable<(string Asbr,int Area,Path Path)> AsbrPaths(NetworkTopologyData t,Runtime r,TopologyDevice d)
    {
        foreach(var p in Paths(t,r,d))yield return(p.Router,p.Area,p);
        foreach(var (x,p) in Via(t,r,d,4))yield return(x.Payload.Asbr,x.Payload.OriginArea,p with{Cost=p.Cost+x.Payload.Metric});
    }
    private static void Summaries(NetworkTopologyData t,Runtime r,HashSet<string> wanted)
    {
        foreach(var d in t.Devices.Where(Active))
        {
            var areas=Areas(d,t);if(!areas.Contains(0)||areas.Count<2)continue;
            var intra=Intra(t,r,d,true).Select(x=>(x.Prefix,x.Area)).ToList();
            var summaries=Via(t,r,d,3).Select(x=>(Prefix:new Prefix(x.Lsa.Payload.Network,x.Lsa.Payload.Mask,x.Path.Cost+x.Lsa.Payload.Metric),Area:x.Lsa.Payload.OriginArea)).ToList();
            foreach(int target in areas)
            {
                bool totally=d.Cli.RoutingFeatures.OspfAreaTypes.GetValueOrDefault(target) is "totally-stub" or "totally-nssa";
                if(target!=0&&(TopologyOspfAreaPolicy.Kind(d,target)=="stub"||d.Cli.RoutingFeatures.OspfAreaTypes.GetValueOrDefault(target)=="totally-nssa"))
                    Originate(t,r,d,3,target,"0/0",Empty with{Metric=1,OriginArea=0},wanted);
                if(!totally)
                {
                    var routes=intra.Where(x=>x.Area!=target&&(target==0?x.Area!=0:true)).Concat(target==0?Enumerable.Empty<(Prefix Prefix,int Area)>():summaries.Where(x=>x.Area!=target));
                    var advertised=new List<(Prefix Prefix,int Area,bool Range)>();
                    foreach(var x in routes)
                    {
                        var range=d.Cli.RoutingFeatures.OspfRanges.Where(z=>z.Area==x.Area&&TopologyStaticRouting.ParseIp(z.Network,out uint n)&&TopologyStaticRouting.ParseMask(z.Mask,out uint m)&&m<=x.Prefix.Mask&&(x.Prefix.Network&m)==n).OrderByDescending(z=>System.Numerics.BitOperations.PopCount(TopologyStaticRouting.ParseMask(z.Mask,out uint m)?m:0)).FirstOrDefault();
                        if(range!=null){TopologyStaticRouting.ParseIp(range.Network,out uint n);TopologyStaticRouting.ParseMask(range.Mask,out uint m);advertised.Add((new(n,m,x.Prefix.Cost),x.Area,true));}
                        else advertised.Add((x.Prefix,x.Area,false));
                    }
                    foreach(var g in advertised.GroupBy(x=>(x.Prefix.Network,x.Prefix.Mask)))
                    {var x=g.First();int cost=g.Any(x=>x.Range)?g.Max(x=>x.Prefix.Cost):g.Min(x=>x.Prefix.Cost);Originate(t,r,d,3,target,g.Key.Network+"/"+g.Key.Mask,Empty with{Network=g.Key.Network,Mask=g.Key.Mask,Metric=cost,OriginArea=x.Area},wanted);}
                }
                if(TopologyOspfAreaPolicy.Kind(d,target)!="")continue;
                var externalOrigins=Db(r,d.Id).Items.Values.Where(x=>x.Type==5&&Live(x,r)).Select(x=>x.Origin).ToHashSet();
                foreach(var g in AsbrPaths(t,r,d).Where(x=>externalOrigins.Contains(x.Asbr)&&x.Area!=target&&(target!=0||x.Path.Area!=0)).GroupBy(x=>x.Asbr))
                {var p=g.MinBy(x=>x.Path.Cost);Originate(t,r,d,4,target,p.Asbr,Empty with{Asbr=p.Asbr,Metric=p.Path.Cost,OriginArea=p.Area},wanted);}
            }
        }
    }
    private static Dictionary<string,TopologyOspfRouting.ExternalRoute[]> LocalExternals(NetworkTopologyData t)=>t.Devices.Where(d=>Active(d)&&(d.Cli.OspfRedistributeBgp||d.Cli.RoutingFeatures.OspfEigrpImport.Source>0||d.Cli.RoutingFeatures.OspfIsisImport!=null||d.Cli.RoutingFeatures.OspfRipImport!=null||d.Cli.RoutingFeatures.OspfDefaultOriginate||d.Cli.RoutingFeatures.OspfNssaDefaults.Count>0)).ToDictionary(d=>d.Id,d=>TopologyOspfRouting.External(d,t,database:true).Where(x=>x.AsbrId==TopologyOspfRouting.RouterId(d)&&x.InternalCost==0&&x.Translator=="").ToArray());
    private static void Externals(NetworkTopologyData t,Runtime r,HashSet<string> wanted,Dictionary<string,TopologyOspfRouting.ExternalRoute[]> origins)
    {
        // Existing redistribution eligibility/policy is reused only at an origin.
        // Received routes are installed from this router's database, never this scan.
        foreach(var d in t.Devices.Where(Active))
        foreach(var x in origins.GetValueOrDefault(d.Id,Array.Empty<TopologyOspfRouting.ExternalRoute>()))
            Originate(t,r,d,x.LsaType,x.LsaType==7?x.Area:-1,x.Network+"/"+x.Mask,Empty with{Network=x.Network,Mask=x.Mask,Metric=x.Metric,MetricType=x.Type,Tag=x.Tag,Asbr=d.Id,Forward=x.ForwardAddress,History=x.RedistributionPath.ToArray(),Bgp=x.BgpRedistributed},wanted);
    }
    private static void Translations(NetworkTopologyData t,Runtime r,HashSet<string> wanted)
    {
        foreach(var d in t.Devices.Where(Active))
        {
            var areas=Areas(d,t);if(!areas.Contains(0)||areas.Count<2)continue;
            foreach(var x in Db(r,d.Id).Items.Values.Where(x=>x.Type==7&&Live(x,r)&&TopologyOspfAreaPolicy.IsNssa(d,x.Area)).ToArray())
            {
                var paths=Spf(t,r,d,x.Area).Where(p=>p.Router==x.Origin).ToArray();if(paths.Length==0)continue;
                var component=Spf(t,r,d,x.Area).Select(p=>p.Router).Append(d.Id).ToHashSet();
                var candidates=t.Devices.Where(c=>component.Contains(c.Id)&&Areas(c,t).Contains(0)&&TopologyOspfAreaPolicy.IsNssa(c,x.Area)).ToArray();
                var forced=candidates.Where(c=>c.Cli.RoutingFeatures.OspfExtensions.NssaAlways.Contains(x.Area)).ToArray();
                bool translate=forced.Length>0?forced.Any(c=>c.Id==d.Id):candidates.OrderByDescending(c=>TopologyStaticRouting.ParseIp(TopologyOspfRouting.RouterId(c),out uint rid)?rid:0).FirstOrDefault()?.Id==d.Id;
                if(!translate)continue;int internalCost=paths.Min(p=>p.Cost);
                Originate(t,r,d,5,-1,x.Identity, x.Payload with{Translator=TopologyOspfRouting.RouterId(d),Asbr=d.Id,Forward=d.Cli.RoutingFeatures.OspfExtensions.NssaSuppressFa.Contains(x.Area)?"0.0.0.0":x.Payload.Forward,Metric=x.Payload.Metric+(x.Payload.MetricType==1?internalCost:0),ExtraCost=internalCost},wanted);
            }
        }
    }
    internal static void ForceMaxSequence(NetworkTopologyData t,TopologyDevice d)
    {
        Poll(t);var r=States.GetOrCreateValue(t);r.Stamp="";
        foreach(var o in r.Origins.Values.Where(o=>o.Lsa.Origin==d.Id&&!o.Lsa.Flush))
        {var x=o.Lsa;o.Lsa=x with{Sequence=int.MaxValue,Checksum=Checksum(x.Type,x.Area,x.Origin,x.Identity,int.MaxValue,x.Payload),Flush=true};Db(r,d.Id).Items[x.Key]=o.Lsa;Event(t,d,"MaxSequence MaxAge flush "+x.Key);}
    }
    private static void Missing(Runtime r,HashSet<string> wanted,Func<Instance,bool> selected)
    {
        foreach(var o in r.Origins.Values.Where(o=>selected(o.Lsa)&&!wanted.Contains(o.Lsa.Key)&&!o.Lsa.Flush))
        {o.Lsa=o.Lsa with{Flush=true};o.Missing=true;Db(r,o.Lsa.Origin).Items[o.Lsa.Key]=o.Lsa;}
    }
    private static void RetireReceivedFlushes(NetworkTopologyData t,Runtime r)
    {
        // Reset/DR changes can leave a received instance with no current local
        // origin. Retire flushed copies only; partitioned live copies age locally.
        foreach(var pair in r.Routers)
        foreach(var x in pair.Value.Items.Values.Where(x=>x.Flush).ToArray())
        {
            if(r.Origins.TryGetValue(x.Key,out var origin)&&origin.Lsa.Flush)continue;
            if(r.Sessions.Values.Any(s=>s.Queue.ContainsKey(x.Key)||Scope(x,s)&&(!s.Described||s.Queue.Count>0)))continue;
            pair.Value.Items.Remove(x.Key);
            var d=t.Devices.FirstOrDefault(d=>d.Id==pair.Key);
            if(d!=null)Event(t,d,$"MaxAge retired Type {x.Type} area {x.Area} {x.Identity}; no pending retransmissions");
        }
    }
    internal static void Poll(NetworkTopologyData t)
    {
        var r=States.GetOrCreateValue(t);if(r.Busy||Building||TopologyIgpRedistribution.QueryInProgress)return;
        // A nested query from IS-IS origination must not stamp OSPF origins
        // using the IS-IS database before the current flood has committed.
        if(TopologyIsisRouting.PacketTickInProgress(t)&&t.Devices.Any(d=>d.Cli.OspfEnabled&&d.Cli.RoutingFeatures.OspfIsisImport!=null))return;
        r.Busy=true;bool previous=Building;Building=true;
        try
        {
            string configStamp=JsonSerializer.Serialize(new{Devices=t.Devices.Select(d=>new{d.Id,d.PoweredOn,d.Cli.OspfEnabled,d.Cli.IsBooting,d.Cli.OspfRouterId,d.Cli.OspfProcessId,d.Cli.OspfNetworks,d.Cli.OspfReferenceBandwidthMbps,d.Cli.Running,d.Cli.RoutingFeatures,d.Cli.StaticRoutes,d.Cli.EigrpEnabled,d.Cli.EigrpAs,d.Cli.EigrpNetworks,d.Cli.EigrpPassiveInterfaces,d.Cli.EigrpRedistributeBgp,d.Cli.EigrpRedistributeBgpAs,d.Cli.EigrpBgpBandwidth,d.Cli.EigrpBgpDelay,d.Cli.BgpEnabled,d.Cli.BgpAs,d.Cli.BgpPeers,d.Cli.BgpNetworks,d.Cli.BgpRedistributeOspfProcess,d.Cli.BgpOspfPolicy,d.Cli.BgpRedistributeEigrpAs,d.Cli.BgpRedistributeConnected,d.Cli.BgpRedistributeStatic,d.Cli.RouteMaps,d.Cli.PrefixLists,d.Cli.OspfRedistributeBgp,d.Cli.OspfRedistributeBgpAs,d.Cli.OspfBgpRouteMap,d.Cli.OspfExternalMetric,d.Cli.OspfExternalType,Stage=d.Cli.OspfRuntime.FormationStage}),t.Links});
            if(r.Stamp!=""&&r.ConfigStamp==configStamp&&r.Now()<r.Next)return;
            r.ConfigStamp=configStamp;
            var origins=LocalExternals(t);
            string stamp=configStamp+JsonSerializer.Serialize(origins.OrderBy(p=>p.Key).SelectMany(p=>p.Value.Select(x=>new{Origin=p.Key,x.Network,x.Mask,x.Metric,x.Type,x.Tag,x.LsaType,x.Area,x.ForwardAddress,x.BgpRedistributed,x.RedistributionPath})));
            if(r.Stamp==stamp&&r.Now()<r.Next)return;
            r.Stamp=stamp;r.Next=r.Now()+0.25;
            using var discovery = TopologyOspfBroadcast.BeginDiscoveryPassIfNeeded(t);
            Sessions(t,r);var wanted=new HashSet<string>();Routers(t,r,wanted);
            // Local origin policies may depend on BGP or EIGRP; recursion reads the
            // preceding committed database/legacy origin eligibility, not half-built SPF.
            Externals(t,r,wanted,origins);
            Missing(r,wanted,x=>x.Type is 1 or 2||x.Type==5&&x.Payload.Translator==""||x.Type==7);
            for(int round=0;round<Math.Max(2,t.Devices.Count*2);round++)
            {
                bool changed=Flood(t,r);
                foreach(var x in r.Origins.Values.Where(o=>o.Lsa.Type is 3 or 4||o.Lsa.Type==5&&o.Lsa.Payload.Translator!="").Select(o=>o.Lsa.Key).ToArray())wanted.Remove(x);
                Translations(t,r,wanted);Summaries(t,r,wanted);
                Missing(r,wanted,x=>x.Type is 3 or 4||x.Type==5&&x.Payload.Translator!="");
                if(!changed&&round>1)break;
            }
            foreach(var pair in r.Origins.ToArray())
                if(!wanted.Contains(pair.Key)&&!pair.Value.Lsa.Flush)
                {pair.Value.Lsa=pair.Value.Lsa with{Flush=true};pair.Value.Missing=true;Db(r,pair.Value.Lsa.Origin).Items[pair.Key]=pair.Value.Lsa;}
            Flood(t,r);
            foreach(var origin in r.Origins.ToArray())
                if(origin.Value.Lsa.Flush&&!r.Sessions.Values.Any(s=>s.Queue.ContainsKey(origin.Key)))
                {
                    r.Next=0;foreach(var db in r.Routers.Values)
                        if(db.Items.TryGetValue(origin.Key,out var flushed)&&flushed.Flush&&flushed.Sequence==origin.Value.Lsa.Sequence)db.Items.Remove(origin.Key);
                    if(origin.Value.Missing)r.Origins.Remove(origin.Key);
                    else {origin.Value.Lsa=origin.Value.Lsa with{Sequence=unchecked((int)0x80000000),Flush=false};} // next origination begins at InitialSequence
                }
            RetireReceivedFlushes(t,r);
            foreach(var pair in r.Routers)
            foreach(var x in pair.Value.Items.Values.Where(x=>!x.Flush&&r.Now()-x.Born>=r.MaxAge).ToArray())
            {
                var expired=x with{Flush=true};pair.Value.Items[x.Key]=expired;
                // Explicitly flood a locally aged instance even when the peer's
                // copy has also reached MaxAge: it still requires an LSAck.
                foreach(var session in r.Sessions.Values.Where(s=>s.Local.Id==pair.Key&&Scope(expired,s)))
                    if(!session.Queue.TryGetValue(x.Key,out var pending)||Compare(expired,pending.Lsa,r.Now(),r.MaxAge)>0)
                        session.Queue[x.Key]=new(){Lsa=expired,Sent=double.NegativeInfinity};
                var d=t.Devices.FirstOrDefault(d=>d.Id==pair.Key);if(d!=null)Event(t,d,"MaxAge expired "+x.Key+"; excluded from SPF");
            }
        }
        finally{Building=previous;r.Busy=false;}
    }
    internal static Instance[] WireSnapshot(NetworkTopologyData t,TopologyDevice d,int area)
    {
        if(Building)return Array.Empty<Instance>();
        Poll(t);var r=States.GetOrCreateValue(t);
        return Db(r,d.Id).Items.Values.Where(x=>x.Area==area&&x.Type is 1 or 2&&Live(x,r)).ToArray();
    }
    internal static IEnumerable<TopologyOspfRouting.LearnedRoute> Learned(TopologyDevice d,NetworkTopologyData t)
    {
        Poll(t);var r=States.GetOrCreateValue(t);
        foreach(var g in Intra(t,r,d).GroupBy(x=>(x.Prefix.Network,x.Prefix.Mask)))
        foreach(var x in g.Where(x=>x.Prefix.Cost==g.Min(y=>y.Prefix.Cost)).DistinctBy(x=>(x.Path.Hop,x.Path.Port)).Take(4))
            yield return new(){Network=x.Prefix.Network,Mask=x.Prefix.Mask,Cost=x.Prefix.Cost,NextHop=x.Path.Hop,Port=x.Path.Port};
    }
    internal static IEnumerable<TopologyOspfInterArea.Route> InterArea(TopologyDevice d,NetworkTopologyData t)
    {
        Poll(t);var r=States.GetOrCreateValue(t);var own=Intra(t,r,d,true).Where(x=>x.Path.Router==d.Id).Select(x=>(x.Prefix.Network,x.Prefix.Mask)).ToHashSet();
        foreach(var g in Via(t,r,d,3).Where(x=>!own.Contains((x.Lsa.Payload.Network,x.Lsa.Payload.Mask))).GroupBy(x=>(x.Lsa.Payload.Network,x.Lsa.Payload.Mask)))
        {int best=g.Min(x=>x.Path.Cost+x.Lsa.Payload.Metric);foreach(var x in g.Where(x=>x.Path.Cost+x.Lsa.Payload.Metric==best).DistinctBy(x=>(x.Path.Hop,x.Path.Port)).Take(4))yield return new(){Network=g.Key.Network,Mask=g.Key.Mask,Cost=best,NextHop=x.Path.Hop,Port=x.Path.Port};}
    }
    internal static IEnumerable<TopologyOspfRouting.ExternalRoute> External(TopologyDevice d,NetworkTopologyData t,bool database=false)
    {
        Poll(t);var r=States.GetOrCreateValue(t);var paths=AsbrPaths(t,r,d).ToList();var candidates=new List<TopologyOspfRouting.ExternalRoute>();
        var externals=Db(r,d.Id).Items.Values.Where(x=>x.Type is 5 or 7&&Live(x,r)).ToArray();
        // Include the local RIP export when comparing exits. If the local exit
        // wins, keep the RIP route instead of installing a peer's OSPF copy.
        var localRipExits=database?null:externals
            .Where(x=>x.Origin==d.Id&&x.Payload.History?.Contains(TopologyIgpRedistribution.RipOrigin)==true)
            .GroupBy(x=>(x.Payload.Network,x.Payload.Mask))
            .ToDictionary(g=>g.Key,g=>g.Min(x=>(Type:x.Payload.MetricType,Metric:x.Payload.Metric)));
        foreach(var x in externals)
        {
            if(!database&&TopologyIgpRedistribution.ReturnedEigrpExternal(d,t,x.Payload.History??Array.Empty<string>()))continue;
            if(x.Type==5&&!Areas(d,t).Any(a=>TopologyOspfAreaPolicy.Kind(d,a)==""))continue;
            IEnumerable<Path> reach=x.Origin==d.Id?(database?new[]{new Path(d.Id,x.Area,0,"",0)}:Array.Empty<Path>()):paths.Where(p=>p.Asbr==x.Payload.Asbr&&(x.Type!=7||p.Area==x.Area)).Select(p=>p.Path);
            foreach(var p in reach)
            {
                int metric=x.Payload.Metric+(x.Payload.MetricType==1?p.Cost:0);
                if(x.Payload.History?.Contains(TopologyIgpRedistribution.RipOrigin)==true&&
                    localRipExits?.TryGetValue((x.Payload.Network,x.Payload.Mask),out var local)==true&&
                    local.CompareTo((x.Payload.MetricType,metric))<=0)continue;
                candidates.Add(new(){Network=x.Payload.Network,Mask=x.Payload.Mask,NextHop=p.Hop,Port=p.Port,Metric=metric,Type=x.Payload.MetricType,Tag=x.Payload.Tag,AsbrId=TopologyOspfRouting.RouterId(t.Devices.First(z=>z.Id==x.Origin)),LsaType=x.Type,Area=x.Area,ForwardAddress=x.Payload.Forward,Translator=x.Payload.Translator,InternalCost=p.Cost+x.Payload.ExtraCost,RedistributionPath=x.Payload.History?.ToList()??new(),BgpRedistributed=x.Payload.Bgp});
            }
        }
        if(database){foreach(var x in candidates.DistinctBy(x=>(x.Network,x.Mask,x.AsbrId,x.LsaType,x.Area)))yield return x;yield break;}
        foreach(var g in candidates.GroupBy(x=>(x.Network,x.Mask)))
        {int type=g.Min(x=>x.Type),metric=g.Where(x=>x.Type==type).Min(x=>x.Metric);var equal=g.Where(x=>x.Type==type&&x.Metric==metric);int cost=equal.Min(x=>x.InternalCost);foreach(var x in equal.Where(x=>type!=2||x.InternalCost==cost).DistinctBy(x=>(x.NextHop,x.Port)).Take(4))yield return x;}
    }
    internal static IReadOnlyList<Instance> Snapshot(NetworkTopologyData t,TopologyDevice d)
    {Poll(t);return Db(States.GetOrCreateValue(t),d.Id).Items.Values.ToArray();}
    internal static bool Ready(NetworkTopologyData t,TopologyDevice d,string adjacencyKey)
    {
        if(Building)return true;Poll(t);var r=States.GetOrCreateValue(t);var parts=adjacencyKey.Split('|');
        if(parts.Length<7||!int.TryParse(parts[6],out int area))return false;
        return r.Sessions.TryGetValue(SessionKey(d,parts[1],t.Devices.First(x=>x.Id==parts[2]),parts[3],area),out var s)&&s.Described&&s.Queue.Count==0&&
            !r.Sessions.Values.Any(x=>x.Local.Id==s.Peer.Id&&x.Peer.Id==d.Id&&x.Port==s.Remote&&x.Remote==s.Port&&x.Area==s.Area&&(!x.Described||x.Queue.Count>0));
    }
    internal static string Show(NetworkTopologyData t,TopologyDevice d,bool pending=false)
    {
        Poll(t);var r=States.GetOrCreateValue(t);
        if(pending)return string.Join("\n",r.Sessions.Values.Where(s=>s.Local.Id==d.Id).SelectMany(s=>s.Queue.Values.Select(p=>$"peer {s.Peer.DisplayHostname} on {s.Port} area {s.Area}; {p.Lsa.Key}; sequence 0x{unchecked((uint)p.Lsa.Sequence):X8}; pending LSAck; retries {p.Retries}"))) is var q&&q!=""?q:"No pending per-neighbor LSAs.";
        return string.Join("\n",Db(r,d.Id).Items.Values.OrderBy(x=>x.Type).ThenBy(x=>x.Key).Select(x=>$"Type {x.Type} area {x.Area} origin {x.Origin} id {x.Identity}; sequence 0x{unchecked((uint)x.Sequence):X8}; checksum 0x{x.Checksum:X4}; age {(int)Math.Min(r.MaxAge,Math.Max(0,r.Now()-x.Born))}; {(Live(x,r)?"SPF eligible":"MaxAge excluded")}")) is var text&&text!=""?text:"No core LSDB entries.";
    }
}


