using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.Runtime.CompilerServices;

namespace CertExamStudio_V2._0
{
    // Logical RIPv2 distance-vector updates. No UDP packets or live RIP interoperability.
    public static class TopologyRipRouting
    {
        public sealed class LearnedRoute
        {
            public uint Network,Mask,NextHop;
            public int Distance;
            internal string Origin="";
            internal bool FromIsis => Origin=="IS-IS";
            public string Port="";
        }
        private sealed class Entry
        {
            internal uint Network,Mask,NextHop;
            internal string Port="",Peer="";
            internal int Metric,PreviousMetric;
            internal bool Local;
            internal string Origin="";
            internal double Heard,InvalidAt;
            internal Entry Copy()=>(Entry)MemberwiseClone();
        }
        private sealed class Node
        {
            internal Dictionary<(uint,uint),Entry> Routes=new();
            internal readonly Dictionary<(uint Network, uint Mask, string Peer, string Port), Entry> Candidates = new();
            internal double Periodic=double.NegativeInfinity,TriggerAllowed=double.NegativeInfinity;
            internal string Configuration="";
            internal int Update;
            internal bool TriggerNoted;
            internal bool Dirty;
        }
        private sealed class Runtime
        {
            internal readonly Dictionary<string,Node> Nodes=new();
            internal readonly Dictionary<string,bool> Authentication=new();
            internal readonly HashSet<string> Suppressed=new();
            internal HashSet<string> Edges=new();
            internal readonly Dictionary<string,Dictionary<(uint,uint),(int Metric,string Origin)>> Wire=new();
            internal readonly Dictionary<string,int?> SendKeys=new();
            internal Func<double> Random=()=>System.Random.Shared.NextDouble();
            internal Func<double> Now=()=>Stopwatch.GetTimestamp()/(double)Stopwatch.Frequency;
            internal bool Polling;
            internal NetworkTopologyData? Parent;
            internal string Vrf = "";
        }
        private static readonly ConditionalWeakTable<NetworkTopologyData,Runtime> States=new();
        private sealed record Edge(TopologyDevice Receiver,string Local,TopologyDevice Sender,string Remote,uint Hop);
        internal static void SetClock(NetworkTopologyData t,Func<double> now,Func<double>? random=null)
        {States.Remove(t);var r=States.GetOrCreateValue(t);r.Now=now;if(random!=null)r.Random=random;}
        internal static void Reset(NetworkTopologyData t,TopologyDevice d) {if(States.TryGetValue(t,out var r))r.Nodes.Remove(d.Id);}
        internal static void Suppress(NetworkTopologyData t,TopologyDevice sender,bool enabled)
        {var r=States.GetOrCreateValue(t);if(enabled)r.Suppressed.Add(sender.Id);else{r.Suppressed.Remove(sender.Id);if(r.Nodes.TryGetValue(sender.Id,out var n))n.Dirty=true;}}
        internal static bool HasNetwork(TopologyDevice d,string address)
        {
            if(!d.Cli.RipEnabled||d.Cli.RipVersion!=2||!TopologyStaticRouting.ParseIp(address,out uint ip))return false;
            return d.Cli.RipNetworks.Any(n=>TopologyStaticRouting.ParseIp(n,out uint net)&&
                (ip & ClassMask(net))==(net & ClassMask(net)));
        }
        private static uint ClassMask(uint n)=>(n>>24)<128?0xff000000u:(n>>24)<192?0xffff0000u:0xffffff00u;
        private static bool Up(TopologyDevice d,string port,NetworkTopologyData t)=>d.PoweredOn&&!d.Cli.IsBooting&&
            d.Cli.Running.TryGetValue(port,out var c)&&c.Vrf.Length==0&&c.AdminUp&&
            (port.StartsWith("Loopback",StringComparison.OrdinalIgnoreCase)||TopologyLinkRuntime.IsOperational(t,d,port));
        private static string Prefix(Entry e)=>TopologyStaticRouting.Format(e.Network)+"/"+System.Numerics.BitOperations.PopCount(e.Mask);
        private static void Event(NetworkTopologyData topology, TopologyDevice device, string detail, bool routeChange = false)
        {
            var runtime = States.GetOrCreateValue(topology);
            if (runtime.Parent is not { } parent)
            {
                ProtocolEventJournal.Record(topology, device, "RIP", detail);
                return;
            }
            var original = parent.Devices.FirstOrDefault(item => item.Id == device.Id);
            if (original == null) return;
            string scoped = $"VRF {runtime.Vrf}: {detail}";
            ProtocolEventJournal.Record(parent, original, "RIP", scoped);
            if (!routeChange) return;

            var state = VrfStates.GetOrCreateValue(parent);
            string stamp = DateTime.Now.ToString("MMM d HH:mm:ss.fff", System.Globalization.CultureInfo.InvariantCulture);
            string message = $"*{stamp}: %RIP-5-ROUTECHANGE: {scoped} (simulated)";
            state.Logs.Enqueue((++state.Sequence, original.Id, message));
            if (state.Logs.Count > 2000) state.Logs.Dequeue();
            TopologySyslog.Emit(parent, original, message);
        }
        private static KeyValuePair<int,string>? SendingKey(TopologyDevice d,TopologyRipInterface settings)=>
            d.Cli.RoutingFeatures.Authentication.KeyChains.GetValueOrDefault(settings.Chain,new())
                .Where(k=>k.Key>=0&&k.Key<=255&&k.Value.Length>0&&TopologyKeyLifetimes.Active(d,settings.Chain,k.Key,true))
                .OrderBy(k=>k.Key).Select(k=>(KeyValuePair<int,string>?)k).FirstOrDefault();
        private static bool AuthenticationAccepts(TopologyDevice sender,string port,TopologyDevice receiver,string remote,out int? keyId)
        {
            var send=sender.Cli.RoutingFeatures.Rip.Interfaces.GetValueOrDefault(port)??new();
            var accept=receiver.Cli.RoutingFeatures.Rip.Interfaces.GetValueOrDefault(remote)??new();
            bool sa=send.Chain.Length>0||send.Mode=="md5",ra=accept.Chain.Length>0||accept.Mode=="md5";
            keyId=null;if(!sa&&!ra)return true;
            if(sa!=ra||send.Mode!=accept.Mode)return false;
            var key=SendingKey(sender,send);if(key==null)return false;keyId=key.Value.Key;
            return receiver.Cli.RoutingFeatures.Authentication.KeyChains.GetValueOrDefault(accept.Chain,new()).GetValueOrDefault(key.Value.Key)==key.Value.Value&&
                TopologyKeyLifetimes.Active(receiver,accept.Chain,key.Value.Key,false);
        }
        internal static bool AuthenticationMatches(TopologyDevice a,string ap,TopologyDevice b,string bp)=>
            AuthenticationAccepts(a,ap,b,bp,out _)&&AuthenticationAccepts(b,bp,a,ap,out _);
        private static string EdgeKey(Edge e)=>e.Receiver.Id+"|"+e.Local+"|"+e.Sender.Id+"|"+e.Remote;
        private static double Random(Runtime r)=>Math.Clamp(r.Random(),0,1);
        private static double Period(Runtime r,int update)=>Math.Max(.1,update+(Random(r)*2-1)*Math.Min(5,update/6.0));
        private static bool BfdFailed(NetworkTopologyData topology, TopologyDevice receiver, string local,
            TopologyDevice sender, string remote) =>
            receiver.Cli.RoutingFeatures.Rip.BfdAllInterfaces &&
            TopologyBfd.Failed(topology, receiver, local, sender, remote);

        private static bool BfdFailed(NetworkTopologyData topology, TopologyDevice receiver, Entry route) =>
            receiver.Cli.RoutingFeatures.Rip.BfdAllInterfaces &&
            TopologyOspfBroadcast.Layer2Peers(receiver, route.Port, topology).Any(peer =>
                peer.Device.Id == route.Peer && BfdFailed(topology, receiver, route.Port, peer.Device, peer.Port));

        private static List<Edge> Edges(NetworkTopologyData t,Runtime r)
        {
            var result=new List<Edge>();
            foreach(var d in t.Devices.Where(d=>d.PoweredOn&&d.Cli.RipEnabled&&!d.Cli.IsBooting))
            foreach(var port in d.Cli.Running.Keys.Where(p=>!p.StartsWith("Loopback",StringComparison.OrdinalIgnoreCase)))
            {
                if(!Up(d,port,t)||!HasNetwork(d,d.Cli.Running[port].Address))continue;
                foreach(var endpoint in TopologyOspfBroadcast.Layer2Peers(d,port,t))
                {
                    var peer=endpoint.Device;string remote=endpoint.Port;
                    if(!Up(peer,remote,t)||!HasNetwork(peer,peer.Cli.Running[remote].Address)||peer.Cli.RoutingFeatures.Rip.Passive.Contains(remote))continue;
                    var a=d.Cli.Running[port];var b=peer.Cli.Running[remote];
                    if(!TopologyStaticRouting.ParseIp(a.Address,out uint ip)||!TopologyStaticRouting.ParseIp(b.Address,out uint hop)||
                        !TopologyStaticRouting.ParseMask(a.Mask,out uint mask)||a.Mask!=b.Mask||(ip&mask)!=(hop&mask)||ip==hop)continue;
                    bool auth=AuthenticationAccepts(peer,remote,d,port,out int? keyId);string key=d.Id+"|"+port+"|"+peer.Id+"|"+remote;
                    if(!r.Authentication.TryGetValue(key,out bool old)||old!=auth||r.SendKeys.GetValueOrDefault(key)!=keyId)
                    {
                        if(!auth||r.Authentication.ContainsKey(key)||keyId!=null)Event(t,d,"authentication "+(auth?"accepted":"rejected")+" from "+b.Address+" on "+port+" (logical key eligibility; send key "+(keyId?.ToString()??"none")+")");
                        r.Authentication[key]=auth;r.SendKeys[key]=keyId;
                    }
                    if(!auth||BfdFailed(t,d,port,peer,remote)||r.Suppressed.Contains(peer.Id)||!TopologyAccessLists.Permit(d,port,true,new(hop,0xe0000009,"udp",520,520)))continue;
                    result.Add(new(d,port,peer,remote,hop));
                }
            }
            return result;
        }
        private static void Invalidate(NetworkTopologyData t,TopologyDevice d,Node n,Entry e,double now,string reason)
        {
            if(e.Metric>=16)return;bool learned=!e.Local;e.PreviousMetric=e.Metric;e.Metric=16;e.InvalidAt=now;e.Local=false;n.Dirty=true;
            Event(t,d,"route invalid "+Prefix(e)+" metric 16; "+reason+"; holddown started", routeChange: learned);
        }
        private static Entry[] EqualPaths(Node node, Entry primary, int limit)
        {
            if (primary.Local || primary.Metric >= 16 || limit <= 1) return new[] { primary };
            return node.Candidates.Values.Where(path => path.Network == primary.Network &&
                    path.Mask == primary.Mask && path.Metric == primary.Metric)
                .Append(primary).OrderBy(path => path.NextHop).ThenBy(path => path.Port, StringComparer.Ordinal)
                .DistinctBy(path => (path.NextHop, path.Port)).Take(limit).ToArray();
        }

        private static Entry? BestCandidate(Node node, Entry current) =>
            node.Candidates.Values.Where(path => path.Network == current.Network && path.Mask == current.Mask)
                .OrderBy(path => path.Metric).ThenBy(path => path.NextHop)
                .ThenBy(path => path.Port, StringComparer.Ordinal).FirstOrDefault();

        private static void Withdraw(NetworkTopologyData topology, TopologyDevice device, Node node,
            Entry primary, double now, string reason)
        {
            if (BestCandidate(node, primary) is { } alternate && alternate.Metric <= primary.Metric)
            {
                node.Routes[(primary.Network, primary.Mask)] = alternate.Copy();
                node.Dirty = true;
                Event(topology, device, "route changed " + Prefix(primary) + " via " +
                    TopologyStaticRouting.Format(alternate.NextHop) + "; " + reason, routeChange: true);
                return;
            }
            Invalidate(topology, device, node, primary, now, reason);
        }

        private sealed record Wire(uint Network,uint Mask,int Metric,bool Reverse=false,bool Summary=false,string Origin="");
        private static Dictionary<(uint,uint),Wire> Advertisements(NetworkTopologyData t,Edge edge,Entry[][] entries,out HashSet<(uint,uint)> suppressed)
        {
            var settings=edge.Sender.Cli.RoutingFeatures.Rip.Interfaces.GetValueOrDefault(edge.Remote)??new();
            TopologyStaticRouting.ParseIp(edge.Sender.Cli.Running[edge.Remote].Address,out uint local);
            var result=new List<Wire>();suppressed=new();
            string outbound=" on "+edge.Remote+" -> "+edge.Receiver.DisplayHostname+"/"+edge.Local;
            foreach(var paths in entries)
            {
                var sent = paths[0];
                if (settings.SplitHorizon)
                    sent = paths.FirstOrDefault(path => !path.Local && path.Port == edge.Remote) ?? sent;
                uint network=sent.Network,mask=sent.Mask,natural=ClassMask(network);
                bool summary=edge.Sender.Cli.RipAutoSummary&&mask>natural&&(local&natural)!=(network&natural);
                if(summary){network&=natural;mask=natural;}
                bool reverse=!sent.Local&&sent.Port==edge.Remote&&settings.SplitHorizon&&settings.PoisonReverse;
                if(!sent.Local&&sent.Port==edge.Remote&&settings.SplitHorizon&&!reverse)
                {
                    suppressed.Add((network,mask));
                    Event(t,edge.Sender,"prefix suppressed "+Prefix(sent)+outbound+"; split horizon: learned through "+sent.Port+"; stored metric "+sent.Metric);
                    continue;
                }
                result.Add(new(network,mask,reverse?16:Math.Min(16,sent.Metric+(sent.Local&&sent.Origin.Length>0?0:1)),reverse,summary,sent.Origin));
            }
            return result.GroupBy(x=>(x.Network,x.Mask)).ToDictionary(g=>g.Key,g=>g.OrderBy(x=>x.Metric).ThenBy(x=>x.Reverse).First());
        }
        private static void Deliver(NetworkTopologyData t,Edge edge,Node n,Wire sent,double now)
        {
            var key=(sent.Network,sent.Mask);n.Routes.TryGetValue(key,out var old);
            if(old?.Local==true)return;
            bool same=old!=null&&old.Peer==edge.Sender.Id&&old.Port==edge.Local;
            var candidateKey = (sent.Network, sent.Mask, edge.Sender.Id, edge.Local);
            if (sent.Metric == 16)
            {
                if (n.Candidates.Remove(candidateKey)) n.Dirty = true;
                if (same && old!.Metric < 16) Withdraw(t, edge.Receiver, n, old, now, "poison received");
                return;
            }
            if(old!=null&&old.Metric>=16&&now-old.InvalidAt<edge.Receiver.Cli.RoutingFeatures.Rip.Holddown&&!same&&sent.Metric>=old.PreviousMetric)return;
            var received = new Entry { Network = sent.Network, Mask = sent.Mask, NextHop = edge.Hop,
                Port = edge.Local, Peer = edge.Sender.Id, Metric = sent.Metric, Origin = sent.Origin, Heard = now };
            if (edge.Receiver.Cli.RoutingFeatures.Rip.MaximumPaths > 1)
            {
                if (!n.Candidates.TryGetValue(candidateKey, out var previous) ||
                    previous.Metric != received.Metric || previous.NextHop != received.NextHop)
                    n.Dirty = true;
                n.Candidates[candidateKey] = received;
                if (same && BestCandidate(n, received) is { } best && best.Metric < received.Metric)
                    received = best;
            }
            if(old==null||old.Metric>=16||same||sent.Metric<old.Metric)
            {
                bool changed = old == null || old.Metric != received.Metric || old.NextHop != received.NextHop ||
                    old.Port != received.Port || old.Origin != received.Origin;
                n.Routes[key] = received.Copy();
                if (changed)
                {
                    n.Dirty = true;
                    Event(t, edge.Receiver, "route " + (old == null ? "installed " : old.Metric >= 16 ? "recovered " : "changed ") +
                        Prefix(received) + " via " + TopologyStaticRouting.Format(received.NextHop) +
                        " metric " + received.Metric, routeChange: true);
                }
            }
        }
        internal static void Poll(NetworkTopologyData t)
        {
            var r=States.GetOrCreateValue(t);if(r.Polling)return;r.Polling=true;
            try
            {
                double now=r.Now();
                foreach(var id in r.Nodes.Keys.Where(id=>!t.Devices.Any(d=>d.Id==id)).ToArray())r.Nodes.Remove(id);
                Dictionary<string,Dictionary<string,BgpRoutingR82.Route>>? bgpTables=null;
                foreach(var d in t.Devices)
                {
                    if(!r.Nodes.TryGetValue(d.Id,out var n))r.Nodes[d.Id]=n=new();
                    if(!d.PoweredOn||!d.Cli.RipEnabled||d.Cli.IsBooting){n.Routes.Clear();n.Candidates.Clear();n.Periodic=n.TriggerAllowed=double.NegativeInfinity;n.Dirty=false;n.Configuration="";continue;}
                    var config=d.Cli.RoutingFeatures.Rip;
                    string stamp=System.Text.Json.JsonSerializer.Serialize(new{d.Cli.RipAutoSummary,config.Update,config.MaximumPaths,config.Passive,config.Interfaces});
                    if(n.Configuration!=stamp){if(n.Configuration!="")n.Dirty=true;n.Configuration=stamp;}
                    if(n.Update!=config.Update){n.Update=config.Update;if(!double.IsNegativeInfinity(n.Periodic))n.Periodic=now+Period(r,n.Update);}
                    var own=new Dictionary<(uint,uint),(string Port,int Metric,string Origin)>();
                    foreach(var p in d.Cli.Running)
                        if(Up(d,p.Key,t)&&HasNetwork(d,p.Value.Address)&&TopologyStaticRouting.ParseIp(p.Value.Address,out uint ip)&&TopologyStaticRouting.ParseMask(p.Value.Mask,out uint mask))own.TryAdd((ip&mask,mask),(p.Key,0,""));
                    if (d.Cli.RipVersion == 2 && config.IsisImport is { } import)
                        foreach (var route in TopologyIsisRouting.NativeRedistributionSources(d,t,import.IsisTag,includeRip:false))
                        {
                            var decision = TopologyRedistribution.Evaluate(d.Cli,import.RouteMap,route.Network,System.Numerics.BitOperations.PopCount(route.Mask));
                            int metric = decision.Metric ?? import.Metric;
                            if (decision.Permit && metric is >= 1 and <= 15)
                                own.TryAdd((route.Network,route.Mask),(route.Port,metric,"IS-IS"));
                        }
                    if (d.Cli.RipVersion == 2 && config.OspfImport is { } ospf &&
                        d.Cli.OspfEnabled && d.Cli.OspfProcessId == ospf.Source)
                        foreach (var route in TopologyIgpRedistribution.Sources(d,t,ospf:true,nativeOspfOnly:true))
                        {
                            var decision = TopologyRedistribution.Evaluate(d.Cli,ospf.RouteMap,route.Network,System.Numerics.BitOperations.PopCount(route.Mask));
                            int metric = decision.Metric ?? ospf.Metric;
                            if (decision.Permit && metric is >= 1 and <= 15)
                                own.TryAdd((route.Network,route.Mask),("",metric,"OSPF"));
                        }
                    if (d.Cli.RipVersion == 2 && config.EigrpImport is { } eigrp &&
                        d.Cli.EigrpEnabled && d.Cli.EigrpAs == eigrp.Source)
                        foreach (var route in TopologyIgpRedistribution.Sources(d,t,ospf:false,nativeEigrpOnly:true))
                        {
                            var decision = TopologyRedistribution.Evaluate(d.Cli,eigrp.RouteMap,route.Network,System.Numerics.BitOperations.PopCount(route.Mask));
                            int metric = decision.Metric ?? eigrp.Metric;
                            if (decision.Permit && metric is >= 1 and <= 15)
                                own.TryAdd((route.Network,route.Mask),("",metric,"EIGRP"));
                        }
                    if (d.Cli.RipVersion == 2 && config.BgpImport is { } bgp &&
                        d.Cli.BgpEnabled && d.Cli.BgpAs == bgp.Source)
                    {
                        // Nested BGP export reads the current RIP table while Poll is active.
                        bgpTables ??= BgpRoutingR82.Tables(t);
                        if (bgpTables.TryGetValue(d.Id,out var best))
                            foreach (var route in best.Values)
                            {
                                if (route.Local || route.Ibgp || !route.NextHopReachable ||
                                    route.RedistributionPath.Contains(TopologyIgpRedistribution.RipOrigin))continue;
                                var prefix=route.Prefix.Split('/');
                                if (!TopologyStaticRouting.ParseIp(prefix[0],out uint network) ||
                                    !int.TryParse(prefix[1],out int length) || length is < 1 or > 32)continue;
                                uint mask=uint.MaxValue << (32-length);
                                if (TopologyRedistribution.ConnectedOrStaticWins(d,t,network,mask,20))continue;
                                var decision=TopologyRedistribution.Evaluate(d.Cli,bgp.RouteMap,network,length);
                                int metric=decision.Metric ?? bgp.Metric;
                                if (decision.Permit && metric is >= 1 and <= 15)
                                    own.TryAdd((network,mask),("",metric,"BGP"));
                            }
                    }
                    if (config.MaximumPaths <= 1) n.Candidates.Clear();
                    foreach (var path in n.Candidates.ToArray())
                        if (own.ContainsKey((path.Key.Network, path.Key.Mask)) ||
                            !Up(d, path.Value.Port, t) || BfdFailed(t, d, path.Value) || now - path.Value.Heard >= config.Invalid)
                        { n.Candidates.Remove(path.Key); n.Dirty = true; }
                    foreach(var e in n.Routes.Values.ToArray())
                    {
                        if(e.Local&&!own.ContainsKey((e.Network,e.Mask))) {e.Heard=now;Invalidate(t,d,n,e,now,"local source withdrawn");}
                        else if (!e.Local && e.Metric < 16 && BfdFailed(t, d, e))
                            Withdraw(t, d, n, e, now, "BFD detection expired");
                        else if(!e.Local&&e.Metric<16&&(!Up(d,e.Port,t)||now-e.Heard>=config.Invalid))
                            Withdraw(t,d,n,e,now,!Up(d,e.Port,t)?"outgoing interface down":"invalid timer expired");
                        if(e.Metric>=16&&now-e.Heard>=config.Flush)
                        {n.Routes.Remove((e.Network,e.Mask));n.Dirty=true;Event(t,d,"route flushed "+Prefix(e)+"; flush timer expired");}
                    }
                    foreach(var p in own)
                        if(!n.Routes.TryGetValue(p.Key,out var e)||!e.Local||e.Port!=p.Value.Port||e.Metric!=p.Value.Metric||e.Origin!=p.Value.Origin)
                        {n.Routes[p.Key]=new(){Network=p.Key.Item1,Mask=p.Key.Item2,Port=p.Value.Port,Metric=p.Value.Metric,Origin=p.Value.Origin,Local=true,Heard=now};n.Dirty=true;}
                }
                var edges=Edges(t,r);var edgeKeys=edges.Select(EdgeKey).ToHashSet();
                foreach(var edge in edges.Where(e=>!r.Edges.Contains(EdgeKey(e)))){r.Nodes[edge.Sender.Id].Dirty=true;r.Wire.Remove(EdgeKey(edge));}
                foreach(var key in r.Wire.Keys.Except(edgeKeys).ToArray())r.Wire.Remove(key);
                r.Edges=edgeKeys;
                for(int round=0;round<Math.Max(2,t.Devices.Count*2);round++)
                {
                    var senders=t.Devices.Where(d=>d.PoweredOn&&d.Cli.RipEnabled&&!d.Cli.IsBooting&&!r.Suppressed.Contains(d.Id)&&
                        (now>=r.Nodes[d.Id].Periodic||r.Nodes[d.Id].Dirty&&now>=r.Nodes[d.Id].TriggerAllowed)).ToArray();
                    if(senders.Length==0)break;
                    var snapshots=senders.ToDictionary(d=>d.Id,d=>r.Nodes[d.Id].Routes.Values.Select(e =>
                        EqualPaths(r.Nodes[d.Id], e, d.Cli.RoutingFeatures.Rip.MaximumPaths)
                            .Select(path => path.Copy()).ToArray()).ToArray());
                    // Clear before delivery so changes received during this batch remain pending.
                    foreach(var sender in senders){r.Nodes[sender.Id].Dirty=false;r.Nodes[sender.Id].TriggerNoted=false;}
                    foreach(var d in senders)
                    {
                        var n=r.Nodes[d.Id];bool full=now>=n.Periodic;
                        if(full)n.Periodic=now+Period(r,d.Cli.RoutingFeatures.Rip.Update);
                        bool emitted=full;
                        foreach(var edge in edges.Where(e=>e.Sender.Id==d.Id))
                        {
                            string key=EdgeKey(edge),outbound=" on "+edge.Remote+" -> "+edge.Receiver.DisplayHostname+"/"+edge.Local;
                            var current=Advertisements(t,edge,snapshots[d.Id],out var suppressed);
                            var previous=r.Wire.GetValueOrDefault(key,new());
                            var delta=current.Where(p=>full||!previous.TryGetValue(p.Key,out var metric)||metric!=(p.Value.Metric,p.Value.Origin)).Select(p=>p.Value).ToList();
                            // Policy/summary changes explicitly withdraw former wire prefixes.
                            foreach(var old in previous.Where(p=>p.Value.Metric<16&&!current.ContainsKey(p.Key)&&!suppressed.Contains(p.Key)))delta.Add(new(old.Key.Item1,old.Key.Item2,16));
                            r.Wire[key]=current.ToDictionary(p=>p.Key,p=>(p.Value.Metric,p.Value.Origin));
                            if(!full&&delta.Count==0)continue;emitted=true;
                            var transmitted=new List<string>();
                            foreach(var sent in delta)
                            {
                                string prefix=TopologyStaticRouting.Format(sent.Network)+"/"+System.Numerics.BitOperations.PopCount(sent.Mask);
                                transmitted.Add(prefix+" metric "+sent.Metric+(sent.Reverse?" (poison reverse)":"")+(sent.Summary?" (auto-summary)":""));
                                Event(t,d,"prefix advertised "+prefix+outbound+"; metric "+sent.Metric+(sent.Metric==16?"; unreachable/poison":"")+(sent.Reverse?"; poison reverse":"")+(sent.Summary?"; auto-summary":""));
                                Deliver(t,edge,r.Nodes[edge.Receiver.Id],sent,now);
                            }
                            var capture = r.Parent ?? t;
                            string scope = r.Parent == null ? "" : $"VRF {r.Vrf}; ";
                            SimulatedSpanJournal.Observe(capture,d,edge.Remote,edge.Receiver,edge.Local,"RIP",d.Cli.Running[edge.Remote].Address,"224.0.0.9",
                                scope+"synthetic RIPv2 "+(full?"periodic":"triggered")+" update; UDP 520 label, not a wire packet; advertised prefixes: "+(transmitted.Count==0?"none":string.Join(", ",transmitted)));
                        }
                        if(emitted)
                        {
                            if(!full)n.TriggerAllowed=now+1+4*Random(r);
                            Event(t,d,(full?"periodic":"triggered")+" update; logical RIPv2 advertisement"+(full?$"; next periodic in {n.Periodic-now:F3} seconds (jittered)":"; changed prefixes only"));
                        }
                    }
                }
                foreach(var d in t.Devices.Where(d=>d.Cli.RipEnabled&&!d.Cli.IsBooting))
                {
                    var n=r.Nodes[d.Id];
                    if(n.Dirty&&now<n.TriggerAllowed&&!n.TriggerNoted)
                    {n.TriggerNoted=true;Event(t,d,"trigger suppressed/coalesced; "+(n.Periodic<=n.TriggerAllowed?"periodic update will carry pending changes":"waiting for trigger holdoff")+$"; holdoff remaining {n.TriggerAllowed-now:F3} seconds");}
                }
            }
            finally {r.Polling=false;}
        }
        public static IEnumerable<LearnedRoute> Learned(TopologyDevice source,NetworkTopologyData topology)
        {
            Poll(topology);var r=States.GetOrCreateValue(topology);
            if(!source.Cli.RipEnabled||source.Cli.IsBooting||!r.Nodes.TryGetValue(source.Id,out var n))return Array.Empty<LearnedRoute>();
            return n.Routes.Values.Where(e=>!e.Local&&e.Metric<16)
                .SelectMany(e => EqualPaths(n, e, source.Cli.RoutingFeatures.Rip.MaximumPaths)).Select(e=>new LearnedRoute{Network=e.Network,Mask=e.Mask,NextHop=e.NextHop,Port=e.Port,Distance=e.Metric,Origin=e.Origin}).ToArray();
        }
        private sealed class VrfRuntime
        {
            internal readonly Dictionary<string, NetworkTopologyData> Domains = new(StringComparer.OrdinalIgnoreCase);
            internal readonly Queue<(long Sequence, string Device, string Message)> Logs = new();
            internal long Sequence;
        }

        private static readonly ConditionalWeakTable<NetworkTopologyData, VrfRuntime> VrfStates = new();

        internal static long VrfSyslogCursor(NetworkTopologyData topology) =>
            VrfStates.TryGetValue(topology, out var state) ? state.Sequence : 0;

        internal static string VrfSyslogSince(NetworkTopologyData topology, TopologyDevice device, ref long cursor)
        {
            if (!VrfStates.TryGetValue(topology, out var state)) return "";
            long previous = cursor;
            cursor = state.Sequence;
            return string.Join("\n", state.Logs.Where(row => row.Sequence > previous && row.Device == device.Id)
                .Select(row => row.Message));
        }

        private static TopologyRipVrfFamily? VrfFamily(TopologyDevice device, string vrf) =>
            device.Cli.RipEnabled ? device.Cli.RoutingFeatures.Rip.VrfFamilies.Find(family =>
                family.Vrf.Equals(vrf, StringComparison.OrdinalIgnoreCase)) : null;

        internal static void PollVrfs(NetworkTopologyData topology)
        {
            var names = topology.Devices.Where(device => device.Cli.RipEnabled)
                .SelectMany(device => device.Cli.RoutingFeatures.Rip.VrfFamilies)
                .Select(family => family.Vrf).ToHashSet(StringComparer.OrdinalIgnoreCase);
            if (VrfStates.TryGetValue(topology, out var state))
                foreach (string stale in state.Domains.Keys.Where(name => !names.Contains(name)).ToArray())
                    state.Domains.Remove(stale);
            foreach (string name in names) VrfView(topology, name);
        }

        // Each VRF reuses the RIPv2 engine with its own distance-vector state.
        // The view includes only routed links with both endpoints in this VRF.
        private static NetworkTopologyData VrfView(NetworkTopologyData topology, string vrf)
        {
            var state = VrfStates.GetOrCreateValue(topology);
            if (!state.Domains.TryGetValue(vrf, out var view))
            {
                state.Domains.Add(vrf, view = new());
                var runtime = States.GetOrCreateValue(view);
                runtime.Parent = topology;
                runtime.Vrf = vrf;
                runtime.Now = () => States.GetOrCreateValue(topology).Now();
                runtime.Random = () => States.GetOrCreateValue(topology).Random();
            }

            var members = new Dictionary<string, TopologyDevice>();
            foreach (var device in topology.Devices)
            {
                if (VrfFamily(device, vrf) is not { } family) continue;
                var projected = new TopologyDevice { Id = device.Id, Name = device.Name,
                    Kind = device.Kind, PoweredOn = device.PoweredOn };
                var cli = projected.Cli;
                cli.Hostname = device.DisplayHostname;
                cli.IsBooting = device.Cli.IsBooting;
                cli.RipEnabled = true;
                cli.RipVersion = device.Cli.RipVersion;
                cli.RipAutoSummary = family.AutoSummary;
                cli.RipNetworks = family.Networks;
                cli.RoutingFeatures.Rip.Interfaces = device.Cli.RoutingFeatures.Rip.Interfaces;
                cli.RoutingFeatures.Authentication = device.Cli.RoutingFeatures.Authentication;
                cli.RoutingFeatures.AccessLists = device.Cli.RoutingFeatures.AccessLists;
                cli.RoutingFeatures.AccessBindings = device.Cli.RoutingFeatures.AccessBindings;
                foreach (var (port, cfg) in device.Cli.Running)
                    if (cfg.Vrf.Equals(vrf, StringComparison.OrdinalIgnoreCase))
                        cli.Running[port] = new() { Address = cfg.Address, Mask = cfg.Mask, AdminUp = cfg.AdminUp };
                members.Add(device.Id, projected);
            }
            view.Devices = members.Values.ToList();
            view.Links = topology.Links.Where(link =>
                members.TryGetValue(link.FromId, out var from) && from.Cli.Running.ContainsKey(link.FromInterface) &&
                members.TryGetValue(link.ToId, out var to) && to.Cli.Running.ContainsKey(link.ToInterface)).ToList();
            Poll(view);
            return view;
        }

        internal static IEnumerable<LearnedRoute> VrfLearned(TopologyDevice device, NetworkTopologyData topology, string vrf)
        {
            if (VrfFamily(device, vrf) is not { } family) return Array.Empty<LearnedRoute>();
            var view = VrfView(topology, family.Vrf);
            return Learned(view.Devices.Single(item => item.Id == device.Id), view);
        }

        internal static string VrfDatabase(TopologyDevice device, NetworkTopologyData topology, string vrf)
        {
            if (VrfFamily(device, vrf) is not { } family) return "RIP not configured in that VRF.";
            var view = VrfView(topology, family.Vrf);
            return $"VRF {family.Vrf}\n" + Database(view.Devices.Single(item => item.Id == device.Id), view);
        }

        internal static string Database(TopologyDevice d,NetworkTopologyData t)
        {
            Poll(t);if(!States.GetOrCreateValue(t).Nodes.TryGetValue(d.Id,out var n)||!d.Cli.RipEnabled)return "RIP not configured.";
            return $"RIPv2 database (logical update state)\nNext periodic in {Math.Max(0,n.Periodic-States.GetOrCreateValue(t).Now()):F3} seconds; trigger holdoff {Math.Max(0,n.TriggerAllowed-States.GetOrCreateValue(t).Now()):F3} seconds\n"+string.Join("\n",n.Routes.Values.OrderBy(e=>e.Network).ThenBy(e=>e.Mask).Select(e=>Prefix(e)+" metric "+e.Metric+(e.Local?(e.Origin.Length>0?" redistributed from "+e.Origin:" directly connected"):e.Metric==16?" invalid/holddown":" via "+TopologyStaticRouting.Format(e.NextHop))+(e.Port.Length>0?" on "+e.Port:"")));
        }
    }
}

