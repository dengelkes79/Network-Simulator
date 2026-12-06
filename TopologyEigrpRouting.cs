// CERTEXAM_R85C4_DETERMINISTIC_SIA_TEST
// CERTEXAM_R85C3_RELIABLE_VIRTUAL_TRANSPORT
// CERTEXAM_R85C2_INTERNAL_DUAL_RIB_GATE
// CERTEXAM_R85C1_VIRTUAL_EIGRP_EVENTS
// CERTEXAM_R85B1_DUAL_STATE_FIX
// CERTEXAM_R85B_STATEFUL_DUAL
// CERTEXAM_R85A_DUAL_NEIGHBOR_SNAPSHOTS
// CERTEXAM_R78_DUAL_FD_EPOCHS
// CERTEXAM_R77_EIGRP_METRIC_SUCCESSOR_EVENTS
// CERTEXAM_PBQ_GRADING_PHASE2
// CERTEXAM_R63_DUAL_EVENTS
// CERTEXAM_R61_EIGRP_SUCCESSOR_RIB_SYNC
// CERTEXAM_R60_EIGRP_HISTORICAL_FD
// CERTEXAM_R59_EIGRP_DUAL_TOPOLOGY
// CERTEXAM_R58_EIGRP_ROUTES
using System;
using System.Collections.Generic;
using System.Linq;
using System.Runtime.CompilerServices;
using System.Windows.Threading;
namespace CertExamStudio_V2._0
{
    // Educational classic EIGRP AS / default K values. NOT a DUAL state machine.
    internal static class TopologyEigrpRouting
    {
        internal sealed class LearnedRoute
        {
            internal uint Network,Mask,NextHop;
            internal string Port="";
            internal long Metric;
        }
        internal static bool Match(TopologyDevice router,string port,string address)
        {
            if(router.Cli?.EigrpEnabled!=true || router.Cli.Running.GetValueOrDefault(port)?.Vrf.Length > 0 ||
                !TopologyStaticRouting.ParseIp(address,out uint ip))return false;
            foreach(var expression in router.Cli.EigrpNetworks)
            {
                var parts=expression.Split(' ',StringSplitOptions.RemoveEmptyEntries);
                if(parts.Length==0 || !TopologyStaticRouting.ParseIp(parts[0],out uint net))continue;
                if(parts.Length==2 && TopologyStaticRouting.ParseIp(parts[1],out uint wild))
                {if((ip & ~wild)==(net & ~wild))return true;}
                else if(parts.Length==1)
                {
                    uint mask=(net & 0x80000000u)==0?0xFF000000u:
                        (net & 0xC0000000u)==0x80000000u?0xFFFF0000u:0xFFFFFF00u;
                    if((ip & mask)==(net & mask))return true;
                }
            }
            return false;
        }
        private static bool Up(TopologyDevice device,string port,NetworkTopologyData topology) =>
            !device.Cli.IsBooting && device.Cli?.Running.TryGetValue(port,out var cfg)==true && cfg.AdminUp &&
            (port.StartsWith("Loopback",StringComparison.OrdinalIgnoreCase) ||
             TopologyLinkRuntime.IsOperational(topology,device,port));
        // R85c7b: topology-scoped temporary EIGRP-only adjacency quarantine.
        // Physical interfaces and other protocols remain unchanged.
        // R85c8: educational EIGRP-only adjacency lifecycle. These are synthetic
        // Hello/hold events, not actual EIGRP wire packets or IOS neighbor timers.
        private sealed class AdjacencyRecovery
        {
            internal DateTime HoldExpiresUtc;
            internal DateTime HelloDueUtc;
            internal bool HoldLogged;
        }
        private static readonly ConditionalWeakTable<NetworkTopologyData,
            Dictionary<string,Dictionary<uint,AdjacencyRecovery>>> EigrpQuarantine=new();
        private static bool IsEigrpQuarantined(NetworkTopologyData topology,
            TopologyDevice source,uint nextHop)
        {
            return EigrpQuarantine.TryGetValue(topology,out var routers) &&
                routers.TryGetValue(source.Id,out var neighbors) &&
                neighbors.ContainsKey(nextHop);
        }

        // Driven by the existing 350ms SIA timer, rather than by CLI reads.
        // No virtual on-wire Hello packet is transmitted in this phase.
        private static void AdvanceAdjacencyRecovery(NetworkTopologyData topology)
        {
            if(!EigrpQuarantine.TryGetValue(topology,out var routers))return;
            var now=DateTime.UtcNow;
            foreach(var router in routers.ToArray())
            {
                if(!Histories.TryGetValue(topology,out var journals) ||
                   !journals.TryGetValue(router.Key,out var journal))continue;
                foreach(var pair in router.Value.ToArray())
                {
                    var recovery=pair.Value;
                    string address=TopologyStaticRouting.Format(pair.Key);
                    if(!recovery.HoldLogged && now>=recovery.HoldExpiresUtc)
                    {
                        recovery.HoldLogged=true;
                        journal.Record("H EIGRP neighbor "+address+
                            " hold-down expired; waiting for simulated Hello");
                    }
                    if(now>=recovery.HelloDueUtc)
                    {
                        router.Value.Remove(pair.Key);
                        journal.Record("N EIGRP neighbor "+address+
                            " simulated Hello received; adjacency restored");
                    }
                }
            }
        }
        private static void QuarantineNeighbor(NetworkTopologyData topology,
            TopologyDevice source,uint nextHop)
        {
            var routers=EigrpQuarantine.GetValue(topology,_=>new Dictionary<string,Dictionary<uint,AdjacencyRecovery>>());
            if(!routers.TryGetValue(source.Id,out var neighbors))
                routers[source.Id]=neighbors=new Dictionary<uint,AdjacencyRecovery>();
            DateTime now=DateTime.UtcNow;
            // Retain the existing 15-second diagnostic recovery window, then
            // wait up to one synthetic Hello interval (5 seconds).
            neighbors[nextHop]=new AdjacencyRecovery{
                HoldExpiresUtc=now.AddSeconds(15),
                HelloDueUtc=now.AddSeconds(20)};
        }
        // R85c9: synthetic periodic Hello tracking; existing adjacency logic remains
        // available for first discovery. No actual IP protocol 88 frames are sent.
        private sealed class HelloState
        {
            internal DateTime LastReceivedUtc;
            internal DateTime NextHelloUtc;
            internal DateTime EstablishedUtc;
            internal bool Expired;
        }
        private static readonly ConditionalWeakTable<NetworkTopologyData,
            Dictionary<string,Dictionary<uint,HelloState>>> HelloStates=new();
        // R85c10: per-topology live fault injection (instructor debugger only).
        private static readonly ConditionalWeakTable<NetworkTopologyData,HashSet<uint>>
            LiveHelloDrops=new();
        internal static void SetHelloSuppression(NetworkTopologyData topology,uint hop,bool suppress,
            bool bidirectional=false)
        {
            if(!System.Diagnostics.Debugger.IsAttached)return;
            var dropped=LiveHelloDrops.GetValue(topology,_=>new HashSet<uint>());
            if(suppress)dropped.Add(hop);else dropped.Remove(hop);
            // A bidirectional fault targets the reverse interface address on
            // the same link, not every adjacency belonging to that router.
            if(bidirectional)
            {
                foreach(var router in topology.Devices)
                foreach(var neighbor in Neighbors(router,topology,true))
                {
                    if(neighbor.NextHop!=hop)continue;
                    if(router.Cli?.Running.TryGetValue(neighbor.Local,out var local)==true &&
                        TopologyStaticRouting.ParseIp(local.Address,out uint reverseHop))
                    {
                        if(suppress)dropped.Add(reverseHop);else dropped.Remove(reverseHop);
                    }
                }
            }
            var routers=Histories.GetValue(topology,_=>new Dictionary<string,RouterHistory>());
            foreach(var journal in routers.Values)
                journal.Record("H diagnostic "+(bidirectional?"bidirectional ":"one-way ")+
                    "simulated Hello "+(suppress?"suppression enabled for ":"suppression disabled for ")+
                    TopologyStaticRouting.Format(hop));
        }
        internal static bool IsHelloSuppressed(NetworkTopologyData topology,uint hop) =>
            System.Diagnostics.Debugger.IsAttached &&
            LiveHelloDrops.TryGetValue(topology,out var dropped) && dropped.Contains(hop);
        private static bool SuppressHello(NetworkTopologyData topology,uint hop) =>
            IsHelloSuppressed(topology,hop) ||
            (System.Diagnostics.Debugger.IsAttached &&
            string.Equals(Environment.GetEnvironmentVariable("CERTEXAM_R85C9_DROP_HELLO_FROM"),
                TopologyStaticRouting.Format(hop),StringComparison.OrdinalIgnoreCase));
        internal static (int HoldSeconds,TimeSpan Uptime)? NeighborTiming(
            NetworkTopologyData topology,TopologyDevice source,uint hop)
        {
            if(!HelloStates.TryGetValue(topology,out var routers) ||
               !routers.TryGetValue(source.Id,out var neighbors) ||
               !neighbors.TryGetValue(hop,out var state) || state.Expired)
                return null;
            DateTime now=DateTime.UtcNow;
            return (Math.Max(0,(int)Math.Ceiling(15-(now-state.LastReceivedUtc).TotalSeconds)),
                now-state.EstablishedUtc);
        }
        private static bool HelloExpired(NetworkTopologyData topology,TopologyDevice source,uint hop)
        {
            return HelloStates.TryGetValue(topology,out var routers) &&
                routers.TryGetValue(source.Id,out var neighbors) &&
                neighbors.TryGetValue(hop,out var state) && state.Expired;
        }
        internal static int ClearNeighbors(NetworkTopologyData topology, TopologyDevice device)
        {
            if (!device.Cli.EigrpEnabled) return 0;
            TopologyEigrpReliable.ClearStreams(topology, device);
            var peers = Neighbors(device, topology, ignoreHelloState: true).ToArray();
            if (peers.Length == 0) return 0;

            var routers = HelloStates.GetValue(topology, _ => new());
            var now = DateTime.UtcNow;
            void MarkDown(TopologyDevice router, uint address)
            {
                if (!routers.TryGetValue(router.Id, out var neighbors))
                    routers[router.Id] = neighbors = new();
                neighbors[address] = new HelloState { Expired = true, NextHelloUtc = now.AddSeconds(5) };
                ProtocolEventJournal.Record(topology, router, "EIGRP",
                    $"Neighbor {TopologyStaticRouting.Format(address)} cleared by operator.");
            }

            foreach (var (peer, port, nextHop) in peers)
            {
                MarkDown(device, nextHop);
                if (TopologyStaticRouting.ParseIp(device.Cli.Running[port].Address, out uint local))
                    MarkDown(peer, local);
            }
            Transport(topology).SiaTimer.Start();
            return peers.Length;
        }

        internal static void AdvanceHellos(NetworkTopologyData topology, DateTime? clock = null)
        {
            DateTime now=clock ?? DateTime.UtcNow;
            var routers=HelloStates.GetValue(topology,_=>new Dictionary<string,Dictionary<uint,HelloState>>());
            foreach(var source in topology.Devices.ToArray())
            {
                if(source.Cli?.EigrpEnabled!=true)continue;
                if(!routers.TryGetValue(source.Id,out var neighbors))
                    routers[source.Id]=neighbors=new Dictionary<uint,HelloState>();
                var live=Neighbors(source,topology,true).ToArray();
                var liveHops=new HashSet<uint>(live.Select(n=>n.NextHop));
                foreach(var stale in neighbors.Keys.Where(h=>!liveHops.Contains(h)).ToArray())
                    neighbors.Remove(stale);
                foreach(var (_,_,hop) in live)
                {
                    if(!neighbors.TryGetValue(hop,out var state))
                        neighbors[hop]=state=new HelloState{
                            LastReceivedUtc=now,NextHelloUtc=now.AddSeconds(5),EstablishedUtc=now};
                    if(now>=state.NextHelloUtc)
                    {
                        state.NextHelloUtc=now.AddSeconds(5);
                        if(!SuppressHello(topology,hop))
                        {
                            state.LastReceivedUtc=now;
                            if(state.Expired)
                            {
                                state.Expired=false;
                                state.EstablishedUtc=now;
                                System.Windows.Application.Current?.Dispatcher.BeginInvoke(
                                    new Action(()=>TopologyEigrpRouting.Topology(source,topology)),
                                    DispatcherPriority.Background);
                                if(Histories.TryGetValue(topology,out var histories) &&
                                   histories.TryGetValue(source.Id,out var journal))
                                    journal.Record("N EIGRP neighbor "+TopologyStaticRouting.Format(hop)+
                                        " simulated Hello received; adjacency reestablished");
                            }
                        }
                    }
                    if(!state.Expired && (now-state.LastReceivedUtc).TotalSeconds>=15)
                    {
                        state.Expired=true;
                        System.Windows.Application.Current?.Dispatcher.BeginInvoke(
                            new Action(()=>TopologyEigrpRouting.Topology(source,topology)),
                            DispatcherPriority.Background);
                        if(Histories.TryGetValue(topology,out var histories) &&
                           histories.TryGetValue(source.Id,out var journal))
                            journal.Record("H EIGRP neighbor "+TopologyStaticRouting.Format(hop)+
                                " hold timer expired (no simulated Hellos for 15s)");
                    }
                }
            }
        }
        private static long Bandwidth(TopologyCliInterface cfg) => Math.Max(1,cfg.EigrpBandwidthKbps ?? 1000000);
        private static long Delay(TopologyCliInterface cfg) => Math.Max(1,cfg.EigrpDelayTensUsec ?? 10);
        private static long Metric(long minBandwidth,long delay) =>
            Math.Min(int.MaxValue,256L*(10000000L/Math.Max(1,minBandwidth)+delay));
        internal static int ConnectedMetric(TopologyCliInterface cfg)=>(int)Metric(Bandwidth(cfg),Delay(cfg));
        private static bool UsesBfd(TopologyDevice router, string port, TopologyCliInterface config) =>
            config.Vrf.Length == 0 && (config.EigrpBfdAs == router.Cli.EigrpAs ||
                router.Cli.RoutingFeatures.EigrpBfdAllInterfaces ||
                router.Cli.RoutingFeatures.EigrpBfdInterfaces.Contains(port, StringComparer.OrdinalIgnoreCase));

        internal static IEnumerable<(TopologyDevice Peer,string Local,uint NextHop)> Neighbors(
            TopologyDevice source,NetworkTopologyData topology,bool ignoreHelloState=false)
        {
            foreach(var local in source.Cli.Running.Keys.Where(x=>!x.StartsWith("Loopback",StringComparison.OrdinalIgnoreCase)).ToArray())
            foreach(var endpoint in TopologyOspfBroadcast.Layer2Peers(source,local,topology))
            {
                var peer=endpoint.Device;string remote=endpoint.Port;
                if(peer.Cli.EigrpEnabled!=true || !source.Cli.EigrpEnabled ||peer.Cli.EigrpAs!=source.Cli.EigrpAs ||
                   !Up(source,local,topology)||!Up(peer,remote,topology)||!Match(source,local,source.Cli.Running[local].Address)||!Match(peer,remote,peer.Cli.Running[remote].Address)||
                   TopologyEigrpControls.IsPassive(source,local)||TopologyEigrpControls.IsPassive(peer,remote))continue;
                var a=source.Cli.Running[local];var b=peer.Cli.Running[remote];
                if(!TopologyStaticRouting.ParseIp(a.Address,out uint aip)||!TopologyStaticRouting.ParseIp(b.Address,out uint bip)||
                   !TopologyStaticRouting.ParseMask(a.Mask,out uint am)||!TopologyStaticRouting.ParseMask(b.Mask,out uint bm)||am!=bm||(aip&am)!=(bip&bm)||aip==bip)continue;
                if(!source.Cli.RoutingFeatures.EigrpControls.Weights.SequenceEqual(peer.Cli.RoutingFeatures.EigrpControls.Weights)||TopologyEigrpReliable.Blocked(topology,source,peer))continue;
                if ((UsesBfd(source, local, a) || UsesBfd(peer, remote, b)) &&
                    TopologyBfd.Failed(topology, source, local, peer, remote)) continue;
                bool authenticated=TopologyRoutingAuthentication.EigrpMatches(source,local,peer,remote,source.Cli.EigrpAs);
                TopologyEigrpReliable.Authentication(topology,source,local,peer,authenticated);
                if(!authenticated)continue;
                if(!TopologyAccessLists.ControlPair(source,local,peer,remote,"eigrp","224.0.0.10"))continue;
                if(IsEigrpQuarantined(topology,source,bip))continue;
                if(!ignoreHelloState && HelloExpired(topology,source,bip))continue;
                yield return (peer,local,bip);
            }
        }

        // R59 educational DUAL candidate view. A path's reported distance is
        // the metric from the neighbor's perspective, excluding the local link.
        // This is a snapshot, not a complete historical DUAL state machine.
        private static int PrefixLength(uint mask) { int n=0; while((mask & 0x80000000u)!=0){n++;mask<<=1;}return n; }
        // R60: transient history belongs to the live topology, not a console.
        // It is deliberately not serialized as device/startup configuration.
        private sealed class NeighborAdvertisement
        {
            internal long ReportedDistance;
            internal long CompositeDistance;
            internal string Interface="";
        }
        private sealed class PrefixHistory
        {
            internal long FeasibleDistance;
            internal uint Successor;
            internal string Port="";
            // Advertisement snapshots belong to each neighbor, not an aggregate path.
            // Full DUAL packet sequencing / ACTIVE query tracking is future work.
            internal readonly Dictionary<uint,NeighborAdvertisement> Advertisements=new();
            internal string State="PASSIVE";
            internal readonly HashSet<uint> PendingReplies=new();
            internal int ActiveObservations;
            internal int ExchangeEpoch;
            internal DateTime ActiveStartedUtc;
            internal bool SiaQuerySent;
            internal readonly HashSet<uint> SiaResponders=new();
            internal int SiaExtensions;
        }
        private sealed class RouterHistory(NetworkTopologyData topology)
        {
            internal int AsNumber;
            internal long Revision;
            internal readonly Dictionary<(uint Network,uint Mask),PrefixHistory> Prefixes=new();
            internal readonly List<string> Events=new();
            internal readonly List<string> TimedEvents=new();
            private readonly Dictionary<string,DateTime> ActiveSince=new(StringComparer.OrdinalIgnoreCase);
            internal void Record(string line) {
                Events.Add(line);
                if(Events.Count>120)Events.RemoveAt(0);
                if (!TopologyCapture.Enabled(topology))
                {
                    ActiveSince.Clear();
                    return;
                }
                var now=DateTime.Now;
                var eventCode=line.Length>0?line[0]:'?';
                string prefix=line.Length>2?line.Substring(2).Split(' ',StringSplitOptions.RemoveEmptyEntries).FirstOrDefault()??"":"";
                if(eventCode=='A')ActiveSince[prefix]=now;
                string elapsed="—";
                // R85c5f: Only an actual completed DUAL transition ends ACTIVE.
                // A "P" journal entry may also describe a successor/metric
                // observation while an unrelated reply remains outstanding.
                bool dualCompleted = eventCode=='P' &&
                    (line.Contains("replies complete; PASSIVE",StringComparison.Ordinal) ||
                     line.Contains("outstanding neighbors resolved by adjacency loss; PASSIVE",StringComparison.Ordinal) ||
                     line.Contains("all logical replies processed; PASSIVE",StringComparison.Ordinal));
                if((dualCompleted || eventCode=='S') && ActiveSince.TryGetValue(prefix,out var started))
                {
                    elapsed=(now-started).TotalMilliseconds.ToString("F0",
                        System.Globalization.CultureInfo.InvariantCulture)+" ms";
                    ActiveSince.Remove(prefix);
                }
                Revision++;
                TimedEvents.Add(now.ToString("yyyy-MM-dd HH:mm:ss.fff",
                    System.Globalization.CultureInfo.InvariantCulture)+" | "+
                    eventCode+" | "+elapsed.PadRight(9)+" | "+line);
                if(TimedEvents.Count>500)TimedEvents.RemoveAt(0);
            }
        }
        private static readonly ConditionalWeakTable<NetworkTopologyData,
            Dictionary<string,RouterHistory>> Histories=new();
        private static readonly ConditionalWeakTable<NetworkTopologyData,Dictionary<string,List<string>>> ProtocolSyslogs=new();
        private static void PublishSiaSyslog(NetworkTopologyData topology,TopologyDevice router,
            int asNumber,string route,IEnumerable<uint> neighbors)
        {
            var byDevice=ProtocolSyslogs.GetValue(topology,_=>new Dictionary<string,List<string>>());
            if(!byDevice.TryGetValue(router.Id,out var messages))
                byDevice[router.Id]=messages=new List<string>();
            string stamp="*"+DateTime.Now.ToString("MMM d HH:mm:ss.fff",
                System.Globalization.CultureInfo.InvariantCulture)+": ";
            messages.Add(stamp+"%DUAL-3-SIA: Route "+route+
                " stuck-in-active state in IP-EIGRP "+asNumber+". Cleaning up (simulated)");
            TopologySyslog.Emit(topology,router,messages[^1]);
            foreach(uint neighbor in neighbors)
                messages.Add(stamp+"%DUAL-5-NBRCHANGE: EIGRP-IPv4 "+asNumber+
                    ": Neighbor "+TopologyStaticRouting.Format(neighbor)+
                    " flagged for reset: stuck in active (simulated; adjacency reset not yet modeled)");
        }
        internal static string DrainProtocolSyslog(NetworkTopologyData topology,TopologyDevice router)
        {
            if(!ProtocolSyslogs.TryGetValue(topology,out var byDevice) ||
                !byDevice.TryGetValue(router.Id,out var messages) || messages.Count==0)return "";
            string result=string.Join("\n",messages);
            messages.Clear();
            return result;
        }
        // R85c3: reliable *virtual* EIGRP transport. Sequence/ACK bookkeeping
        // is educational; no actual EIGRP IP protocol 88 frames are transmitted.
        private sealed class VirtualEvent
        {
            internal string Kind="";
            internal TopologyDevice Router=null!;
            internal RouterHistory Journal=null!;
            internal PrefixHistory Prefix=null!;
            internal string Destination="";
            internal uint NextHop;
            internal long Sequence;
            internal int Attempt=1;
            internal int Epoch;
        }
        private sealed class VirtualTransport
        {
            internal const int MaxAttempts=3;
            internal const int MaxSiaExtensions=2;
            internal static bool DelayNormalReply(uint hop) =>
                System.Diagnostics.Debugger.IsAttached &&
                string.Equals(Environment.GetEnvironmentVariable("CERTEXAM_R85C7_DELAY_REPLY_TO"),
                    TopologyStaticRouting.Format(hop),StringComparison.OrdinalIgnoreCase);
            internal int ActiveSeconds => System.Diagnostics.Debugger.IsAttached && int.TryParse(Environment.GetEnvironmentVariable("CERTEXAM_EIGRP_ACTIVE_TIMER_SECONDS"),out int secs) ? Math.Clamp(secs,6,180) : 180;
            // Instructor/developer diagnostic only: intentionally disabled unless
            // a debugger is attached AND a specific next-hop address is provided.
            // No runtime CLI command exposes this in student labs.
            internal static bool SuppressReply(uint nextHop) =>
                System.Diagnostics.Debugger.IsAttached &&
                string.Equals(Environment.GetEnvironmentVariable(
                    "CERTEXAM_R85C4_DROP_REPLY_TO"),
                    TopologyStaticRouting.Format(nextHop),
                    StringComparison.OrdinalIgnoreCase);
            internal long NextSequence;
            internal readonly Queue<VirtualEvent> Queue=new();
            internal readonly DispatcherTimer Timer=new() { Interval=TimeSpan.FromMilliseconds(350) };
            internal int IntervalMs => (int)Timer.Interval.TotalMilliseconds;
            internal void SetInterval(int milliseconds)
            {
                Timer.Interval=TimeSpan.FromMilliseconds(Math.Clamp(milliseconds,100,10000));
            }
            internal bool Suspended;
            internal NetworkTopologyData Topology=null!;
            internal readonly DispatcherTimer SiaTimer=new(){Interval=TimeSpan.FromMilliseconds(350)};
            internal void Enqueue(VirtualEvent message)
            {
                Queue.Enqueue(message);
                if(!Suspended&&!Timer.IsEnabled)Timer.Start();
            }
            private void CheckSia()
            {
                if(!Histories.TryGetValue(Topology,out var routers))return;
                foreach(var router in Topology.Devices.ToArray())
                {
                    if(!routers.TryGetValue(router.Id,out var journal))continue;
                    foreach(var item in journal.Prefixes.ToArray())
                    {
                        var entry=item.Value;
                        if(entry.State!="ACTIVE" || entry.PendingReplies.Count==0 || entry.ActiveStartedUtc==default)continue;
                        string route=TopologyStaticRouting.Format(item.Key.Network)+"/"+PrefixLength(item.Key.Mask);
                        double seconds=(DateTime.UtcNow-entry.ActiveStartedUtc).TotalSeconds;
                        if(seconds>=ActiveSeconds/2.0 && !entry.SiaQuerySent)
                        {
                            entry.SiaQuerySent=true;
                            foreach(uint hop in entry.PendingReplies)
                            {
                                journal.Record("q "+route+" SIA-QUERY sent to "+TopologyStaticRouting.Format(hop));
                                if(Neighbors(router,Topology).Any(n=>n.NextHop==hop) && !SuppressReply(hop))
                                {
                                    entry.SiaResponders.Add(hop);
                                    journal.Record("r "+route+" SIA-REPLY received from "+TopologyStaticRouting.Format(hop));
                                }
                            }
                        }
                        if(seconds>=ActiveSeconds)
                        {
                            if(entry.PendingReplies.All(h=>entry.SiaResponders.Contains(h)) &&
                                entry.SiaExtensions<MaxSiaExtensions)
                            {
                                entry.SiaExtensions++;
                                entry.ActiveStartedUtc=DateTime.UtcNow;
                                entry.SiaQuerySent=false;
                                entry.SiaResponders.Clear();
                                journal.Record("q "+route+" SIA replies acknowledged; ACTIVE timer renewed");
                                continue;
                            }
                            var unresponsive=entry.PendingReplies
                                .Where(h=>!entry.SiaResponders.Contains(h)).ToArray();
                            entry.State="SIA";
                            journal.Record("S "+route+" ACTIVE timer expired after "+ActiveSeconds+
                                " seconds; outstanding="+string.Join(",",entry.PendingReplies.Select(TopologyStaticRouting.Format)));
                            if(unresponsive.Length>0)
                            {
                                PublishSiaSyslog(Topology,router,journal.AsNumber,route,unresponsive);
                                foreach(uint hop in unresponsive)
                                {
                                    QuarantineNeighbor(Topology,router,hop);
                                    journal.Record("N "+route+" EIGRP neighbor "+
                                        TopologyStaticRouting.Format(hop)+
                                        " reset; simulated hold-down 15s, Hello reacquisition up to 5s");
                                }
                                // Invalidate all pending exchanges referencing a failed neighbor.
                                foreach(var other in journal.Prefixes)
                                {
                                    var pending=other.Value;
                                    if(pending.State!="ACTIVE" && pending.State!="SIA")continue;
                                    foreach(uint hop in unresponsive)pending.PendingReplies.Remove(hop);
                                    foreach(uint hop in unresponsive)pending.Advertisements.Remove(hop);
                                    if(pending.PendingReplies.Count==0)
                                    {
                                        pending.ExchangeEpoch++;
                                        pending.State="PASSIVE";
                                        journal.Record("P "+TopologyStaticRouting.Format(other.Key.Network)+
                                            "/"+PrefixLength(other.Key.Mask)+
                                            " outstanding neighbors resolved by adjacency loss; PASSIVE");
                                    }
                                }
                                // Re-evaluate the surviving candidates on the next UI tick,
                                // after the current journal enumeration finishes.
                                System.Windows.Application.Current?.Dispatcher.BeginInvoke(
                                    new Action(()=>TopologyEigrpRouting.Topology(router,Topology)),
                                    DispatcherPriority.Background);
                            }
                        }
                    }
                }
            }
            internal void Attach()
            {
                SiaTimer.Tick+=(_,_)=>
                {
                    if(Suspended)return;
                    try
                    {
                        AdvanceAdjacencyRecovery(Topology);
                        AdvanceHellos(Topology);
                        CheckSia();
                    }
                    catch(Exception ex)
                    {
                        SiaTimer.Stop();
                        AppDiagnostics.Record("EIGRP adjacency/Hello/SIA timer (stopped)",ex);
                        System.Windows.MessageBox.Show(
                            "EIGRP simulation timer stopped after an internal error.\n"+
                            "See diagnostic log: "+AppDiagnostics.LogPath,
                            "EIGRP Simulation Error",
                            System.Windows.MessageBoxButton.OK,
                            System.Windows.MessageBoxImage.Error);
                    }
                };
                SiaTimer.Start();
                Timer.Tick+=(sender,args)=>
                {
                    if(Suspended)return;
                    try
                    {
                    if(Queue.Count==0){Timer.Stop();return;}
                    var packet=Queue.Dequeue();
                    string address=TopologyStaticRouting.Format(packet.NextHop);
                    // Old queued messages must never satisfy a newer DUAL exchange.
                    if(packet.Epoch!=packet.Prefix.ExchangeEpoch)
                    { if(Queue.Count==0)Timer.Stop();return; }
                    if(packet.Kind=="ACK")
                    {
                        packet.Journal.Record("K "+packet.Destination+" virtual ACK seq="+
                            packet.Sequence+" from "+address);
                    }
                    else if(packet.Prefix.State=="ACTIVE" &&
                        packet.Prefix.PendingReplies.Contains(packet.NextHop))
                    {
                        var neighbor=Neighbors(packet.Router,Topology)
                            .FirstOrDefault(n=>n.NextHop==packet.NextHop);
                        if(neighbor.Peer==null)
                        {
                            // R85c5d: A confirmed adjacency loss is not SIA.
                            // A neighbor which is DOWN cannot owe a new DUAL Reply.
                            // Cancel only this failed adjacency's outstanding wait;
                            // never fabricate a Reply or classify the absence as SIA.
                            if(packet.Prefix.PendingReplies.Remove(packet.NextHop))
                            {
                                packet.Journal.Record("N "+packet.Destination+
                                    " virtual neighbor "+address+
                                    " DOWN; pending Query/Reply cancelled (adjacency lost)");
                                if(packet.Prefix.PendingReplies.Count==0)
                                {
                                    packet.Prefix.State="PASSIVE";
                                    packet.Journal.Record("P "+packet.Destination+
                                        " outstanding neighbors resolved by adjacency loss; PASSIVE");
                                }
                            }
                        }
                        else if(packet.Kind=="QUERY")
                        {
                            packet.Journal.Record("Q "+packet.Destination+" virtual Query seq="+
                                packet.Sequence+" delivered to "+address);
                            Enqueue(new VirtualEvent{Kind="ACK",Router=packet.Router,
                                Journal=packet.Journal,Prefix=packet.Prefix,
                                Destination=packet.Destination,NextHop=packet.NextHop,
                                Sequence=packet.Sequence,Epoch=packet.Epoch});
                            Enqueue(new VirtualEvent{Kind="REPLY",Router=packet.Router,
                                Journal=packet.Journal,Prefix=packet.Prefix,
                                Destination=packet.Destination,NextHop=packet.NextHop,
                                Sequence=++NextSequence,Epoch=packet.Epoch});
                        }
                        else if(packet.Kind=="REPLY" && DelayNormalReply(packet.NextHop))
                        {
                            packet.Journal.Record("T "+packet.Destination+
                                " ordinary Reply deliberately delayed from "+address+
                                "; SIA-REPLY remains enabled (R85c7 test)");
                        }
                        else if(packet.Kind=="REPLY" && SuppressReply(packet.NextHop))
                        {
                            // Use the SAME sequence and exchange epoch for retry; never
                            // clear a pending reply just because it was suppressed.
                            if(packet.Attempt<MaxAttempts)
                            {
                                packet.Journal.Record("T "+packet.Destination+
                                    " virtual Reply seq="+packet.Sequence+" from "+address+
                                    " suppressed by R85c4 test; retry "+(packet.Attempt+1)+
                                    "/"+MaxAttempts);
                                packet.Attempt++;
                                Enqueue(packet);
                            }
                            else
                            {
                                packet.Journal.Record("T "+packet.Destination+
                                    " Reply suppressed after "+MaxAttempts+
                                    " transport attempts from "+address+"; awaiting ACTIVE timer");
                            }
                        }
                        else if(packet.Kind=="REPLY" && packet.Prefix.PendingReplies.Remove(packet.NextHop))
                        {
                            packet.Journal.Record("R "+packet.Destination+" virtual Reply seq="+
                                packet.Sequence+" received from "+address);
                            Enqueue(new VirtualEvent{Kind="ACK",Router=packet.Router,
                                Journal=packet.Journal,Prefix=packet.Prefix,
                                Destination=packet.Destination,NextHop=packet.NextHop,
                                Sequence=packet.Sequence,Epoch=packet.Epoch});
                            if(packet.Prefix.PendingReplies.Count==0)
                            {
                                packet.Prefix.State="PASSIVE";
                                packet.Journal.Record("P "+packet.Destination+
                                    " virtual replies complete; PASSIVE");
                            }
                        }
                    }
                    if(Queue.Count==0)Timer.Stop();
                    }
                    catch(Exception ex)
                    {
                        Timer.Stop();
                        AppDiagnostics.Record("EIGRP virtual transport timer (stopped)",ex);
                        System.Windows.MessageBox.Show(
                            "EIGRP virtual transport stopped after an internal error.\n"+
                            "See diagnostic log: "+AppDiagnostics.LogPath,
                            "EIGRP Simulation Error",
                            System.Windows.MessageBoxButton.OK,
                            System.Windows.MessageBoxImage.Error);
                    }
                };
            }
        }
        private static readonly ConditionalWeakTable<NetworkTopologyData,VirtualTransport> Transports=new();
        private static VirtualTransport Transport(NetworkTopologyData topology) =>
            Transports.GetValue(topology,t=>
            {
                var engine=new VirtualTransport{Topology=t};engine.Attach();return engine;
            });
        internal static void SetSimulationActive(NetworkTopologyData topology,bool active)
        {
            if(!Transports.TryGetValue(topology,out var transport))
            {
                if(!active||!topology.Devices.Any(d=>d.PoweredOn&&!d.Cli.IsBooting&&d.Cli.EigrpEnabled))return;
                transport=Transport(topology);
            }
            transport.Suspended=!active;
            if(!active){transport.Timer.Stop();transport.SiaTimer.Stop();return;}
            transport.SiaTimer.Start();
            if(transport.Queue.Count>0)transport.Timer.Start();
        }
        internal static int GetTransportInterval(NetworkTopologyData topology) =>
            Transports.TryGetValue(topology,out var transport)?transport.IntervalMs:350;
        internal static void SetTransportInterval(NetworkTopologyData topology,int milliseconds) =>
            Transport(topology).SetInterval(milliseconds);
        internal static void ClearPacketEvents(NetworkTopologyData topology)
        {
            if (Histories.TryGetValue(topology, out var journals))
                foreach (var journal in journals.Values)
                { journal.Events.Clear(); journal.TimedEvents.Clear(); journal.Revision++; }
            // Prefixes, ACTIVE timers, pending replies and transports remain live.
        }
        internal static long PacketEventVersion(NetworkTopologyData topology)=>
            Histories.TryGetValue(topology,out var journals)?journals.Values.Sum(j=>j.Revision):0;
        internal static string VirtualPacketTrace(NetworkTopologyData topology,bool includeDates=false)
        {
            var lines=new List<string>
            {
                "EIGRP EVENT SUMMARIES — simulated state, not wire packets",
                "Q=Query  R=Reply  K=Ack  T=Retry  S=SIA  A=Active  P=Passive  q=SIA-QUERY  r=SIA-REPLY",
                "Timestamp       | Type | ACTIVE age | Event details",
                "Timer interval: "+GetTransportInterval(topology)+" ms",
                ""
            };
            if(!Histories.TryGetValue(topology,out var journals))
            {
                lines.Add("No EIGRP events recorded yet.");
                return string.Join(Environment.NewLine,lines);
            }
            foreach(var device in topology.Devices)
            {
                if(!journals.TryGetValue(device.Id,out var journal) || journal.TimedEvents.Count==0)continue;
                lines.Add("=== "+device.DisplayHostname+" ===");
                lines.AddRange(includeDates?journal.TimedEvents:journal.TimedEvents.Select(line=>line.Substring(11)));
                lines.Add("");
            }
            return string.Join(Environment.NewLine,lines);
        }
        // Logical ACTIVE state persists until virtual neighbor responses arrive.
        private static void BeginActive(TopologyDevice source,NetworkTopologyData topology,
            RouterHistory journal, PrefixHistory entry,string prefix,IEnumerable<uint> recipients)
        {
            entry.PendingReplies.Clear();
            entry.ExchangeEpoch++;
            foreach(var neighbor in recipients)entry.PendingReplies.Add(neighbor);
            entry.State=entry.PendingReplies.Count>0?"ACTIVE":"PASSIVE";
            entry.ActiveObservations=0;
            entry.ActiveStartedUtc=DateTime.UtcNow;
            entry.SiaQuerySent=false;
            entry.SiaResponders.Clear();
            entry.SiaExtensions=0;
            journal.Record("A "+prefix+" logical ACTIVE; pending="+entry.PendingReplies.Count);
            foreach(var hop in entry.PendingReplies.OrderBy(x=>x))
            {
                var transport=Transport(topology);
                long sequence=++transport.NextSequence;
                journal.Record("Q "+prefix+" virtual Query seq="+sequence+
                    " queued -> "+TopologyStaticRouting.Format(hop));
                transport.Enqueue(new VirtualEvent{Kind="QUERY",Router=source,
                    Journal=journal,Prefix=entry,Destination=prefix,NextHop=hop,
                    Sequence=sequence,Epoch=entry.ExchangeEpoch});
            }
        }
        internal sealed class Candidate
        {
            internal uint Network, Mask, NextHop;
            internal string Port="";
            internal long ReportedDistance, TotalDistance;
            internal string Neighbor="";
            internal string Status="";
            internal long HistoricalFd;
        }
        internal static List<Candidate> Topology(TopologyDevice source, NetworkTopologyData topology)
        {
            var results=new List<Candidate>();
            if(source.Cli?.EigrpEnabled!=true)return results;
            // Separate walks for each next hop, with a visited router set to
            // prevent a candidate path from looping back toward the source.
            foreach(var first in Neighbors(source,topology))
            {
                var initial=source.Cli.Running[first.Local];
                var visited=new HashSet<string>(StringComparer.OrdinalIgnoreCase) { source.Id };
                WalkAdvertisement(source,first.Local,first.Peer,first.NextHop,first.Local,
                    Bandwidth(initial),Delay(initial),
                    0,0,visited,results,topology);
            }
            results=TopologyEigrpReliable.Apply(topology,source,results);
            var answer=new List<Candidate>();
            // Keep historical FD across console sessions on the same topology.
            // The router's eligible advertisements are recomputed on every read.
            var byRouter=Histories.GetValue(topology,
                _=>new Dictionary<string,RouterHistory>(StringComparer.OrdinalIgnoreCase));
            if(!byRouter.TryGetValue(source.Id,out var history) ||
                history.AsNumber!=source.Cli.EigrpAs)
            {
                history=new RouterHistory(topology){AsNumber=source.Cli.EigrpAs};
                byRouter[source.Id]=history;
            }
            // R85b1: observation never consumes outstanding replies or changes
            // an ACTIVE prefix back to PASSIVE. Explicit logical steps do that.
            var visiblePrefixes=new HashSet<(uint Network,uint Mask)>();
            foreach(var g in results.GroupBy(e=>(e.Network,e.Mask)))
            {
                var key=g.Key;
                visiblePrefixes.Add(key);
                // One advertisement per neighboring next hop.
                var routes=g.GroupBy(e=>(e.NextHop,e.Port))
                    .Select(x=>x.OrderBy(e=>e.TotalDistance).ThenBy(e=>e.ReportedDistance).First())
                    .OrderBy(e=>e.TotalDistance).ThenBy(e=>e.NextHop).ToList();
                var best=routes[0];
                if(!history.Prefixes.TryGetValue(key,out var remembered))
                {
                    remembered=new PrefixHistory {
                        FeasibleDistance=best.TotalDistance,
                        Successor=best.NextHop,Port=best.Port
                    };
                    history.Prefixes[key]=remembered;
                }
                // Store the minimum FD observed while retaining the history.
                // When the historical successor disappears, the simplified
                // model begins a new epoch. Real DUAL would query neighbors
                // if no feasible successor were available.
                bool oldPresent=routes.Any(x=>x.NextHop==remembered.Successor &&
                    x.Port==remembered.Port);
                if(!oldPresent)
                {
                    var feasible=routes.Where(x=>x.ReportedDistance<remembered.FeasibleDistance)
                        .OrderBy(x=>x.TotalDistance).ThenBy(x=>x.NextHop).FirstOrDefault();
                    var replacement=feasible ?? best;
                    string prefix=TopologyStaticRouting.Format(key.Network)+"/"+PrefixLength(key.Mask);
                    if(feasible!=null)
                        history.Record("P "+prefix+" successor lost; feasible successor " +
                            TopologyStaticRouting.Format(feasible.NextHop)+" promoted (simulated)");
                    else
                    {
                        BeginActive(source,topology,history,remembered,prefix,
                            Neighbors(source,topology).Where(x=>x.NextHop!=remembered.Successor && !x.Peer.Cli.RoutingFeatures.EigrpStub)
                                .Select(x=>x.NextHop));
                    }
                    remembered.Successor=replacement.NextHop;
                    remembered.Port=replacement.Port;
                    // Retain the pre-existing FD on passive feasible-successor
                    // promotion. A completed ACTIVE recomputation starts a new epoch.
                    if(feasible==null)
                        remembered.FeasibleDistance=replacement.TotalDistance;
                }
                else
                {
                    var incumbent=routes.First(x=>x.NextHop==remembered.Successor &&
                        x.Port==remembered.Port);
                    // A cost increase can invalidate the current successor.
                    // R61 models a completed recalculation immediately, not
                    // a DUAL ACTIVE / QUERY / REPLY exchange.
                    if(best.TotalDistance<incumbent.TotalDistance)
                    {
                        // R77: A better route can replace a present successor after
                        // interface metric changes without losing the adjacency.
                        // This is an immediate converged-state observation, not
                        // a claim that EIGRP packets were exchanged.
                        string prefix=TopologyStaticRouting.Format(key.Network)+"/"+PrefixLength(key.Mask);
                        bool passiveReplacement=best.ReportedDistance<remembered.FeasibleDistance;
                        history.Record("P "+prefix+" metric-driven successor change " +
                            TopologyStaticRouting.Format(remembered.Successor)+" -> "+
                            TopologyStaticRouting.Format(best.NextHop)+
                            "; metric "+incumbent.TotalDistance+" -> "+best.TotalDistance+
                            " (simulated)");
                        if(!passiveReplacement)
                        {
                            // An ineligible backup cannot be called a feasible successor.
                            // We still converge immediately; Q/R below are modeled events.
                            BeginActive(source,topology,history,remembered,prefix,
                                Neighbors(source,topology).Where(x=>x.NextHop!=remembered.Successor && !x.Peer.Cli.RoutingFeatures.EigrpStub)
                                    .Select(x=>x.NextHop));
                        }
                        remembered.Successor=best.NextHop;
                        remembered.Port=best.Port;
                        // Only ACTIVE completion resets remembered FD upward.
                        // Passive selection retains the lower historical bound.
                        if(!passiveReplacement)
                            remembered.FeasibleDistance=best.TotalDistance;
                        else
                            remembered.FeasibleDistance=Math.Min(remembered.FeasibleDistance,best.TotalDistance);
                    }
                    else if(best.TotalDistance<remembered.FeasibleDistance)
                    {
                        remembered.FeasibleDistance=best.TotalDistance;
                    }
                }
                // Refresh the live per-neighbor advertisement snapshot only after
                // successor/feasibility processing has finished for this observation.
                remembered.Advertisements.Clear();
                foreach(var route in routes)
                    remembered.Advertisements[route.NextHop]=new NeighborAdvertisement {
                        ReportedDistance=route.ReportedDistance,
                        CompositeDistance=route.TotalDistance,
                        Interface=route.Port
                    };
                // Preserve ACTIVE while outstanding logical replies remain.
                foreach(var route in routes)
                {
                    route.HistoricalFd=remembered.FeasibleDistance;
                    route.Status=route.NextHop==remembered.Successor && route.Port==remembered.Port
                        ? "SUCCESSOR" : route.ReportedDistance<remembered.FeasibleDistance
                        ? "FEASIBLE SUCCESSOR" : "NON-FEASIBLE";
                    answer.Add(route);
                }
            }
            // Withdraw vanished destinations, tracking ACTIVE -> PASSIVE in
            // an instantaneous educational event sequence (no actual packets).
            foreach(var key in history.Prefixes.Keys.Where(k=>!visiblePrefixes.Contains(k)).ToArray())
            {
                var prefix=TopologyStaticRouting.Format(key.Network)+"/"+PrefixLength(key.Mask);
                history.Record("W "+prefix+" lost all advertisements; withdrawn");
                history.Prefixes.Remove(key);
            }
            return answer.OrderBy(x=>x.Network).ThenByDescending(x=>PrefixLength(x.Mask))
                .ThenBy(x=>x.TotalDistance).ThenBy(x=>x.NextHop).ToList();
        }
        private static void WalkAdvertisement(TopologyDevice previous,string previousPort,TopologyDevice router,uint nextHop,string firstPort,
            long bottleneck,long cumulativeDelay,long rdBottleneck,long rdDelay,HashSet<string> visited,List<Candidate> output,NetworkTopologyData topology)
        {
            string address=previous.Cli.Running[previousPort].Address;
            var edge=Neighbors(router,topology).FirstOrDefault(n=>n.Peer==previous&&TopologyStaticRouting.Format(n.NextHop)==address);
            int start=output.Count;
            Walk(router,nextHop,firstPort,bottleneck,cumulativeDelay,rdBottleneck,rdDelay,visited,output,topology,edge.Local??"");
            var rejected=output.Skip(start).Where(c=>!TopologyEigrpControls.Permits(previous,previousPort,"in",c.Network,c.Mask)).ToHashSet();
            output.RemoveAll(c=>rejected.Contains(c));
        }
        private static void Walk(TopologyDevice router,uint nextHop,string firstPort,
            long bottleneck,long cumulativeDelay,long rdBottleneck,long rdDelay,
            HashSet<string> visited,List<Candidate> output,NetworkTopologyData topology,string incoming)
        {
            if(!visited.Add(router.Id))return;
            int outputStart=output.Count;
            try
            {
                if(router.Cli==null)return;
                foreach(var iface in router.Cli.Running)
                {
                    if(!Up(router,iface.Key,topology) || !Match(router,iface.Key,iface.Value.Address) ||
                       !TopologyStaticRouting.ParseIp(iface.Value.Address,out uint ip) ||
                       !TopologyStaticRouting.ParseMask(iface.Value.Mask,out uint mask))continue;
                    var totalBw=Math.Min(bottleneck,Bandwidth(iface.Value));
                    var reportedBw=rdBottleneck==0 ? Bandwidth(iface.Value) : Math.Min(rdBottleneck,Bandwidth(iface.Value));
                    output.Add(new Candidate{Network=ip&mask, Mask=mask,NextHop=nextHop,
                        Port=firstPort, Neighbor=router.Name,
                        TotalDistance=TopologyEigrpControls.Metric(totalBw,cumulativeDelay+Delay(iface.Value),router.Cli.RoutingFeatures.EigrpControls.Weights),
                        ReportedDistance=TopologyEigrpControls.Metric(reportedBw,rdDelay+Delay(iface.Value),router.Cli.RoutingFeatures.EigrpControls.Weights)});
                }
                if(visited.Count>=topology.Devices.Count || router.Cli.RoutingFeatures.EigrpStub)return;
                foreach(var edge in Neighbors(router,topology))
                {
                    if(visited.Contains(edge.Peer.Id))continue;
                    var cfg=router.Cli.Running[edge.Local];
                    WalkAdvertisement(router,edge.Local,edge.Peer,nextHop,firstPort,Math.Min(bottleneck,Bandwidth(cfg)),
                        cumulativeDelay+Delay(cfg),
                        rdBottleneck==0?Bandwidth(cfg):Math.Min(rdBottleneck,Bandwidth(cfg)),
                        rdDelay+Delay(cfg),visited,output,topology);
                }
            }
            finally
            {
                // The previous hop's interface is the neighbor-facing advertisement boundary.
                foreach(var summary in router.Cli.RoutingFeatures.EigrpSummaries.Where(x=>x.As==router.Cli.EigrpAs&&x.Port==incoming))
                {
                    TopologyStaticRouting.ParseIp(summary.Network,out uint network);TopologyStaticRouting.ParseMask(summary.Mask,out uint mask);
                    var matches=output.Skip(outputStart).Where(c=>c.Mask>=mask&&(c.Network&mask)==network).ToList();
                    if(matches.Count==0)continue;
                    foreach(var match in matches)output.Remove(match);
                    var best=matches.OrderBy(c=>c.TotalDistance).First();
                    output.Add(new Candidate{Network=network,Mask=mask,NextHop=best.NextHop,Port=best.Port,Neighbor=best.Neighbor,TotalDistance=best.TotalDistance,ReportedDistance=matches.Min(c=>c.ReportedDistance)});
                }
                var removed=output.Skip(outputStart).Where(c=>!TopologyEigrpControls.Permits(router,incoming,"out",c.Network,c.Mask)).ToHashSet();
                output.RemoveAll(c=>removed.Contains(c));
                visited.Remove(router.Id);
            }
        }
        internal static string ShowTopology(TopologyDevice source,NetworkTopologyData topology)
        {
            if(source.Cli?.EigrpEnabled!=true)return "EIGRP is not configured.";
            var entries=Topology(source,topology);
            if(entries.Count==0)return "No EIGRP topology entries.";
            var lines=new List<string>{"EIGRP-IPv4 AS "+source.Cli.EigrpAs+" topology (simulated)",
                "P = passive snapshot; CD = candidate metric; RD = reported distance",
                "Historic FD = locally remembered feasible distance (simplified DUAL)",
                "Destination        Via              CD          RD          Historic FD  Candidate"};
            foreach(var c in entries)
                lines.Add(string.Format("{0,-18} {1,-16} {2,-11} {3,-11} {4,-12} {5}",
                    TopologyStaticRouting.Format(c.Network)+"/"+PrefixLength(c.Mask),
                    TopologyStaticRouting.Format(c.NextHop),c.TotalDistance,
                    c.ReportedDistance,c.HistoricalFd,c.Status));
            return string.Join("\n",lines);
        }

        // R85a: deterministic per-neighbor topology instrumentation.
        // This deliberately does not claim to model reliable EIGRP packets.
        internal static string ShowNeighborAdvertisements(TopologyDevice source,NetworkTopologyData topology)
        {
            if(source.Cli?.EigrpEnabled!=true)return "EIGRP is not configured.";
            Topology(source,topology);
            var all=Histories.GetValue(topology,
                _=>new Dictionary<string,RouterHistory>(StringComparer.OrdinalIgnoreCase));
            if(!all.TryGetValue(source.Id,out var state)||state.Prefixes.Count==0)
                return "No EIGRP neighbor advertisements available.";
            var lines=new List<string>{
                "EIGRP per-neighbor advertisement snapshots (simulated; no packets exchanged)",
                "Destination        State     Via              RD          CD          Historical FD"};
            foreach(var entry in state.Prefixes.OrderBy(x=>x.Key.Network).ThenBy(x=>x.Key.Mask))
            {
                var prefix=TopologyStaticRouting.Format(entry.Key.Network)+"/"+PrefixLength(entry.Key.Mask);
                foreach(var n in entry.Value.Advertisements.OrderBy(x=>x.Key))
                    lines.Add(string.Format("{0,-18} {1,-9} {2,-16} {3,-11} {4,-11} {5}",
                        prefix,entry.Value.State,TopologyStaticRouting.Format(n.Key),
                        n.Value.ReportedDistance,n.Value.CompositeDistance,entry.Value.FeasibleDistance));
            }
            return string.Join("\n",lines);
        }

        // One deterministic logical reply delivery per explicit student command.
        // R85c will replace this with a scheduled virtual packet transport.
        internal static string StepDual(TopologyDevice source,NetworkTopologyData topology)
        {
            if(source.Cli?.EigrpEnabled!=true)return "EIGRP is not configured.";
            Topology(source,topology);
            var routers=Histories.GetValue(topology,
                _=>new Dictionary<string,RouterHistory>(StringComparer.OrdinalIgnoreCase));
            if(!routers.TryGetValue(source.Id,out var state))return "No DUAL state observed.";
            var active=state.Prefixes.Where(x=>x.Value.State=="ACTIVE" && x.Value.PendingReplies.Count>0)
                .OrderBy(x=>x.Key.Network).ThenBy(x=>x.Key.Mask).FirstOrDefault();
            if(active.Value==null)return "No outstanding logical DUAL replies.";
            var entry=active.Value;
            uint hop=entry.PendingReplies.OrderBy(x=>x).First();
            entry.PendingReplies.Remove(hop);
            string prefix=TopologyStaticRouting.Format(active.Key.Network)+"/"+PrefixLength(active.Key.Mask);
            state.Record("R "+prefix+" logical reply <- "+TopologyStaticRouting.Format(hop)+" (no packet exchange)");
            if(entry.PendingReplies.Count==0)
            {
                entry.State="PASSIVE";
                state.Record("P "+prefix+" all logical replies processed; PASSIVE");
            }
            return "Processed logical reply for "+prefix+" from "+TopologyStaticRouting.Format(hop)+
                "; remaining="+entry.PendingReplies.Count+" (no packet exchange).";
        }

        internal static string ShowDualPending(TopologyDevice source,NetworkTopologyData topology)
        {
            if(source.Cli?.EigrpEnabled!=true)return "EIGRP is not configured.";
            Topology(source,topology);
            var routers=Histories.GetValue(topology,
                _=>new Dictionary<string,RouterHistory>(StringComparer.OrdinalIgnoreCase));
            if(!routers.TryGetValue(source.Id,out var state))return "No DUAL state observed.";
            var lines=new List<string>{"Logical DUAL state (R85c3; sequenced virtual events, retries and SIA)",
                "Destination        State       Outstanding replies"};
            foreach(var item in state.Prefixes.OrderBy(x=>x.Key.Network).ThenBy(x=>x.Key.Mask))
            {
                string prefix=TopologyStaticRouting.Format(item.Key.Network)+"/"+PrefixLength(item.Key.Mask);
                string outstanding=item.Value.PendingReplies.Count==0?"-":string.Join(",",
                    item.Value.PendingReplies.OrderBy(x=>x).Select(TopologyStaticRouting.Format));
                lines.Add(string.Format("{0,-18} {1,-11} {2}",prefix,item.Value.State,outstanding));
            }
            return string.Join("\n",lines);
        }

        internal static string ShowDualEvents(TopologyDevice source,NetworkTopologyData topology)
        {
            if(source.Cli?.EigrpEnabled!=true)return "EIGRP is not configured.";
            // Force a topology observation before showing the journal.
            Topology(source,topology);
            var routers=Histories.GetValue(topology,
                _=>new Dictionary<string,RouterHistory>(StringComparer.OrdinalIgnoreCase));
            if(!routers.TryGetValue(source.Id,out var state) || state.Events.Count==0)
                return "No simulated DUAL transitions recorded.";
            return "Virtual EIGRP DUAL event journal (simulator events, not wire packets)\n"+
                string.Join("\n",state.Events);
        }

        // R61 uses exactly the same successor decision for the RIB and topology view.
        // This is an immediate converged-state educational solver; full DUAL
        // query/reply state transitions are not implemented.
        internal static IEnumerable<LearnedRoute> Learned(TopologyDevice source,
            NetworkTopologyData topology)
        {
            if(source.Cli?.EigrpEnabled!=true)yield break;
            // R85c2: route installation follows logical DUAL completion.
            // A successor chosen by the converged-state solver is a *candidate*
            // until all virtual replies are received. With no feasible successor,
            // suppress that internal EIGRP prefix in the RIB while ACTIVE.
            // Connected/local routes and external BGP redistribution are untouched.
            var candidates=Topology(source,topology);
            var byRouter=Histories.GetValue(topology,
                _=>new Dictionary<string,RouterHistory>(StringComparer.OrdinalIgnoreCase));
            if(!byRouter.TryGetValue(source.Id,out var history))yield break;
            var bestMetrics=candidates.Where(x=>x.Status=="SUCCESSOR").GroupBy(x=>(x.Network,x.Mask)).ToDictionary(g=>g.Key,g=>g.Min(x=>x.TotalDistance));
            foreach(var group in candidates.Where(x=>x.Status=="SUCCESSOR" || x.Status=="FEASIBLE SUCCESSOR" && bestMetrics.TryGetValue((x.Network,x.Mask),out long metric)&&x.TotalDistance<=metric*source.Cli.RoutingFeatures.EigrpVariance).GroupBy(x=>(x.Network,x.Mask)))
            foreach(var c in group.OrderBy(x=>x.TotalDistance).ThenBy(x=>x.NextHop).Take(source.Cli.RoutingFeatures.EigrpMaximumPaths))
            {
                if(history.Prefixes.TryGetValue((c.Network,c.Mask),out var entry) &&
                   entry.State!="PASSIVE")continue;
                yield return new LearnedRoute {Network=c.Network,Mask=c.Mask,
                    NextHop=c.NextHop,Port=c.Port,Metric=c.TotalDistance};
            }
        }

    }
}



