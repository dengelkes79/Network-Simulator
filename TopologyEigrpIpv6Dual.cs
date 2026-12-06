using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;

namespace CertExamStudio_V2._0;

internal static partial class TopologyEigrpIpv6
{
    private sealed record Peer(TopologyDevice Device, string LocalPort, string RemotePort, int Generation)
    {
        internal static Peer Of(Neighbor edge) =>
            new(edge.Remote.Device, edge.Local.Name, edge.Remote.Name, edge.Remote.Device.PowerGeneration);
    }

    private sealed class PrefixState(Route successor)
    {
        internal Route Successor = successor;
        internal long FeasibleDistance = successor.Metric;
        internal Exchange? Outstanding;
    }

    private sealed class PendingReply(double now)
    {
        internal double NextAttempt = now + 3;
        internal double NextSia = now + 6;
        internal double? SiaDeadline;
        internal int Attempts = 1;
        internal int SiaReplies;
    }

    private sealed record Exchange(double Started, Dictionary<Peer, PendingReply> Pending)
    {
        internal readonly HashSet<Peer> ReachableReplies = new();
    }

    internal static void SetReplyFault(NetworkTopologyData topology, TopologyDevice device, string fault) =>
        Observations.GetOrCreateValue(topology).Dual.SetFault(device, fault);

    private sealed class RouterState(TopologyDevice router)
    {
        private readonly int _asn = Settings(router).AutonomousSystem();
        private readonly int _generation = router.PowerGeneration;
        private readonly string _routerId = RouterId(router);
        internal readonly Dictionary<(IPAddress Network, int Length), PrefixState> Prefixes = new();

        internal bool Current(TopologyDevice device) =>
            _asn == Settings(device).AutonomousSystem() && _generation == device.PowerGeneration && _routerId == RouterId(device);
    }

    private static bool SameNextHop(Route a, Route b) => a.Port == b.Port && a.NextHop.Equals(b.NextHop);

    private static bool CanUse(PrefixState history, Route candidate) =>
        candidate.Reported < history.FeasibleDistance ||
        (SameNextHop(history.Successor, candidate) && candidate.Metric <= history.Successor.Metric);

    private static RouterState? History(NetworkTopologyData topology, TopologyDevice device) =>
        Observations.TryGetValue(topology, out var observation) ? observation.Dual.Get(device) : null;

    private static IEnumerable<Route> SelectedRoutes(NetworkTopologyData topology, TopologyDevice device,
        ILookup<(IPAddress Network, int Length), Route> candidates)
    {
        var history = History(topology, device);
        foreach (var group in candidates)
        {
            var route = group.First();
            var entry = history?.Prefixes.GetValueOrDefault(group.Key);
            if (entry == null || (entry.Outstanding == null && CanUse(entry, route))) yield return route;
        }
    }

    private static IEnumerable<string> TopologyLines(NetworkTopologyData topology, Graph graph, TopologyDevice device)
    {
        foreach (var port in graph.Ports[device])
            if (Prefix(port.Config.Ipv6Address) is { } prefix)
                yield return $"P {prefix.Network}/{prefix.Length}, via Connected, {port.Name}";

        var candidates = graph.Candidates(device);
        var history = History(topology, device);
        var keys = candidates.Select(group => group.Key)
            .Concat(history?.Prefixes.Keys.AsEnumerable() ?? Enumerable.Empty<(IPAddress Network, int Length)>())
            .Distinct().OrderBy(prefix => prefix.Network.ToString(), StringComparer.Ordinal).ThenBy(prefix => prefix.Length);
        foreach (var key in keys)
        {
            var entry = history?.Prefixes.GetValueOrDefault(key);
            if (entry?.Outstanding is { } exchange)
            {
                yield return $"A {key.Network}/{key.Length}, {exchange.Pending.Count} replies pending, FD {entry.FeasibleDistance}; " +
                    string.Join(", ", exchange.Pending.Keys.Select(peer => peer.Device.DisplayHostname));
                continue;
            }

            var best = candidates[key].FirstOrDefault();
            if (best == null || (entry != null && !CanUse(entry, best))) continue;
            long fd = entry == null ? best.Metric : Math.Min(entry.FeasibleDistance, best.Metric);
            yield return $"P {best.Prefix}, via {best.NextHop} ({best.Metric}/{best.Reported}), {best.Port}, FD {fd}";
            foreach (var backup in candidates[key].Skip(1))
            {
                string status = backup.Reported < fd ? "feasible successor" : "non-feasible";
                yield return $"  via {backup.NextHop} ({backup.Metric}/{backup.Reported}), {backup.Port}, {status}";
            }
        }
    }

    private sealed class DualState
    {
        // Accelerated simulation clock for the regression lab.
        private const double RetrySeconds = 2;
        private const double SiaInterval = 6;
        private const double SiaReplyTimeout = 3;
        private const int MaxSiaReplies = 3;
        private readonly Dictionary<TopologyDevice, RouterState> _routers = new();
        private readonly Dictionary<TopologyDevice, (int Generation, string Mode)> _faults = new();
        private readonly Dictionary<(TopologyDevice Device, Peer Peer), double> _resetUntil = new();
        private double _now;

        internal void SetFault(TopologyDevice device, string fault)
        {
            if (fault == "off") _faults.Remove(device);
            else _faults[device] = (device.PowerGeneration, fault);
        }

        internal void AdvanceClock(NetworkTopologyData topology, double now)
        {
            _now = now;
            foreach (var entry in _resetUntil.Where(item => now >= item.Value).ToArray())
                _resetUntil.Remove(entry.Key);
            foreach (var device in _faults.Keys.Where(device => !topology.Devices.Contains(device)).ToArray())
                _faults.Remove(device);
        }

        internal bool Resetting(Neighbor edge) =>
            _resetUntil.TryGetValue((edge.Local.Device, Peer.Of(edge)), out var ends) && _now < ends;

        private string Fault(TopologyDevice device) =>
            _faults.TryGetValue(device, out var fault) && fault.Generation == device.PowerGeneration ? fault.Mode : "";

        internal RouterState? Get(TopologyDevice device) =>
            _routers.TryGetValue(device, out var history) && history.Current(device) ? history : null;

        internal Dictionary<(TopologyDevice Device, string Prefix), Route> Update(
            NetworkTopologyData topology, Graph graph, double now)
        {
            var installed = new Dictionary<(TopologyDevice Device, string Prefix), Route>();
            foreach (var device in _routers.Keys.Where(device => !topology.Devices.Contains(device) || !Active(device)).ToArray())
                _routers.Remove(device);

            foreach (var device in topology.Devices.Where(Active))
            {
                var history = Get(device) ?? (_routers[device] = new(device));
                var candidates = graph.Candidates(device);
                var connected = graph.Connected(device).ToHashSet();
                var peers = graph.Neighbors[device].Where(edge => Settings(edge.Remote.Device).StubMode.Length == 0)
                    .ToDictionary(Peer.Of);
                var prefixes = candidates.Select(group => group.Key).Concat(history.Prefixes.Keys).Distinct().ToArray();
                var learned = new List<Route>();
                foreach (var prefix in prefixes)
                {
                    if (connected.Contains(prefix))
                    {
                        history.Prefixes.Remove(prefix);
                        continue;
                    }
                    var selected = AdvancePrefix(topology, graph, device, history, prefix, candidates[prefix], peers, now);
                    if (selected != null) learned.Add(selected);
                }
                foreach (var route in learned.Concat(graph.Discards(device, learned)))
                    installed[(device, route.Prefix)] = route;
            }
            return installed;
        }

        private Route? AdvancePrefix(NetworkTopologyData topology, Graph graph, TopologyDevice device,
            RouterState history, (IPAddress Network, int Length) key, IEnumerable<Route> routes,
            Dictionary<Peer, Neighbor> peers, double now)
        {
            var best = routes.FirstOrDefault();
            string prefix = $"{key.Network}/{key.Length}";
            if (!history.Prefixes.TryGetValue(key, out var entry))
            {
                if (best != null) history.Prefixes.Add(key, new(best));
                return best;
            }

            if (entry.Outstanding is { } exchange)
            {
                foreach (var (peer, pending) in exchange.Pending.ToArray())
                {
                    if (!peers.TryGetValue(peer, out var edge) || Resetting(edge))
                    {
                        exchange.Pending.Remove(peer);
                        Record(topology, device, $"{prefix} pending peer {peer.Device.DisplayHostname} went down");
                        continue;
                    }
                    var reverse = graph.Neighbors[peer.Device].Single(other => other.Local.Name == peer.RemotePort &&
                        other.Remote.Device == device && other.Remote.Name == peer.LocalPort);
                    string fault = Fault(peer.Device);
                    if (now >= pending.NextAttempt)
                    {
                        if (fault is not ("reply" or "all") && (fault != "first" || pending.Attempts > 1))
                        {
                            var candidate = routes.FirstOrDefault(route => route.Port == edge.Local.Name &&
                                route.NextHop.Equals(edge.Remote.LinkLocal));
                            Observe(topology, reverse, "Reply", prefix,
                                candidate == null ? " (unreachable)" : $" (RD {candidate.Reported})");
                            if (candidate != null) exchange.ReachableReplies.Add(peer);
                            exchange.Pending.Remove(peer);
                            continue;
                        }
                        Observe(topology, edge, "Query retry", prefix, $" (attempt {++pending.Attempts})");
                        pending.NextAttempt = now + RetrySeconds;
                    }

                    if (pending.SiaDeadline is { } deadline && now >= deadline)
                    {
                        Record(topology, device, $"{prefix} stuck-in-active; resetting {peer.Device.DisplayHostname} " +
                            $"on {edge.Local.Name} after {now - exchange.Started:0.0}s");
                        _resetUntil[(device, peer)] = now + 5;
                        _resetUntil[(peer.Device, Peer.Of(reverse))] = now + 5;
                        exchange.Pending.Remove(peer);
                        continue;
                    }

                    if (pending.SiaDeadline == null && now >= pending.NextSia)
                    {
                        Observe(topology, edge, "SIA-Query", prefix);
                        if (fault != "all" && pending.SiaReplies < MaxSiaReplies)
                        {
                            pending.SiaReplies++;
                            Observe(topology, reverse, "SIA-Reply", prefix, " (still Active)");
                            pending.NextSia = now + SiaInterval;
                        }
                        else pending.SiaDeadline = now + SiaReplyTimeout;
                    }
                }
                if (exchange.Pending.Count > 0) return null;

                best = routes.FirstOrDefault(route => peers.Any(pair => !Resetting(pair.Value) &&
                    route.Port == pair.Value.Local.Name && route.NextHop.Equals(pair.Value.Remote.LinkLocal) &&
                    exchange.ReachableReplies.Contains(pair.Key)));
                if (best == null) history.Prefixes.Remove(key);
                else history.Prefixes[key] = new(best);
                Record(topology, device, $"{prefix} ACTIVE -> PASSIVE; " +
                    (best == null ? "destination unreachable" : $"successor via {best.NextHop}, {best.Port}"));
                return best;
            }

            if (best != null && CanUse(entry, best))
            {
                if (!SameNextHop(entry.Successor, best))
                    Record(topology, device, $"{prefix} feasible successor via {best.NextHop}, {best.Port}; stays PASSIVE");
                entry.Successor = best;
                entry.FeasibleDistance = Math.Min(entry.FeasibleDistance, best.Metric);
                return best;
            }

            if (peers.Count == 0)
            {
                history.Prefixes.Remove(key);
                return null;
            }

            entry.Outstanding = new(now, peers.Keys.ToDictionary(peer => peer, _ => new PendingReply(now)));
            Record(topology, device, $"{prefix} PASSIVE -> ACTIVE; waiting for {peers.Count} replies");
            foreach (var edge in peers.Values) Observe(topology, edge, "Query", prefix);
            return null;
        }

        private static void Observe(NetworkTopologyData topology, Neighbor edge, string type, string prefix, string suffix = "")
        {
            Record(topology, edge.Local.Device, $"{type} {prefix} -> {edge.Remote.Device.DisplayHostname}{suffix}");
            TopologyVlans.Observe(topology, edge.Path, "EIGRP-IPv6", edge.Local.LinkLocal.ToString(),
                edge.Remote.LinkLocal.ToString(), $"DUAL {type} {prefix}{suffix}");
        }

        private static void Record(NetworkTopologyData topology, TopologyDevice device, string detail) =>
            ProtocolEventJournal.Record(topology, device, "EIGRP-IPv6", $"DUAL {detail}");
    }
}
