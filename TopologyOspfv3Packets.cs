using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Runtime.CompilerServices;

namespace CertExamStudio_V2._0;

internal static partial class TopologyOspfv3
{
    private static readonly ConditionalWeakTable<NetworkTopologyData, PacketRuntime> PacketStates = new();

    private static bool PacketEnabled(NetworkTopologyData topology) =>
        topology.Devices.Any(device => device.Cli.RoutingFeatures.Ospfv3.PacketSimulation);

    private static PacketRuntime? Packets(NetworkTopologyData topology) =>
        PacketEnabled(topology) ? PacketStates.GetOrCreateValue(topology) : null;

    internal static void TickPackets(NetworkTopologyData topology, double now)
    {
        if (PacketEnabled(topology)) PacketStates.GetOrCreateValue(topology).Tick(topology, now);
        else PacketStates.Remove(topology);
    }

    internal static string DropPackets(NetworkTopologyData topology, TopologyDevice sender, string kind, int count)
    {
        if (!PacketEnabled(topology)) return "% Enable OSPFv3 packet simulation first.";
        PacketStates.GetOrCreateValue(topology).SetDrop(sender, kind, count);
        return $"OSPFv3 simulated {kind} drops armed: {count}.";
    }

    private sealed class PacketRuntime
    {
        private sealed record SessionKey(LanIdentity Local, LanIdentity Remote, int Hello, int Dead,
            IPAddress? Source, IPAddress? Destination);
        private sealed record LsaKey(TopologyDevice Origin, uint Area);
        private sealed record Prefix(System.Net.IPAddress Network, int Length, int Cost);
        private sealed record Arc(SessionKey Key, int Cost);
        private sealed record Lsa(LsaKey Key, long Sequence, Prefix[] Prefixes, Arc[] Links, bool Withdrawn = false);

        private sealed class Session
        {
            internal double LastHello = double.NegativeInfinity;
            internal double NextHello = double.NegativeInfinity;
            internal string State = "DOWN";
            internal readonly Dictionary<LsaKey, long> Acknowledged = new();
            internal readonly Dictionary<LsaKey, (long Sequence, double Due)> Pending = new();
        }

        private readonly Dictionary<SessionKey, Session> _sessions = new();
        private readonly Dictionary<LsaKey, Lsa> _originated = new();
        private readonly Dictionary<TopologyDevice, Dictionary<LsaKey, Lsa>> _databases = new();
        private readonly Dictionary<(TopologyDevice, string), int> _drops = new();
        private readonly Dictionary<TopologyDevice, int> _powerGenerations = new();
        private long _sequence;

        private static SessionKey Key(Neighbor edge) => new(Identity(edge.Local), Identity(edge.Remote),
            Hello(edge.Local), Dead(edge.Local), edge.Virtual?.Source, edge.Virtual?.Destination);
        private static SessionKey Reverse(SessionKey key) =>
            new(key.Remote, key.Local, key.Hello, key.Dead, key.Destination, key.Source);
        private Dictionary<LsaKey, Lsa> Database(TopologyDevice device)
        {
            if (!_databases.TryGetValue(device, out var database)) _databases.Add(device, database = new());
            return database;
        }

        internal string State(Neighbor edge) => _sessions.TryGetValue(Key(edge), out var session) ? session.State : "DOWN";

        internal IEnumerable<(System.Net.IPAddress Network, int Length, int Cost)> Prefixes(
            TopologyDevice receiver, TopologyDevice origin, uint area) =>
            _databases.TryGetValue(receiver, out var db) && db.TryGetValue(new(origin, area), out var lsa) && !lsa.Withdrawn
                ? lsa.Prefixes.Select(prefix => (prefix.Network, prefix.Length, prefix.Cost))
                : Enumerable.Empty<(System.Net.IPAddress, int, int)>();

        internal int? LinkCost(TopologyDevice receiver, Neighbor edge)
        {
            if (!_databases.TryGetValue(receiver, out var db)) return null;
            var key = Key(edge);
            return FindArc(db, Reverse(key)) != null ? FindArc(db, key)?.Cost : null;
        }

        private static Arc? FindArc(Dictionary<LsaKey, Lsa> db, SessionKey key) =>
            db.TryGetValue(new(key.Local.Device, key.Local.Area), out var lsa) && !lsa.Withdrawn
                ? lsa.Links.FirstOrDefault(link => link.Key == key) : null;

        internal void SetDrop(TopologyDevice sender, string kind, int count)
        {
            if (count == 0) _drops.Remove((sender, kind));
            else _drops[(sender, kind)] = count;
        }

        internal string ShowDatabase(TopologyDevice device)
        {
            var rows = Database(device).Values.Where(lsa => !lsa.Withdrawn)
                .OrderBy(lsa => lsa.Key.Area).ThenBy(lsa => Id(lsa.Key.Origin), StringComparer.Ordinal)
                .Select(lsa => $"Area {TopologyStaticRouting.Format(lsa.Key.Area)} Router {Id(lsa.Key.Origin)} " +
                    $"sequence {lsa.Sequence} links {lsa.Links.Length} prefixes " +
                    string.Join(", ", lsa.Prefixes.Select(prefix => $"{prefix.Network}/{prefix.Length}")));
            return string.Join("\n", rows.Prepend("OSPFv3 learned area LSDB (internal packet simulation)"));
        }

        internal string ShowPending(TopologyDevice device)
        {
            var rows = _sessions.Where(entry => entry.Key.Local.Device == device)
                .SelectMany(entry => entry.Value.Pending.Select(item =>
                    $"Peer {entry.Key.Remote.RouterId}, Area {TopologyStaticRouting.Format(item.Key.Area)}, " +
                    $"origin {Id(item.Key.Origin)}, sequence {item.Value.Sequence}"));
            return string.Join("\n", rows.DefaultIfEmpty("No pending OSPFv3 acknowledgments."));
        }

        private static void Change(NetworkTopologyData topology, SessionKey key, Session session, string state)
        {
            if (session.State == state) return;
            ProtocolEventJournal.Record(topology, key.Local.Device, "OSPFv3",
                $"Area {TopologyStaticRouting.Format(key.Local.Area)} {key.Local.Port}, neighbor {key.Remote.RouterId}: {session.State} -> {state}");
            LogAdjacency(topology, key.Local.Device, key.Local.PowerGeneration, key.Local.Process,
                key.Remote.RouterId, key.Local.Port, session.State, state);
            session.State = state;
        }

        private bool Transmit(NetworkTopologyData topology, Neighbor edge, string kind, string description)
        {
            var sender = edge.Local.Device;
            string src = TopologyIpv6StaticForwarding.LinkLocal(sender, edge.Local.Name).ToString();
            string dst = kind == "hello" ? "ff02::5" :
                TopologyIpv6StaticForwarding.LinkLocal(edge.Remote.Device, edge.Remote.Name).ToString();
            description += $"; Area {TopologyStaticRouting.Format(edge.Local.Config.Ospfv3Area)}";
            if (_drops.TryGetValue((sender, kind), out int count))
            {
                SetDrop(sender, kind, count - 1);
                ProtocolEventJournal.Record(topology, sender, "OSPFv3",
                    $"{description}; simulated drop toward {Id(edge.Remote.Device)} on {edge.Local.Name}");
                return false;
            }
            if (edge.Virtual is { } transit)
                ObserveVirtual(topology, transit, description);
            else if (edge.BroadcastPath is { } path)
                TopologyVlans.Observe(topology, path, "OSPFv3", src, dst, description);
            else
                SimulatedSpanJournal.Observe(topology, sender, edge.Local.Name, edge.Remote.Device, edge.Remote.Name,
                    "OSPFv3", src, dst, description + "; simulated");
            return true;
        }

        internal void Tick(NetworkTopologyData topology, double now)
        {
            foreach (var device in topology.Devices)
            {
                if (_powerGenerations.TryGetValue(device, out int generation) && generation != device.PowerGeneration)
                {
                    _databases.Remove(device);
                    foreach (var key in _originated.Keys.Where(key => key.Origin == device).ToArray())
                        _originated.Remove(key);
                    foreach (var key in _drops.Keys.Where(key => key.Item1 == device).ToArray())
                        _drops.Remove(key);
                }
                _powerGenerations[device] = device.PowerGeneration;
            }

            var graph = new AreaGraph(topology, this);
            var links = graph.Links.Where(TimersMatch).ToDictionary(Key);
            foreach (var key in _sessions.Keys.Where(key => !links.ContainsKey(key)).ToArray())
            {
                Change(topology, key, _sessions[key], "DOWN");
                _sessions.Remove(key);
            }
            foreach (var key in links.Keys)
                _sessions.TryAdd(key, new());

            foreach (var (key, edge) in links)
            {
                var session = _sessions[key];
                if (now - session.LastHello < Dead(edge.Local) || session.State == "DOWN") continue;
                Reset(topology, key, session);
                var reverse = Reverse(key);
                Reset(topology, reverse, _sessions[reverse]);
            }

            // Every Hello describes the sender's actual view before this tick's deliveries.
            var seen = _sessions.Where(pair => !double.IsNegativeInfinity(pair.Value.LastHello))
                .Select(pair => pair.Key).ToHashSet();
            foreach (var (key, edge) in links)
            {
                var sender = _sessions[key];
                if (now < sender.NextHello) continue;
                sender.NextHello = now + Hello(edge.Local);
                string lan = graph.BroadcastRoles.TryGetValue(edge.Local, out var roles) ? $"; {roles.Description}" : "";
                bool listsPeer = seen.Contains(key);
                if (!Transmit(topology, edge, "hello",
                    $"Hello; router ID {Id(edge.Local.Device)}; interval {Hello(edge.Local)}/{Dead(edge.Local)}; " +
                    $"E-bit {(key.Local.Type == AreaType.Normal ? 1 : 0)}; N-bit {(key.Local.Type == AreaType.Nssa ? 1 : 0)}; " +
                    $"neighbor listed {(listsPeer ? "yes" : "no")}{lan}")) continue;
                var reverse = Reverse(key);
                var receiver = _sessions[reverse];
                receiver.LastHello = now;
                if (receiver.State == "DOWN") Change(topology, reverse, receiver, "INIT");
                if (listsPeer && receiver.State == "INIT") Change(topology, reverse, receiver, "2-WAY");
            }

            Originate(graph);
            foreach (var (key, edge) in links)
            {
                var reverse = Reverse(key);
                if (CompareEndpoints(key) > 0) continue;
                var local = _sessions[key];
                var remote = _sessions[reverse];
                var other = links[reverse];
                if (edge.State != "FULL")
                {
                    if (local.State is "EXSTART" or "EXCHANGE" or "LOADING" or "FULL")
                        ClearExchange(topology, key, local);
                    if (remote.State is "EXSTART" or "EXCHANGE" or "LOADING" or "FULL")
                        ClearExchange(topology, reverse, remote);
                    continue;
                }

                if (local.State != remote.State) continue;
                switch (local.State)
                {
                    case "2-WAY":
                        Change(topology, key, local, "EXSTART");
                        Change(topology, reverse, remote, "EXSTART");
                        break;
                    case "EXSTART":
                        Transmit(topology, edge, "dd", "DBD; negotiation");
                        Transmit(topology, other, "dd", "DBD; negotiation");
                        Change(topology, key, local, "EXCHANGE");
                        Change(topology, reverse, remote, "EXCHANGE");
                        break;
                    case "EXCHANGE":
                        SendSummary(topology, edge, other);
                        SendSummary(topology, other, edge);
                        Change(topology, key, local, "LOADING");
                        Change(topology, reverse, remote, "LOADING");
                        break;
                    case "LOADING":
                    case "FULL":
                        bool first = Flood(topology, edge, other, local, now);
                        bool second = Flood(topology, other, edge, remote, now);
                        if (local.State == "LOADING" && first && second)
                        {
                            Change(topology, key, local, "FULL");
                            Change(topology, reverse, remote, "FULL");
                        }
                        break;
                }
            }

            foreach (var device in _powerGenerations.Keys.Where(device => !topology.Devices.Contains(device)).ToArray())
            {
                _databases.Remove(device);
                _powerGenerations.Remove(device);
            }
        }

        private static int CompareEndpoints(SessionKey key)
        {
            int device = string.CompareOrdinal(key.Local.Device.Id, key.Remote.Device.Id);
            return device != 0 ? device : string.CompareOrdinal(key.Local.Port, key.Remote.Port);
        }

        private static void Reset(NetworkTopologyData topology, SessionKey key, Session session)
        {
            Change(topology, key, session, "DOWN");
            session.LastHello = session.NextHello = double.NegativeInfinity;
            session.Pending.Clear();
            session.Acknowledged.Clear();
        }

        private static void ClearExchange(NetworkTopologyData topology, SessionKey key, Session session)
        {
            Change(topology, key, session, "2-WAY");
            session.Pending.Clear();
            session.Acknowledged.Clear();
        }

        private void Originate(AreaGraph graph)
        {
            var usable = graph.Links.Where(edge =>
            {
                if (Full(edge)) return true;
                if (edge.State != "2-WAY" || !graph.BroadcastRoles.TryGetValue(edge.Local, out var roles) ||
                    roles.Dr is not { } dr) return false;
                return graph.Links.Any(link => link.Local == edge.Local && link.Remote == dr && Full(link)) &&
                    graph.Links.Any(link => link.Local == edge.Remote && link.Remote == dr && Full(link));
            }).ToLookup(edge => (edge.Local.Device, edge.Local.Config.Ospfv3Area));
            var live = new HashSet<LsaKey>();
            foreach (var area in graph.AreaKeys)
            {
                var key = new LsaKey(area.Device, area.Area);
                live.Add(key);
                var prefixes = graph.AreaPorts[area].OrderBy(port => port.Name, StringComparer.Ordinal)
                    .Select(port => new Prefix(port.Network, port.Length, port.Cost)).ToArray();
                var links = usable[area].Select(edge => new Arc(Key(edge), edge.Local.Cost)).ToArray();
                if (_originated.TryGetValue(key, out var previous) && !previous.Withdrawn &&
                    previous.Prefixes.SequenceEqual(prefixes) && previous.Links.ToHashSet().SetEquals(links)) continue;
                Publish(new(key, ++_sequence, prefixes, links));
            }
            foreach (var previous in _originated.Values.Where(lsa => !lsa.Withdrawn && !live.Contains(lsa.Key)).ToArray())
                Publish(new(previous.Key, ++_sequence, Array.Empty<Prefix>(), Array.Empty<Arc>(), true));
        }

        internal bool Full(Neighbor edge) =>
            State(edge) == "FULL" && _sessions.TryGetValue(Reverse(Key(edge)), out var peer) && peer.State == "FULL";

        private void Publish(Lsa lsa)
        {
            _originated[lsa.Key] = lsa;
            Database(lsa.Key.Origin)[lsa.Key] = lsa;
        }

        private IEnumerable<Lsa> Summary(Neighbor edge) =>
            Database(edge.Local.Device).Values.Where(lsa => lsa.Key.Area == edge.Local.Config.Ospfv3Area);

        private void SendSummary(NetworkTopologyData topology, Neighbor edge, Neighbor reverse)
        {
            var remote = Database(edge.Remote.Device);
            var offered = Summary(edge).ToArray();
            Transmit(topology, edge, "dd", $"DBD; {offered.Length} LSA headers");
            int missing = offered.Count(lsa => !remote.TryGetValue(lsa.Key, out var item) || item.Sequence < lsa.Sequence);
            if (missing > 0) Transmit(topology, reverse, "lsr", $"LSR; {missing} requested LSAs");
        }

        private bool Flood(NetworkTopologyData topology, Neighbor edge, Neighbor reverse, Session session, double now)
        {
            var receiver = Database(edge.Remote.Device);
            bool synchronized = true;
            foreach (var lsa in Summary(edge).ToArray())
            {
                if (session.Acknowledged.GetValueOrDefault(lsa.Key) >= lsa.Sequence) continue;
                bool pending = session.Pending.TryGetValue(lsa.Key, out var sent) && sent.Sequence == lsa.Sequence;
                if (pending && now < sent.Due)
                {
                    synchronized = false;
                    continue;
                }
                session.Pending[lsa.Key] = (lsa.Sequence, now + Retransmit(edge.Local));
                string detail = $"origin {Id(lsa.Key.Origin)}; sequence {lsa.Sequence}" + (lsa.Withdrawn ? "; withdrawn" : "");
                if (pending)
                    ProtocolEventJournal.Record(topology, edge.Local.Device, "OSPFv3",
                        $"LSU retransmission to {Id(edge.Remote.Device)} on {edge.Local.Name}; {detail}");
                if (!Transmit(topology, edge, "lsu", $"LSU{(pending ? " retransmission" : "")}; {detail}"))
                {
                    synchronized = false;
                    continue;
                }
                if (!receiver.TryGetValue(lsa.Key, out var existing) || existing.Sequence < lsa.Sequence)
                {
                    receiver[lsa.Key] = lsa;
                    ProtocolEventJournal.Record(topology, edge.Remote.Device, "OSPFv3",
                        $"LSDB installed; SPF inputs updated; {detail}");
                }
                if (!Transmit(topology, reverse, "lsack", $"LSAck; {detail}"))
                {
                    synchronized = false;
                    continue;
                }
                session.Pending.Remove(lsa.Key);
                session.Acknowledged[lsa.Key] = lsa.Sequence;
            }
            return synchronized;
        }
    }
}
