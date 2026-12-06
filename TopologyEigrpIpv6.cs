using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Net;
using System.Runtime.CompilerServices;
using System.Text;

namespace CertExamStudio_V2._0;

public sealed record EigrpIpv6Filter(string Name, string Direction, string Port);

public sealed class TopologyEigrpIpv6Settings
{
    public bool RedistributeStatic { get; set; }
    internal bool ImportsStatic => RedistributeStatic || StaticImportMap.Length > 0;
    public string StaticImportMap { get; set; } = "";
    public string? IsisImportTag { get; set; }
    public string IsisImportMap { get; set; } = "";
    public string Ospfv3ImportProcess { get; set; } = "";
    public string Ospfv3ImportMap { get; set; } = "";
    public string RipngImportProcess { get; set; } = "";
    public string RipngImportMap { get; set; } = "";
    public int BgpImportAsn { get; set; }
    public string BgpImportMap { get; set; } = "";
    public List<EigrpIpv6Filter> Filters { get; set; } = new();
    public int Asn { get; set; }
    public bool Classic { get; set; }
    public Dictionary<string, int> ClassicBindings { get; set; } = new(StringComparer.OrdinalIgnoreCase);
    public string NxosInstance { get; set; } = "";
    public bool NxosIpv6Family { get; set; }

    internal int AutonomousSystem() => Asn != 0 ? Asn :
        int.TryParse(NxosInstance, out int asn) && asn is >= 1 and <= 65535 ? asn : 0;
    public string RouterId { get; set; } = "";
    public Dictionary<string, List<string>> Summaries { get; set; } = new(StringComparer.OrdinalIgnoreCase);
    public string StubMode { get; set; } = "";
    public bool Shutdown { get; set; }
    public bool LogNeighborChanges { get; set; } = true;
    public Dictionary<string, TopologyEigrpAuthInterface> Authentication { get; set; } = new(StringComparer.OrdinalIgnoreCase);
    public Dictionary<string, bool> Passive { get; set; } = new(StringComparer.OrdinalIgnoreCase);
}

internal static partial class TopologyEigrpIpv6
{
    private const long WideScale = 65536;
    private const int RibScale = 128;
    internal const int Distance = 90;
    private const string Multicast = "ff02::a";

    private sealed record Port(TopologyDevice Device, string Name, TopologyCliInterface Config, bool Passive)
    {
        internal int Bandwidth => Config.EigrpBandwidthKbps ?? 1000000;
        internal long Latency => Config.EigrpDelayTensUsec.HasValue || Bandwidth <= 1000000
            ? (Config.EigrpDelayTensUsec ?? 10) * WideScale
            : 10000000L * WideScale / (10 * Bandwidth);
        internal IPAddress LinkLocal => TopologyIpv6StaticForwarding.LinkLocal(Device, Name);
    }

    private sealed record Neighbor(Port Local, Port Remote, List<TopologyVlans.Edge> Path);
    private sealed record Adjacency(TopologyDevice Device, string Port, IPAddress Peer, int Asn,
        string RouterId, int Generation, int PeerGeneration);
    private sealed record Candidate(TopologyDevice Device, int Bandwidth, long Delay);
    internal sealed record Route(IPAddress Network, int Length, string Port, IPAddress NextHop, long Metric, long Reported, bool External = false)
    {
        internal string Prefix => $"{Network}/{Length}";
        internal long RibMetric => Metric / RibScale;
        internal int AdministrativeDistance => External ? 170 : Distance;
    }

    private sealed class Observation
    {
        internal HashSet<Adjacency> Neighbors = new();
        internal Dictionary<(TopologyDevice Device, string Prefix), Route> Routes = new();
        internal readonly Queue<(long Sequence, TopologyDevice Device, int Generation, string Message)> Logs = new();
        internal long Sequence;
        internal readonly DualState Dual = new();
        internal double NextHello = double.NegativeInfinity;
    }

    private static readonly ConditionalWeakTable<NetworkTopologyData, Observation> Observations = new();

    private static TopologyEigrpIpv6Settings Settings(TopologyDevice device) => device.Cli.RoutingFeatures.EigrpIpv6;

    internal static bool NxosRoutedPort(string name, TopologyCliInterface port) =>
        port.RoutedPort || name.StartsWith("Loopback", StringComparison.OrdinalIgnoreCase) ||
        name.StartsWith("Vlan", StringComparison.OrdinalIgnoreCase);

    private static bool Bound(TopologyDevice device, string name, TopologyCliInterface port) =>
        TopologyOspfv3.Nexus(device)
            ? port.NxosEigrpIpv6Instance == Settings(device).NxosInstance && NxosRoutedPort(name, port)
            : !Settings(device).Classic || Settings(device).ClassicBindings.GetValueOrDefault(name) == Settings(device).Asn;

    private static string RouterId(TopologyDevice device)
    {
        var settings = Settings(device);
        if (!settings.Classic || settings.RouterId.Length > 0) return settings.RouterId;
        uint loopback = 0;
        uint physical = 0;
        foreach (var (name, port) in device.Cli.Running)
        {
            if (!port.AdminUp || port.Vrf.Length != 0 || !TopologyStaticRouting.ParseIp(port.Address, out uint address))
                continue;
            if (name.StartsWith("Loopback", StringComparison.OrdinalIgnoreCase)) loopback = Math.Max(loopback, address);
            else physical = Math.Max(physical, address);
        }
        uint selected = loopback != 0 ? loopback : physical;
        return selected == 0 ? "" : TopologyStaticRouting.Format(selected);
    }

    private static bool Active(TopologyDevice device)
    {
        var settings = Settings(device);
        bool enabled = TopologyOspfv3.Nexus(device)
            ? settings.NxosIpv6Family && settings.NxosInstance.Length > 0 && device.Cli.RoutingFeatures.NxosFeatures.Contains("eigrp")
            : device.Kind == "Router" && device.Cli.Ipv6UnicastRouting;
        return enabled && TopologyDevicePower.Ready(device) && settings.AutonomousSystem() > 0 &&
            RouterId(device).Length > 0 && !settings.Shutdown;
    }

    private static TopologyEigrpAuthInterface Authentication(Port port)
    {
        var profiles = Settings(port.Device).Authentication;
        return profiles.GetValueOrDefault(port.Name) ?? profiles.GetValueOrDefault("default") ?? new();
    }

    private static bool Passive(TopologyDevice device, string port) =>
        port.StartsWith("Loopback", StringComparison.OrdinalIgnoreCase) ||
        Settings(device).Passive.GetValueOrDefault(port, Settings(device).Passive.GetValueOrDefault("default"));

    private static (IPAddress Network, int Length)? Prefix(string address)
    {
        if (!TopologyIsisRouting.ParseIpv6Address(address, out var ip, out int length) ||
            ip.IsIPv6LinkLocal || ip.IsIPv6Multicast || ip.Equals(IPAddress.IPv6Any)) return null;
        return (IsisLeafCodec.Ipv6Network(ip.GetAddressBytes(), length), length);
    }

    private readonly record struct Summary(IPAddress Network, int Length)
    {
        internal bool Covers(IPAddress address, int length) =>
            length > Length && TopologyIpv6StaticForwarding.OnLink(address, Network, Length);
    }

    private sealed class Graph
    {
        internal readonly ILookup<TopologyDevice, Port> Ports;
        internal readonly ILookup<TopologyDevice, Neighbor> Neighbors;

        private readonly Dictionary<Port, Summary[]> _summaries = new();
        private readonly bool _hasTransitSummary;
        internal bool HasFilters { get; }
        private readonly NetworkTopologyData _topology;

        internal Graph(NetworkTopologyData topology)
        {
            _topology = topology;
            var ports = topology.Devices.Where(Active)
                .SelectMany(device => device.Cli.Running
                    .Where(entry => entry.Value.Vrf.Length == 0 && Bound(device, entry.Key, entry.Value) &&
                        (entry.Value.Ipv6LinkLocalEnabled || entry.Value.Ipv6LinkLocalAddress.Length > 0 || Prefix(entry.Value.Ipv6Address).HasValue) &&
                        TopologyLinkRuntime.IsIpMapPortOperational(topology, device, entry.Key))
                    .Select(entry => new Port(device, entry.Key, entry.Value, Passive(device, entry.Key))))
                .ToArray();
            Ports = ports.ToLookup(port => port.Device);
            foreach (var port in ports)
            {
                if (!Settings(port.Device).Summaries.TryGetValue(port.Name, out var configured)) continue;
                var summaries = new List<Summary>();
                foreach (var text in configured)
                {
                    if (!TopologyIpv6StaticForwarding.Prefix(text, out var canonical)) continue;
                    var parts = canonical.Split('/');
                    summaries.Add(new(IPAddress.Parse(parts[0]), int.Parse(parts[1], CultureInfo.InvariantCulture)));
                }
                if (summaries.Count > 0) _summaries[port] = summaries.OrderByDescending(s => s.Length).ToArray();
            }
            var transit = ports.Where(port => !port.Passive).ToArray();
            var routerIds = transit.Select(port => port.Device).Distinct().ToDictionary(device => device, RouterId);
            var neighbors = new List<Neighbor>();
            for (int i = 0; i < transit.Length; i++)
            for (int j = i + 1; j < transit.Length; j++)
            {
                var a = transit[i];
                var b = transit[j];
                if (a.Device == b.Device || Settings(a.Device).AutonomousSystem() != Settings(b.Device).AutonomousSystem() ||
                    routerIds[a.Device] == routerIds[b.Device] ||
                    !TopologyRoutingAuthentication.EigrpMatches(a.Device, Authentication(a), b.Device, Authentication(b))) continue;
                if (TopologyVlans.Path(topology, a.Device, a.Name, b.Device, b.Name) is not { } outbound ||
                    TopologyVlans.Path(topology, b.Device, b.Name, a.Device, a.Name) is not { } inbound) continue;
                neighbors.Add(new(a, b, outbound));
                neighbors.Add(new(b, a, inbound));
            }
            var dual = Observations.TryGetValue(topology, out var observed) ? observed.Dual : null;
            Neighbors = neighbors.Where(edge => dual == null || !dual.Resetting(edge))
                .ToLookup(neighbor => neighbor.Local.Device);
            HasFilters = neighbors.Any(edge => Settings(edge.Local.Device).Filters.Count != 0);
            // A summary facing a single-homed neighbor can only affect its first hop lookup.
            _hasTransitSummary = neighbors.Any(edge => _summaries.ContainsKey(edge.Local) &&
                Neighbors[edge.Remote.Device].Any(other => other.Remote.Device != edge.Local.Device));
        }

        private sealed record PathMetric(long Metric);
        private readonly Dictionary<(TopologyDevice Source, TopologyDevice Excluded, int Bandwidth, long Delay),
            Dictionary<(IPAddress Network, int Length), PathMetric>> _paths = new();

        internal IEnumerable<(IPAddress Network, int Length)> Connected(TopologyDevice device) =>
            Ports[device].Select(port => Prefix(port.Config.Ipv6Address)).Where(prefix => prefix.HasValue).Select(prefix => prefix!.Value).Distinct();

        internal ILookup<(IPAddress Network, int Length), Route> Candidates(TopologyDevice device)
        {
            var connected = Connected(device).ToHashSet();
            return Neighbors[device].SelectMany(edge =>
            {
                var reported = Advertisements(edge, int.MaxValue, 0);
                var total = Advertisements(edge, edge.Local.Bandwidth, edge.Local.Latency);
                return total.Where(entry => !connected.Contains(entry.Key))
                    .Select(entry => new Route(entry.Key.Network, entry.Key.Length, edge.Local.Name,
                        edge.Remote.LinkLocal, entry.Value.Metric, reported[entry.Key].Metric));
            }).OrderBy(route => route.Metric).ThenBy(route => route.Port, StringComparer.Ordinal)
                .ThenBy(route => route.NextHop.ToString(), StringComparer.Ordinal)
                .ToLookup(route => (route.Network, route.Length));
        }

        private Dictionary<(IPAddress Network, int Length), PathMetric> Advertisements(Neighbor edge, int bandwidth, long delay)
        {
            if (!_hasTransitSummary && !HasFilters)
                return Aggregate(edge.Remote, Paths(edge.Remote.Device, edge.Local.Device, bandwidth, delay));

            return TransitAdvertisements(edge, bandwidth, delay);
        }

        private sealed record Label(TopologyDevice Device, string Ingress, (IPAddress Network, int Length) Prefix, int Bandwidth);
        private sealed record Via(TopologyDevice Device, Via? Previous)
        {
            internal bool Contains(TopologyDevice device)
            {
                for (Via? hop = this; hop != null; hop = hop.Previous)
                    if (hop.Device == device) return true;
                return false;
            }
        }

        private Dictionary<(IPAddress Network, int Length), PathMetric> TransitAdvertisements(Neighbor target, int bandwidth, long delay)
        {
            // Propagate component labels toward the advertising neighbor. A summary changes the
            // prefix at that interface. Keep the lowest latency per ingress, prefix and bottleneck.
            var best = new Dictionary<(IPAddress, int), PathMetric>();
            var delays = new Dictionary<Label, long>();
            var pending = new PriorityQueue<(Label Label, Via Path), long>();
            void Offer(Label label, Via path, long latency)
            {
                if (delays.TryGetValue(label, out long old) && old <= latency) return;
                delays[label] = latency;
                pending.Enqueue((label, path), latency);
            }
            foreach (var group in Ports)
            {
                if (group.Key == target.Local.Device) continue;
                foreach (var port in group)
                    if (Prefix(port.Config.Ipv6Address) is { } prefix)
                        Offer(new(group.Key, "", prefix, Math.Min(bandwidth, port.Bandwidth)),
                            new(group.Key, null), delay + port.Latency);
            }
            while (pending.TryDequeue(out var item, out long latency))
            {
                var (label, path) = item;
                if (delays[label] != latency) continue;
                string stub = Settings(label.Device).StubMode;
                if (stub == "receive-only" || stub.Length > 0 && label.Ingress.Length > 0) continue;
                if (label.Device == target.Remote.Device)
                {
                    var metric = new PathMetric(10000000L * WideScale / label.Bandwidth + latency);
                    foreach (var prefix in ExportPrefixes(target.Remote, label.Prefix))
                        if (Permitted(target.Remote, target.Local, prefix)) KeepLowest(best, prefix, metric);
                    continue;
                }
                foreach (var link in Neighbors[label.Device])
                {
                    var receiver = link.Remote;
                    if (receiver.Device == target.Local.Device || path.Contains(receiver.Device)) continue;
                    foreach (var prefix in ExportPrefixes(link.Local, label.Prefix))
                        if (Permitted(link.Local, receiver, prefix)) Offer(new(receiver.Device, receiver.Name, prefix, Math.Min(label.Bandwidth, receiver.Bandwidth)),
                            new(receiver.Device, path), latency + receiver.Latency);
                }
            }
            return best;
        }

        private static void KeepLowest(Dictionary<(IPAddress, int), PathMetric> routes,
            (IPAddress, int) key, PathMetric metric)
        {
            if (!routes.TryGetValue(key, out var old) || metric.Metric < old.Metric) routes[key] = metric;
        }

        private Dictionary<(IPAddress Network, int Length), PathMetric> Aggregate(Port outgoing,
            Dictionary<(IPAddress Network, int Length), PathMetric> routes)
        {
            if (!_summaries.ContainsKey(outgoing)) return routes;
            var result = new Dictionary<(IPAddress, int), PathMetric>();
            foreach (var (key, metric) in routes)
                foreach (var prefix in ExportPrefixes(outgoing, key)) KeepLowest(result, prefix, metric);
            return result;
        }

        private IEnumerable<(IPAddress Network, int Length)> ExportPrefixes(Port outgoing, (IPAddress Network, int Length) key)
        {
            bool covered = false;
            if (_summaries.TryGetValue(outgoing, out var summaries))
                foreach (var summary in summaries)
                {
                    if (!summary.Covers(key.Network, key.Length)) continue;
                    covered = true;
                    if (History(_topology, outgoing.Device)?.Prefixes.GetValueOrDefault(key)?.Outstanding == null)
                        yield return (summary.Network, summary.Length);
                }
            if (!covered) yield return key;
        }

        internal IEnumerable<Route> Discards(TopologyDevice device, IReadOnlyCollection<Route> learned)
        {
            var configured = Ports[device].Where(_summaries.ContainsKey).SelectMany(port => _summaries[port]).Distinct();
            foreach (var summary in configured)
            {
                var connected = Ports[device].Where(port => Prefix(port.Config.Ipv6Address) is { } p &&
                    summary.Covers(p.Network, p.Length)).Select(port => 10000000L * WideScale / port.Bandwidth + port.Latency);
                long metric = learned.Where(route => summary.Covers(route.Network, route.Length))
                    .Select(route => route.Metric).Concat(connected).DefaultIfEmpty(-1).Min();
                if (metric >= 0) yield return new(summary.Network, summary.Length, "Null0", IPAddress.IPv6Any, metric, 0);
            }
        }

        private Dictionary<(IPAddress Network, int Length), PathMetric> Paths(TopologyDevice source,
            TopologyDevice excluded, int bandwidth = int.MaxValue, long delay = 0)
        {
            if (_paths.TryGetValue((source, excluded, bandwidth, delay), out var cached)) return cached;
            var best = new Dictionary<(IPAddress, int), PathMetric>();
            // A lower-latency route on a narrower path can win after both routes
            // cross a shared bottleneck. Retain the best delay for each bandwidth.
            var delays = new Dictionary<(TopologyDevice Device, int Bandwidth), long>();
            var pending = new PriorityQueue<Candidate, long>();
            void Queue(Candidate path)
            {
                if (path.Device == excluded) return;
                var key = (path.Device, path.Bandwidth);
                if (delays.TryGetValue(key, out long old) && old <= path.Delay) return;
                delays[key] = path.Delay;
                pending.Enqueue(path, path.Delay);
            }

            Queue(new(source, bandwidth, delay));
            while (pending.TryDequeue(out var path, out _))
            {
                if (delays[(path.Device, path.Bandwidth)] != path.Delay) continue;
                string stub = Settings(path.Device).StubMode;
                if (stub == "receive-only") continue;
                foreach (var port in Ports[path.Device])
                {
                    if (Prefix(port.Config.Ipv6Address) is not { } prefix) continue;
                    long metric = 10000000L * WideScale / Math.Min(path.Bandwidth, port.Bandwidth) + path.Delay + port.Latency;
                    if (!best.TryGetValue(prefix, out var previous) || metric < previous.Metric)
                        best[prefix] = new(metric);
                }

                if (stub.Length > 0) continue;
                foreach (var edge in Neighbors[path.Device])
                    Queue(new(edge.Remote.Device, Math.Min(path.Bandwidth, edge.Local.Bandwidth), path.Delay + edge.Local.Latency));
            }
            _paths[(source, excluded, bandwidth, delay)] = best;
            return best;
        }
    }

    internal static IEnumerable<IsisIpv6Prefix> NativePrefixes(NetworkTopologyData topology, TopologyDevice device, int asn)
    {
        if (!Active(device) || Settings(device).AutonomousSystem() != asn) yield break;
        var graph = new Graph(topology);
        var connected = graph.Connected(device);
        var learned = SelectedRoutes(topology, device, graph.Candidates(device)).Select(route => (route.Network, route.Length));
        foreach (var (network, length) in connected.Concat(learned).Distinct())
            if (length > 0) yield return new(network, length, 0);
    }

    private static bool HasExternalImports(TopologyDevice device)
    {
        var settings = Settings(device);
        return settings.ImportsStatic || settings.IsisImportTag != null || settings.Ospfv3ImportProcess.Length > 0 || settings.RipngImportProcess.Length > 0 || settings.BgpImportAsn > 0;
    }

    private static IEnumerable<IsisIpv6Prefix> ImportedBgpPrefixes(NetworkTopologyData topology, TopologyDevice device)
    {
        var settings = Settings(device);
        if (settings.BgpImportAsn == 0 || settings.StubMode.Length > 0) yield break;
        foreach (var prefix in TopologyBgpIpv6.NativeInternalPrefixes(topology, device, settings.BgpImportAsn))
            if (TopologyRedistribution.EvaluateIsisIpv6(device.Cli, settings.BgpImportMap, prefix).Permit)
                yield return prefix;
    }

    // Native candidates stay independent from imports so a second border cannot feed back an external.
    private static bool Permitted(Port sender, Port receiver, (IPAddress Network, int Length) prefix)
    {
        return Allows(sender, "out") && Allows(receiver, "in");

        bool Allows(Port port, string direction)
        {
            var cli = port.Device.Cli;
            var candidate = new IsisIpv6Prefix(prefix.Network, prefix.Length, 0);
            foreach (var filter in Settings(port.Device).Filters)
            {
                if (filter.Direction != direction || (filter.Port.Length != 0 && filter.Port != port.Name)) continue;
                var match = cli.PrefixLists.Where(entry => entry.Name.Equals(filter.Name, StringComparison.OrdinalIgnoreCase))
                    .OrderBy(entry => entry.Sequence)
                    .FirstOrDefault(entry => TopologyRedistribution.MatchesIpv6Prefix(entry, candidate));
                if (match?.Permit != true) return false;
            }
            return true;
        }
    }

    private static Route? FilteredExternalRoute(Graph graph, TopologyDevice receiver, TopologyDevice origin, IsisIpv6Prefix prefix)
    {
        var visited = new HashSet<TopologyDevice> { receiver };
        var pending = new PriorityQueue<(TopologyDevice Device, Neighbor First), (long Metric, string Port, string Device)>();
        Offer(receiver, null, 0);
        while (pending.TryDequeue(out var path, out var cost))
        {
            if (!visited.Add(path.Device) || Settings(path.Device).StubMode.Length != 0) continue;
            if (path.Device == origin)
                return new(prefix.Network, prefix.Length, path.First.Local.Name, path.First.Remote.LinkLocal,
                    20 * WideScale + cost.Metric, 0, External: true);
            Offer(path.Device, path.First, cost.Metric);
        }
        return null;

        void Offer(TopologyDevice device, Neighbor? first, long cost)
        {
            foreach (var edge in graph.Neighbors[device])
            {
                if (visited.Contains(edge.Remote.Device) ||
                    !Permitted(edge.Remote, edge.Local, (prefix.Network, prefix.Length))) continue;
                var initial = first ?? edge;
                pending.Enqueue((edge.Remote.Device, initial),
                    (cost + edge.Local.Latency, initial.Local.Name, edge.Remote.Device.Id));
            }
        }
    }

    private static IEnumerable<Route> ExternalRoutes(NetworkTopologyData topology, Graph graph, TopologyDevice receiver, bool includeBgpImports)
    {
        var visited = new HashSet<TopologyDevice> { receiver };
        var queue = new PriorityQueue<(TopologyDevice Device, Neighbor First), (long Metric, string Port, string Device)>();
        foreach (var edge in graph.Neighbors[receiver])
            queue.Enqueue((edge.Remote.Device, edge), (edge.Local.Latency, edge.Local.Name, edge.Remote.Device.Id));
        while (queue.TryDequeue(out var path, out var cost))
        {
            if (!visited.Add(path.Device)) continue;
            var settings = Settings(path.Device);
            if (settings.StubMode.Length > 0) continue;
            var candidates = Enumerable.Empty<(IsisIpv6Prefix Prefix, string Map)>();
            if (settings.IsisImportTag is string tag)
                candidates = TopologyIsisRouting.NativeIpv6Prefixes(topology, path.Device, tag)
                    .Select(prefix => (prefix, settings.IsisImportMap));
            if (settings.Ospfv3ImportProcess.Length > 0)
                candidates = candidates.Concat(TopologyOspfv3.NativePrefixes(topology, path.Device, settings.Ospfv3ImportProcess)
                    .Select(prefix => (prefix, settings.Ospfv3ImportMap)));
            if (settings.RipngImportProcess.Length > 0)
                candidates = candidates.Concat(TopologyRipng.NativePrefixes(topology, path.Device, settings.RipngImportProcess)
                    .Select(prefix => (prefix, settings.RipngImportMap)));
            if (settings.ImportsStatic)
                candidates = candidates.Concat(TopologyIpv6StaticForwarding.NativeStaticPrefixes(topology, path.Device)
                    .Select(prefix => (prefix, settings.StaticImportMap)));
            foreach (var (prefix, map) in candidates)
                if (TopologyRedistribution.EvaluateIsisIpv6(path.Device.Cli, map, prefix).Permit && External(prefix) is { } route)
                    yield return route;
            if (includeBgpImports)
                foreach (var prefix in ImportedBgpPrefixes(topology, path.Device))
                    if (External(prefix) is { } route) yield return route;
            Route? External(IsisIpv6Prefix prefix) => graph.HasFilters
                ? FilteredExternalRoute(graph, receiver, path.Device, prefix)
                : new(prefix.Network, prefix.Length, path.First.Local.Name, path.First.Remote.LinkLocal,
                    20 * WideScale + cost.Metric, 0, External: true);
            foreach (var edge in graph.Neighbors[path.Device])
                if (!visited.Contains(edge.Remote.Device))
                    queue.Enqueue((edge.Remote.Device, path.First),
                        (cost.Metric + edge.Local.Latency, path.First.Local.Name, edge.Remote.Device.Id));
        }
    }

    internal static IEnumerable<Route> Learn(NetworkTopologyData topology, TopologyDevice device, bool includeBgpImports = true)
    {
        if (!Active(device)) return Array.Empty<Route>();
        var graph = new Graph(topology);
        var learned = SelectedRoutes(topology, device, graph.Candidates(device)).ToArray();
        return learned.Concat(graph.Discards(device, learned))
            .Concat(SelectedExternalRoutes(topology, graph, device, learned, includeBgpImports));
    }

    private static IEnumerable<Route> SelectedExternalRoutes(NetworkTopologyData topology, Graph graph,
        TopologyDevice device, IEnumerable<Route> learned, bool includeBgpImports = true)
    {
        if (!topology.Devices.Any(HasExternalImports)) return Array.Empty<Route>();
        var native = graph.Connected(device).Concat(learned.Select(route => (route.Network, route.Length))).ToHashSet();
        // Keep a border on its native iBGP path when another border advertises
        // the same prefix as EIGRP external (distance 170 versus iBGP's 200).
        if (includeBgpImports)
            native.UnionWith(ImportedBgpPrefixes(topology, device).Select(prefix => (prefix.Network, prefix.Length)));
        return ExternalRoutes(topology, graph, device, includeBgpImports)
            .Where(route => !native.Contains((route.Network, route.Length)))
            .GroupBy(route => (route.Network, route.Length))
            .Select(group => group.OrderBy(route => route.Metric).ThenBy(route => route.Port, StringComparer.Ordinal).First());
    }

    internal static IEnumerable<string> RouteLines(NetworkTopologyData topology, TopologyDevice device) =>
        Learn(topology, device).Select(RouteLine);

    private static string RouteLine(Route route) =>
        route.Port == "Null0" ? $"D  {route.Prefix} [5/{route.RibMetric}] via Null0, summary" :
        $"{(route.External ? "D EX" : "D ")} {route.Prefix} [{route.AdministrativeDistance}/{route.RibMetric}] via {route.NextHop}, {route.Port}";

    internal static string Show(NetworkTopologyData topology, TopologyDevice device, string subject, string? selector)
    {
        var settings = Settings(device);
        int asn = settings.AutonomousSystem();
        bool nexus = TopologyOspfv3.Nexus(device);
        if (nexus ? !settings.NxosIpv6Family || (selector != null && selector != settings.NxosInstance) :
            asn == 0 || (selector != null && (!int.TryParse(selector, out int requested) || requested != asn)))
            return "No EIGRP IPv6 address family matches.";
        string instance = nexus ? $" instance {settings.NxosInstance}" : "";
        if (subject.Length == 0)
            return $"EIGRP-IPv6{instance}, AS({asn}), router ID {RouterId(device)}, {(Active(device) ? "active" : "inactive")}";
        string title = $"EIGRP-IPv6 {subject}{instance} for AS({asn})";
        var graph = new Graph(topology);
        var lines = subject switch
        {
            "route" => RouteLines(topology, device).ToArray(),
            "neighbors detail" => graph.Neighbors[device].Select(edge =>
            {
                var peer = Settings(edge.Remote.Device);
                string capability = peer.StubMode.Length == 0 ? "Full routing peer" : $"Stub peer advertising {peer.StubMode}";
                return $"{edge.Remote.LinkLocal,-27} {edge.Local.Name,-23} Router ID {RouterId(edge.Remote.Device)}  {capability}";
            }).ToArray(),
            "neighbors" => graph.Neighbors[device].Select(edge =>
                $"{edge.Remote.LinkLocal,-27} {edge.Local.Name,-23} Router ID {RouterId(edge.Remote.Device)}").ToArray(),
            "interfaces" => graph.Ports[device].Select(port =>
                $"{port.Name,-23} {port.LinkLocal,-27} {(port.Passive ? "Passive" : "Active")}").ToArray(),
            _ => TopologyLines(topology, graph, device).ToArray()
        };
        return title + "\n" + (lines.Length == 0 ? $"No EIGRP IPv6 {subject}." : string.Join("\n", lines));
    }

    internal static long SyslogCursor(NetworkTopologyData topology) =>
        Observations.TryGetValue(topology, out var state) ? state.Sequence : 0;

    internal static string SyslogSince(NetworkTopologyData topology, TopologyDevice device, ref long cursor)
    {
        if (!Observations.TryGetValue(topology, out var state)) return "";
        long after = cursor;
        cursor = state.Sequence;
        if (!TopologyDevicePower.Ready(device)) return "";
        return string.Join("\n", state.Logs.Where(entry => entry.Sequence > after &&
            entry.Device == device && entry.Generation == device.PowerGeneration).Select(entry => entry.Message));
    }

    internal static void Tick(NetworkTopologyData topology, double now)
    {
        if (!Observations.TryGetValue(topology, out var state) && !topology.Devices.Any(Active)) return;
        state ??= Observations.GetOrCreateValue(topology);
        state.Dual.AdvanceClock(topology, now);
        var graph = new Graph(topology);
        var current = graph.Neighbors.SelectMany(group => group.Select(edge =>
            new Adjacency(edge.Local.Device, edge.Local.Name, edge.Remote.LinkLocal, Settings(edge.Local.Device).AutonomousSystem(),
                RouterId(edge.Remote.Device), edge.Local.Device.PowerGeneration, edge.Remote.Device.PowerGeneration))).ToHashSet();
        foreach (var edge in state.Neighbors.Except(current)) Record(edge, false);
        foreach (var edge in current.Except(state.Neighbors)) Record(edge, true);
        state.Neighbors = current;

        var routes = state.Dual.Update(topology, graph, now);
        if (topology.Devices.Any(HasExternalImports))
            foreach (var device in topology.Devices.Where(Active))
            {
                var native = routes.Where(entry => entry.Key.Device == device).Select(entry => entry.Value).ToArray();
                foreach (var external in SelectedExternalRoutes(topology, graph, device, native))
                    routes.TryAdd((device, external.Prefix), external);
            }
        foreach (var (key, route) in state.Routes)
            if (!routes.ContainsKey(key))
                ProtocolEventJournal.Record(topology, key.Device, "EIGRP-IPv6", $"route {route.Prefix} withdrawn");
        foreach (var (key, route) in routes)
            if (state.Routes.GetValueOrDefault(key) != route)
                ProtocolEventJournal.Record(topology, key.Device, "EIGRP-IPv6", $"route {route.Prefix} installed via {route.NextHop}, {route.Port}");
        state.Routes = routes;

        if (now < state.NextHello) return;
        state.NextHello = now + 5;
        foreach (var edge in graph.Neighbors.SelectMany(group => group))
            TopologyVlans.Observe(topology, edge.Path, "EIGRP-IPv6", edge.Local.LinkLocal.ToString(), Multicast,
                $"Simulated Hello for AS {Settings(edge.Local.Device).AutonomousSystem()}");

        void Record(Adjacency edge, bool up)
        {
            var device = edge.Device;
            string transition = up ? "UP" : "DOWN";
            ProtocolEventJournal.Record(topology, device, "EIGRP-IPv6",
                $"AS {edge.Asn} neighbor {edge.Peer} ({edge.RouterId}) {transition} on {edge.Port}");
            if (!TopologyDevicePower.Ready(device) || edge.Generation != device.PowerGeneration ||
                !Settings(device).LogNeighborChanges) return;

            string status = up ? "up: new adjacency" : "down: adjacency lost (simulated)";
            string message = $"%DUAL-5-NBRCHANGE: EIGRP-IPv6 {edge.Asn}: Neighbor {edge.Peer} ({edge.Port}) is {status}";
            string stamp = DateTime.Now.ToString("MMM d HH:mm:ss.fff", CultureInfo.InvariantCulture);
            state.Logs.Enqueue((++state.Sequence, device, edge.Generation, $"*{stamp}: {message}"));
            if (state.Logs.Count > TopologySyslog.Capacity) state.Logs.Dequeue();
            TopologySyslog.Emit(topology, device, message);
        }
    }

    internal static void AppendFamily(List<string> output, TopologyEigrpIpv6Settings settings)
    {
        if (settings.Asn == 0 || settings.Classic) return;
        output.Add($" address-family ipv6 unicast autonomous-system {settings.Asn}");
        if (settings.RouterId.Length > 0) output.Add("  eigrp router-id " + settings.RouterId);
        if (settings.StaticImportMap.Length > 0) output.Add($"  redistribute static route-map {settings.StaticImportMap}");
        if (settings.IsisImportTag is string tag)
            output.Add("  redistribute isis " + tag + " route-map " + settings.IsisImportMap);
        if (settings.Ospfv3ImportProcess.Length > 0)
            output.Add($"  redistribute ospf {settings.Ospfv3ImportProcess} route-map {settings.Ospfv3ImportMap}");
        if (settings.RipngImportProcess.Length > 0)
            output.Add($"  redistribute rip {settings.RipngImportProcess} route-map {settings.RipngImportMap}");
        if (settings.BgpImportAsn > 0)
            output.Add($"  redistribute bgp {settings.BgpImportAsn} route-map {settings.BgpImportMap}");
        if (settings.StubMode.Length > 0) output.Add("  eigrp stub " + settings.StubMode);
        if (settings.Shutdown) output.Add("  shutdown");
        if (!settings.LogNeighborChanges) output.Add("  no eigrp log-neighbor-changes");
        foreach (var port in settings.Passive.Keys.Union(settings.Summaries.Keys, StringComparer.OrdinalIgnoreCase).Union(settings.Authentication.Keys, StringComparer.OrdinalIgnoreCase)
            .OrderBy(name => name != "default").ThenBy(name => name, StringComparer.OrdinalIgnoreCase))
        {
            output.Add("  af-interface " + port);
            if (settings.Summaries.TryGetValue(port, out var summaries))
                foreach (var prefix in summaries) output.Add("   summary-address " + prefix);
            if (settings.Authentication.TryGetValue(port, out var authentication))
            {
                if (authentication.Md5) output.Add("   authentication mode md5");
                if (authentication.Chain.Length > 0) output.Add("   authentication key-chain " + authentication.Chain);
            }
            if (settings.Passive.TryGetValue(port, out bool passive)) output.Add(passive ? "   passive-interface" : "   no passive-interface");
            output.Add("  exit-af-interface");
        }
        foreach (var filter in settings.Filters)
            output.Add($"  distribute-list prefix-list {filter.Name} {filter.Direction}" +
                (filter.Port.Length == 0 ? "" : " " + filter.Port));
        output.Add(" exit-address-family");
    }
}

public sealed partial class TopologyCliEngine
{
    private static IEnumerable<string> FamilyFilterCommands()
    {
        foreach (string direction in new[] { "in", "out" })
        foreach (string operation in new[] { "", "no " })
        {
            string command = operation + "distribute-list prefix-list <name> " + direction;
            yield return command;
            yield return command + " <interface>";
        }
    }

    private const int EigrpIpv6FamilyMode = 33;
    private const int EigrpIpv6ClassicMode = 60;
    private const int EigrpIpv6InterfaceMode = 34;

    private IEnumerable<string[]> EigrpIpv6Grammar(int mode)
    {
        if (mode == 1 && (_device.Kind == "Router" || IsNxos))
            foreach (string fault in new[] { "first", "reply", "all", "off" })
                yield return new[] { "debug", "eigrp", "ipv6", "dual", "drop", fault };
        if (IsNxos)
        {
            foreach (var form in NxosEigrpIpv6Grammar(mode)) yield return form;
            yield break;
        }
        if (_device.Kind != "Router") yield break;
        string[] forms = mode switch
        {
            1 => new[] { "show ipv6 eigrp neighbors detail", "show eigrp address-family ipv6 neighbors detail",
                "show ipv6 eigrp <as> neighbors detail", "show eigrp address-family ipv6 <as> neighbors detail",
                "show eigrp address-family ipv6 neighbors", "show eigrp address-family ipv6 interfaces",
                "show eigrp address-family ipv6 topology", "show eigrp address-family ipv6 <as> neighbors",
                "show eigrp address-family ipv6 <as> interfaces", "show eigrp address-family ipv6 <as> topology",
                "show ipv6 eigrp neighbors", "show ipv6 eigrp interfaces", "show ipv6 eigrp topology",
                "show ipv6 eigrp <as> neighbors", "show ipv6 eigrp <as> interfaces", "show ipv6 eigrp <as> topology" },
            2 => new[] { "ipv6 router eigrp <as>", "no ipv6 router eigrp <as>" },
            3 => new[] { "ipv6 enable", "no ipv6 enable", "ipv6 eigrp <as>", "no ipv6 eigrp <as>",
                "ipv6 summary-address eigrp <as> <ipv6-prefix>", "ipv6 summary-address eigrp <as> <ipv6-prefix> 5",
                "no ipv6 summary-address eigrp <as> <ipv6-prefix>" },
            EigrpIpv6ClassicMode => new[] { "eigrp router-id <ipv4>", "no eigrp router-id", "shutdown", "no shutdown",
                "redistribute static", "redistribute static route-map <name>", "no redistribute static", "exit", "end" },
            21 => new[] { "address-family ipv6 unicast autonomous-system <as>", "address-family ipv6 autonomous-system <as>",
                "no address-family ipv6 unicast autonomous-system <as>", "no address-family ipv6 autonomous-system <as>" },
            EigrpIpv6FamilyMode => FamilyFilterCommands().Concat(new[] { "redistribute static route-map <name>", "no redistribute static", "redistribute isis <name> route-map <name>", "no redistribute isis", "redistribute ospf <process> route-map <name>", "no redistribute ospf <process>", "redistribute rip <name> route-map <name>", "no redistribute rip <name>", "redistribute bgp <as> route-map <name>", "no redistribute bgp <as>", "eigrp stub connected", "eigrp stub receive-only", "no eigrp stub", "eigrp router-id <ipv4>", "no eigrp router-id", "af-interface <interface>",
                "eigrp log-neighbor-changes", "no eigrp log-neighbor-changes",
                "shutdown", "no shutdown", "exit-address-family", "exit", "end" }).ToArray(),
            EigrpIpv6InterfaceMode => new[] { "authentication mode md5", "no authentication mode md5", "authentication key-chain <name>", "no authentication key-chain", "summary-address <ipv6-prefix>", "no summary-address <ipv6-prefix>", "passive-interface", "no passive-interface", "exit-af-interface", "exit", "end" },
            _ => Array.Empty<string>()
        };
        foreach (var form in forms) yield return form.Split(' ');
    }

    private string ShowEigrpIpv6Routes()
    {
        var lines = TopologyEigrpIpv6.RouteLines(_topology!, _device).ToArray();
        return lines.Length == 0 ? "No IPv6 EIGRP routes." : string.Join("\n", lines);
    }

    private bool ExecuteEigrpIpv6(string[] tokens, out string response)
    {
        if (_mode == 1 && tokens.Length == 6 && tokens[0] == "debug" && tokens[1] == "eigrp" &&
            tokens[2] == "ipv6" && tokens[3] == "dual" && tokens[4] == "drop")
        {
            response = "% Topology unavailable.";
            if (_topology != null)
            {
                TopologyEigrpIpv6.SetReplyFault(_topology, _device, tokens[5]);
                response = "Simulator IPv6 EIGRP DUAL reply fault: " + tokens[5] + " (runtime only).";
            }
            return true;
        }
        if (IsNxos) return ExecuteNxosEigrpIpv6(tokens, out response);
        response = "";
        var settings = _state.RoutingFeatures.EigrpIpv6;
        bool remove = tokens[0] == "no";
        var words = remove ? tokens[1..] : tokens;
        if (_mode == 1 && words[0] == "show" &&
            (words.Length >= 5 && words[1] == "eigrp" && words[2] == "address-family" && words[3] == "ipv6" ||
             words.Length >= 4 && words[1] == "ipv6" && words[2] == "eigrp"))
        {
            int offset = words[1] == "eigrp" ? 4 : 3;
            bool detail = words[^1] == "detail";
            int subjectIndex = words.Length - (detail ? 2 : 1);
            response = _topology == null ? "% Topology unavailable." :
                TopologyEigrpIpv6.Show(_topology, _device, detail ? "neighbors detail" : words[subjectIndex],
                    subjectIndex > offset ? words[offset] : null);
            return true;
        }

        if (_mode == 2 && words is ["ipv6", "router", "eigrp", var classicAs])
        {
            if (!int.TryParse(classicAs, out int asn) || asn is < 1 or > 65535 ||
                settings.Asn != 0 && (!settings.Classic || settings.Asn != asn))
            {
                response = "% Invalid AS or another IPv6 EIGRP process is configured.";
                return true;
            }
            if (remove)
            {
                if (settings.Classic)
                    _state.RoutingFeatures.EigrpIpv6 = new() { ClassicBindings = settings.ClassicBindings };
            }
            else
            {
                if (!settings.Classic) settings.Shutdown = true;
                settings.Asn = asn;
                settings.Classic = true;
                _mode = EigrpIpv6ClassicMode;
            }
        }
        else if (_mode == EigrpIpv6ClassicMode && words[0] == "exit")
        {
            _mode = 2;
            return true;
        }
        else if (_mode == 3 && words is ["ipv6", "eigrp", var binding])
        {
            if (!int.TryParse(binding, out int asn) || asn is < 1 or > 65535)
            {
                response = "% Invalid IPv6 EIGRP AS.";
                return true;
            }
            if (!remove) settings.ClassicBindings[_iface] = asn;
            else if (settings.ClassicBindings.GetValueOrDefault(_iface) == asn) settings.ClassicBindings.Remove(_iface);
        }
        else if (_mode == 3 && words.Length is 5 or 6 && words[0] == "ipv6" &&
                 words[1] == "summary-address" && words[2] == "eigrp")
        {
            if (!int.TryParse(words[3], out int asn) || asn is < 1 or > 65535 ||
                settings.ClassicBindings.GetValueOrDefault(_iface) != asn ||
                !TopologyIpv6StaticForwarding.Prefix(words[4], out string prefix))
            {
                response = "% Configure a matching IPv6 EIGRP interface binding and a valid summary prefix.";
                return true;
            }
            SetEigrpIpv6Summary(settings, _iface, prefix, remove);
        }
        else if (_mode == 3 && words.SequenceEqual(new[] { "ipv6", "enable" }))
            _state.Running[_iface].Ipv6LinkLocalEnabled = !remove;
        else if (_mode == 21 && words.Length >= 4 && words[0] == "address-family" && words[1] == "ipv6")
        {
            if (!int.TryParse(words[^1], out int asn) || asn is < 1 or > 65535 || settings.Asn != 0 && (settings.Classic || settings.Asn != asn))
            {
                response = "% Invalid AS or another IPv6 EIGRP AS is configured.";
                return true;
            }
            if (remove) _state.RoutingFeatures.EigrpIpv6 = new();
            else
            {
                settings.Asn = asn;
                _mode = EigrpIpv6FamilyMode;
            }
        }
        else if (_mode is EigrpIpv6FamilyMode or EigrpIpv6ClassicMode)
        {
            switch (words[0])
            {
                case "exit":
                case "exit-address-family":
                    _mode = 21;
                    return true;
                case "af-interface":
                    if (!EigrpPort(words[1], true, out _eigrpAfPort))
                        response = "% Interface not found or ambiguous.";
                    else _mode = EigrpIpv6InterfaceMode;
                    return true;
                case "distribute-list":
                    string port = "";
                    if (words.Length == 5 && !EigrpPort(words[4], false, out port))
                    {
                        response = "% Interface not found or ambiguous.";
                        return true;
                    }
                    settings.Filters.RemoveAll(filter => filter.Direction == words[3] && filter.Port == port &&
                        (!remove || filter.Name.Equals(words[2], StringComparison.OrdinalIgnoreCase)));
                    if (!remove) settings.Filters.Add(new(words[2], words[3], port));
                    break;
                case "redistribute":
                    if (words[1] == "static")
                    {
                        settings.RedistributeStatic = !remove && words.Length == 2;
                        settings.StaticImportMap = !remove && words.Length == 4 ? words[3] : "";
                    }
                    else if (words[1] == "ospf")
                    {
                        if (!int.TryParse(words[2], out int process) || process is < 1 or > 65535)
                        {
                            response = "% Invalid OSPFv3 process ID.";
                            return true;
                        }
                        if (!remove || settings.Ospfv3ImportProcess == process.ToString())
                        {
                            settings.Ospfv3ImportProcess = remove ? "" : process.ToString();
                            settings.Ospfv3ImportMap = remove ? "" : words[4];
                        }
                    }
                    else if (words[1] == "bgp")
                    {
                        if (!int.TryParse(words[2], out int asn) || asn < 1)
                        {
                            response = "% Invalid BGP AS number.";
                            return true;
                        }
                        if (!remove || settings.BgpImportAsn == asn)
                        {
                            settings.BgpImportAsn = remove ? 0 : asn;
                            settings.BgpImportMap = remove ? "" : words[4];
                        }
                    }
                    else if (words[1] == "rip")
                    {
                        if (!remove || settings.RipngImportProcess.Equals(words[2], StringComparison.OrdinalIgnoreCase))
                        {
                            settings.RipngImportProcess = remove ? "" : words[2];
                            settings.RipngImportMap = remove ? "" : words[4];
                        }
                    }
                    else
                    {
                        settings.IsisImportTag = remove ? null : words[2];
                        settings.IsisImportMap = remove ? "" : words[4];
                    }
                    break;
                case "shutdown":
                    settings.Shutdown = !remove;
                    break;
                case "eigrp":
                    if (words[1] == "stub")
                    {
                        if (remove) settings.StubMode = "";
                        else if (words.Length == 3 && words[2] is ("connected" or "receive-only"))
                            settings.StubMode = words[2];
                        else response = "% Specify connected or receive-only.";
                    }
                    else if (words[1] == "log-neighbor-changes") settings.LogNeighborChanges = !remove;
                    else if (remove) settings.RouterId = "";
                    else if (!TopologyStaticRouting.ParseIp(words[2], out uint id) || id == 0)
                    {
                        response = "% Configure a nonzero IPv4-format router ID.";
                        return true;
                    }
                    else settings.RouterId = TopologyStaticRouting.Format(id);
                    break;
                default:
                    return false;
            }
        }
        else if (_mode == EigrpIpv6InterfaceMode)
        {
            if (words[0] is "exit" or "exit-af-interface")
            {
                _mode = EigrpIpv6FamilyMode;
                return true;
            }
            if (words[0] == "summary-address")
            {
                if (_eigrpAfPort == "default" || !TopologyIpv6StaticForwarding.Prefix(words[1], out var prefix))
                {
                    response = "% Specify an IPv6 summary prefix on a named interface.";
                    return true;
                }
                SetEigrpIpv6Summary(settings, _eigrpAfPort, prefix, remove);
            }
            else if (words[0] == "authentication")
            {
                var profile = settings.Authentication.GetValueOrDefault(_eigrpAfPort) ?? new();
                if (words[1] == "mode") profile.Md5 = !remove;
                else profile.Chain = remove ? "" : words[2];
                if (profile.Md5 || profile.Chain.Length > 0) settings.Authentication[_eigrpAfPort] = profile;
                else settings.Authentication.Remove(_eigrpAfPort);
            }
            else if (words[0] == "passive-interface") settings.Passive[_eigrpAfPort] = !remove;
            else return false;
        }
        else return false;

        ConfigurationChanged?.Invoke();
        return true;
    }
    private static void SetEigrpIpv6Summary(TopologyEigrpIpv6Settings settings, string port, string prefix, bool remove)
    {
        var prefixes = settings.Summaries.GetValueOrDefault(port) ?? new List<string>();
        if (remove) prefixes.Remove(prefix);
        else if (!prefixes.Contains(prefix)) prefixes.Add(prefix);
        if (prefixes.Count == 0) settings.Summaries.Remove(port);
        else settings.Summaries[port] = prefixes;
    }

}
