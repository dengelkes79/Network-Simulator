using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Net;
using System.Runtime.CompilerServices;
using System.Text;

namespace CertExamStudio_V2._0;

public sealed class TopologyOspfv3Settings
{
    public string Process { get; set; } = "";
    public string RouterId { get; set; } = "";
    public bool Legacy { get; set; }
    public bool Ipv6Family { get; set; }
    public bool PacketSimulation { get; set; }
    public bool LogAdjacencyChanges { get; set; } = true;
    public bool LogAdjacencyDetail { get; set; }
    public List<TopologyOspfv3VirtualLink> VirtualLinks { get; set; } = new();
    public List<string> PassiveInterfaces { get; set; } = new();
    public List<TopologyOspfv3Range> AreaRanges { get; set; } = new();
    public bool DefaultOriginate { get; set; }
    public bool DefaultOriginateAlways { get; set; }
    public Dictionary<uint, bool> StubAreas { get; set; } = new();
    public Dictionary<uint, TopologyOspfv3Nssa> NssaAreas { get; set; } = new();
    public Dictionary<uint, int> StubDefaultCosts { get; set; } = new();
    public Dictionary<string, TopologyOspfv3Redistribution> Redistribution { get; set; } = new();
}

public sealed record TopologyOspfv3Range(uint Area, string Prefix);

public sealed record TopologyOspfv3VirtualLink(uint TransitArea, string PeerRouterId,
    int? HelloInterval = null, int? DeadInterval = null, int? RetransmitInterval = null)
{
    internal const int DefaultHello = 10;
    internal const int DefaultDead = 40;
    internal const int DefaultRetransmit = 5;
}

public sealed record TopologyOspfv3Redistribution(string RouteMap, int? Metric, int? MetricType, uint? Tag, string SourceProcess = "");

public sealed record TopologyOspfv3Nssa(bool DefaultOriginate = false, bool NoSummary = false,
    bool NoRedistribution = false, string Translator = "");

// IPv6 unicast over point-to-point links and switched broadcast domains.
// The graph represents converged topology state.
internal static partial class TopologyOspfv3
{
    internal sealed record Port(TopologyDevice Device, string Name, TopologyCliInterface Config,
        IPAddress Network, int Length, int Cost, bool Passive);
    internal sealed record Neighbor(Port Local, Port Remote, string State = "FULL", string RemoteRole = "-",
        List<TopologyVlans.Edge>? BroadcastPath = null, VirtualTransit? Virtual = null);
    internal sealed record VirtualTransit(uint Area, IPAddress Source, IPAddress Destination, Neighbor FirstHop,
        List<TopologyVlans.Edge> Hops);
    private sealed record LanRoles(Port? Dr, Port? Bdr)
    {
        internal string Role(Port port) => port == Dr ? "DR" : port == Bdr ? "BDR" : "DROTHER";
        internal string Description => $"DR {(Dr == null ? "0.0.0.0" : Id(Dr.Device))}, BDR {(Bdr == null ? "0.0.0.0" : Id(Bdr.Device))}";
    }
    private sealed record LanIdentity(TopologyDevice Device, string Port, string RouterId, string Process, uint Area, AreaType Type, int PowerGeneration);
    private sealed class ElectionState
    {
        internal HashSet<LanIdentity> Dr = new();
        internal HashSet<LanIdentity> Bdr = new();
    }
    private static readonly ConditionalWeakTable<NetworkTopologyData, ElectionState> Elections = new();
    internal sealed record Route(IPAddress Network, int Length, int Cost, string Port, IPAddress NextHop, bool InterArea,
        int ExternalType = 0, int InternalCost = 0, uint Tag = 0, string Asbr = "", bool Nssa = false, string Translator = "");
    private sealed record External(IsisIpv6Prefix Prefix, int Metric, int Type, uint Tag);

    private sealed record Path(TopologyDevice Device, Neighbor? First, int Cost, TopologyDevice? Observer = null,
        Path? Previous = null, Neighbor? Last = null);
    private enum AreaType { Normal, Stub, Nssa }
    private sealed record NssaAdvertisement(uint Area, TopologyDevice Origin, External Route, bool Propagate);
    private sealed record Translation(NssaAdvertisement Advertisement, TopologyDevice Translator);

    internal static bool Nexus(TopologyDevice device) =>
        device.Kind == "Layer3Switch" && device.ComponentModel == "CiscoNexus";

    internal static bool ForwardsIpv6(TopologyDevice device) =>
        (device.Kind == "Router" && device.Cli.Ipv6UnicastRouting) || Nexus(device);

    private static string Id(TopologyDevice device) => device.Cli.RoutingFeatures.Ospfv3.RouterId;

    private static Dictionary<(string Device, string Name), Port> Ports(NetworkTopologyData topology)
    {
        var result = new Dictionary<(string, string), Port>();
        foreach (var device in topology.Devices)
        {
            var settings = device.Cli.RoutingFeatures.Ospfv3;
            if (!ForwardsIpv6(device) || !TopologyDevicePower.Ready(device) ||
                settings.Process.Length == 0 || Id(device).Length == 0 || !settings.Ipv6Family ||
                Nexus(device) && !device.Cli.RoutingFeatures.NxosFeatures.Contains("ospfv3")) continue;

            foreach (var (name, config) in device.Cli.Running)
            {
                bool loopback = name.StartsWith("Loopback", StringComparison.OrdinalIgnoreCase);
                if (config.Ospfv3Process != settings.Process || config.Vrf.Length != 0 ||
                    Nexus(device) && !loopback && !config.RoutedPort ||
                    !TopologyLinkRuntime.IsIpMapPortOperational(topology, device, name) ||
                    !TopologyIsisRouting.ParseIpv6Address(config.Ipv6Address, out var address, out int length) ||
                    address.IsIPv6LinkLocal) continue;

                if (loopback) length = 128;
                var network = IsisLeafCodec.Ipv6Network(address.GetAddressBytes(), length);
                bool passive = loopback || config.Ospfv3Passive ||
                    settings.PassiveInterfaces.Contains(name, StringComparer.OrdinalIgnoreCase);
                result[(device.Id, name)] = new(device, name, config, network, length,
                    loopback ? 0 : config.Ospfv3Cost ?? 1, passive);
            }
        }
        return result;
    }

    private static AreaType TypeOf(TopologyDevice device, uint area)
    {
        var settings = device.Cli.RoutingFeatures.Ospfv3;
        if (settings.NssaAreas.ContainsKey(area)) return AreaType.Nssa;
        return settings.StubAreas.ContainsKey(area) ? AreaType.Stub : AreaType.Normal;
    }

    private static IEnumerable<Neighbor> PointToPointNeighbors(NetworkTopologyData topology,
        Dictionary<(string Device, string Name), Port> ports)
    {
        foreach (var link in topology.Links)
        {
            if (!ports.TryGetValue((link.FromId, link.FromInterface), out var a) ||
                !ports.TryGetValue((link.ToId, link.ToInterface), out var b) ||
                a.Device == b.Device || Id(a.Device) == Id(b.Device) || a.Config.Ospfv3Area != b.Config.Ospfv3Area ||
                TypeOf(a.Device, a.Config.Ospfv3Area) != TypeOf(b.Device, b.Config.Ospfv3Area) ||
                a.Passive || b.Passive || !PointToPoint(a) || !PointToPoint(b) ||
                TopologyConnectionRules.IsSerial(a.Name) != TopologyConnectionRules.IsSerial(b.Name)) continue;
            yield return new(a, b);
            yield return new(b, a);
        }
    }

    private static bool PointToPoint(Port port) =>
        port.Config.Ospfv3PointToPoint || TopologyConnectionRules.IsSerial(port.Name);

    private static bool Broadcast(Port port) => !port.Passive && !PointToPoint(port);

    private static int Priority(Port port) => port.Config.Ospfv3Priority ?? 1;

    private static LanIdentity Identity(Port port) =>
        new(port.Device, port.Name, Id(port.Device), port.Config.Ospfv3Process, port.Config.Ospfv3Area,
            TypeOf(port.Device, port.Config.Ospfv3Area), port.Device.PowerGeneration);

    private static (Neighbor[] Neighbors, Dictionary<Port, LanRoles> Roles) BroadcastNeighbors(
        NetworkTopologyData topology, IEnumerable<Port> ports)
    {
        var members = ports.Where(Broadcast).ToArray();
        var reachable = members.ToDictionary(port => port, _ => new List<(Port Peer, List<TopologyVlans.Edge> Path)>());
        for (int i = 0; i < members.Length; i++)
        for (int j = i + 1; j < members.Length; j++)
        {
            var a = members[i];
            var b = members[j];
            if (a.Device == b.Device || Id(a.Device) == Id(b.Device) || a.Config.Ospfv3Area != b.Config.Ospfv3Area ||
                TypeOf(a.Device, a.Config.Ospfv3Area) != TypeOf(b.Device, b.Config.Ospfv3Area)) continue;
            var outbound = TopologyVlans.Path(topology, a.Device, a.Name, b.Device, b.Name);
            if (outbound == null) continue;
            var inbound = TopologyVlans.Path(topology, b.Device, b.Name, a.Device, a.Name);
            if (inbound == null) continue;
            reachable[a].Add((b, outbound));
            reachable[b].Add((a, inbound));
        }

        var neighbors = new List<Neighbor>();
        var roles = new Dictionary<Port, LanRoles>();
        var state = Elections.GetOrCreateValue(topology);
        var unseen = members.ToHashSet();
        lock (state)
        {
            var drs = new HashSet<LanIdentity>();
            var bdrs = new HashSet<LanIdentity>();
            foreach (var start in members)
            {
                if (!unseen.Remove(start)) continue;
                var segment = new List<Port> { start };
                for (int i = 0; i < segment.Count; i++)
                    foreach (var edge in reachable[segment[i]])
                        if (unseen.Remove(edge.Peer)) segment.Add(edge.Peer);

                var ranked = segment.Where(port => Priority(port) > 0)
                    .OrderByDescending(Priority)
                    .ThenByDescending(port => TopologyStaticRouting.ParseIp(Id(port.Device), out uint id) ? id : 0)
                    .ThenBy(port => port.Device.Id, StringComparer.Ordinal).ThenBy(port => port.Name, StringComparer.Ordinal)
                    .ToArray();
                var incumbent = ranked.FirstOrDefault(port => state.Dr.Contains(Identity(port)));
                var backup = ranked.FirstOrDefault(port => state.Bdr.Contains(Identity(port)));
                var dr = incumbent ?? backup ?? ranked.FirstOrDefault();
                var bdr = backup != dr && backup != null ? backup : ranked.FirstOrDefault(port => port != dr);
                var election = new LanRoles(dr, bdr);
                // A newly isolated interface should not establish an incumbent for a LAN it has not joined.
                if (dr != null && (segment.Count > 1 || incumbent != null || backup != null)) drs.Add(Identity(dr));
                if (bdr != null) bdrs.Add(Identity(bdr));
                foreach (var local in segment)
                {
                    roles.Add(local, election);
                    foreach (var (remote, path) in reachable[local])
                    {
                        string localRole = election.Role(local);
                        string remoteRole = election.Role(remote);
                        bool full = localRole != "DROTHER" || remoteRole != "DROTHER";
                        neighbors.Add(new(local, remote, full ? "FULL" : "2-WAY", remoteRole, path));
                    }
                }
            }
            // Start All Devices can bring consoles out of boot at different times.
            // Avoid retaining a partial startup election while an enabled process is still booting.
            if (!topology.Devices.Any(device => device.PoweredOn && device.Cli.IsBooting &&
                device.Cli.RoutingFeatures.Ospfv3.Process.Length > 0))
            {
                state.Dr = drs;
                state.Bdr = bdrs;
            }
        }
        return (neighbors.ToArray(), roles);
    }

    private static int Hello(Port port) => port.Config.Ospfv3HelloInterval ?? TopologyOspfv3VirtualLink.DefaultHello;
    private static int Dead(Port port) => port.Config.Ospfv3DeadInterval ?? TopologyOspfv3VirtualLink.DefaultDead;
    private static int Retransmit(Port port) => port.Config.Ospfv3RetransmitInterval ?? TopologyOspfv3VirtualLink.DefaultRetransmit;
    private static bool TimersMatch(Neighbor edge) =>
        Hello(edge.Local) == Hello(edge.Remote) && Dead(edge.Local) == Dead(edge.Remote);

    private sealed class AreaGraph
    {
        private readonly Dictionary<(TopologyDevice, uint, TopologyDevice), Path[]> _paths = new();
        private readonly ILookup<(TopologyDevice, uint), Neighbor> _edges;
        private readonly ILookup<TopologyDevice, Neighbor> _virtualEdges;
        private readonly ILookup<TopologyDevice, Neighbor> _virtualCandidates;
        internal readonly ILookup<TopologyDevice, Port> DevicePorts;
        internal readonly ILookup<(TopologyDevice, uint), Port> AreaPorts;
        internal readonly Neighbor[] Links;
        internal readonly Dictionary<Port, LanRoles> BroadcastRoles;

        private readonly PacketRuntime? _packets;
        private readonly TopologyDevice? _receiver;

        internal AreaGraph(NetworkTopologyData topology, PacketRuntime? packets = null, TopologyDevice? receiver = null)
        {
            _packets = packets;
            _receiver = receiver;
            var ports = Ports(topology);
            var (broadcast, roles) = BroadcastNeighbors(topology, ports.Values);
            BroadcastRoles = roles;
            var physical = PointToPointNeighbors(topology, ports).Concat(broadcast).ToArray();
            // The DR synchronizes the broadcast segment's topology. A DROTHER can
            // still forward directly to another DROTHER's link-local next hop.
            _edges = physical.Where(edge => edge.State == "FULL" || BroadcastRoles[edge.Local].Dr != null)
                .ToLookup(edge => (edge.Local.Device, edge.Local.Config.Ospfv3Area));
            DevicePorts = ports.Values.ToLookup(port => port.Device);
            AreaPorts = ports.Values.ToLookup(port => (port.Device, port.Config.Ospfv3Area));
            _virtualCandidates = VirtualLinks().ToLookup(edge => edge.Local.Device);
            var virtualLinks = _virtualCandidates.SelectMany(group => group).Where(TimersMatch).ToArray();
            _virtualEdges = virtualLinks.ToLookup(edge => edge.Local.Device);
            Links = physical.Concat(virtualLinks).ToArray();
        }

        internal bool Backbone(TopologyDevice device) => AreaPorts.Contains((device, 0u)) || _virtualEdges.Contains(device);

        internal IEnumerable<uint> Areas(TopologyDevice device) =>
            DevicePorts[device].Select(port => port.Config.Ospfv3Area)
                .Concat(_virtualEdges[device].Select(_ => 0u)).Distinct();

        internal IEnumerable<(TopologyDevice Device, uint Area)> AreaKeys =>
            AreaPorts.Select(group => group.Key).Concat(_virtualEdges.Select(group => (group.Key, 0u))).Distinct();

        private IEnumerable<Neighbor> VirtualLinks()
        {
            var endpoints = DevicePorts.Select(group => group.Key)
                .Where(device => device.Cli.RoutingFeatures.Ospfv3.VirtualLinks.Count != 0).ToArray();
            if (endpoints.Length == 0) yield break;

            var participants = AreaPorts.ToLookup(group => (group.Key.Item2, Id(group.Key.Item1)), group => group.Key.Item1);
            foreach (var local in endpoints)
            {
                foreach (var config in local.Cli.RoutingFeatures.Ospfv3.VirtualLinks.DistinctBy(link => (link.TransitArea, link.PeerRouterId)))
                {
                    uint area = config.TransitArea;
                    if (area == 0 || TypeOf(local, area) != AreaType.Normal || config.PeerRouterId == Id(local))
                        continue;
                    if (participants[(area, Id(local))].Count() != 1) continue;
                    var peers = participants[(area, config.PeerRouterId)];
                    if (peers.Count() != 1) continue;
                    var remote = peers.Single();
                    var reverseConfig = remote.Cli.RoutingFeatures.Ospfv3.VirtualLinks.FirstOrDefault(link =>
                        link.TransitArea == area && link.PeerRouterId == Id(local));
                    if (TypeOf(remote, area) != AreaType.Normal || reverseConfig == null)
                        continue;

                    // Transit SPF is independent of the virtual backbone and must converge in both directions.
                    var outbound = InArea(local, area, local).FirstOrDefault(path => path.Device == remote);
                    var inbound = InArea(remote, area, remote).FirstOrDefault(path => path.Device == local);
                    if (outbound?.First is not { } first || inbound?.First is not { } reverse ||
                        !VirtualAddress(first.Local, out var source) || !VirtualAddress(reverse.Local, out var destination) ||
                        source.Equals(destination)) continue;

                    var hops = new List<TopologyVlans.Edge>();
                    var segments = new Stack<Neighbor>();
                    for (var step = outbound; step.Last is { } edge; step = step.Previous!)
                        segments.Push(edge);
                    foreach (var segment in segments)
                        if (segment.BroadcastPath is { } switched) hops.AddRange(switched);
                        else hops.Add(new(segment.Local.Device, segment.Local.Name,
                            segment.Remote.Device, segment.Remote.Name, 0, 0));

                    yield return new(VirtualPort(local, config, outbound.Cost),
                        VirtualPort(remote, reverseConfig, inbound.Cost),
                        Virtual: new(area, source, destination, first, hops));
                }
            }
        }

        private static bool VirtualAddress(Port port, out IPAddress address) =>
            TopologyIsisRouting.ParseIpv6Address(port.Config.Ipv6Address, out address, out _) &&
            !address.IsIPv6LinkLocal && !address.IsIPv6Multicast &&
            !address.Equals(IPAddress.IPv6Any) && !address.Equals(IPAddress.IPv6Loopback);

        private static Port VirtualPort(TopologyDevice device, TopologyOspfv3VirtualLink config, int cost) =>
            new(device, $"VL-{config.TransitArea}-{config.PeerRouterId}", new()
            {
                Ospfv3Process = device.Cli.RoutingFeatures.Ospfv3.Process,
                Ospfv3PointToPoint = true,
                Ospfv3HelloInterval = config.HelloInterval,
                Ospfv3DeadInterval = config.DeadInterval,
                Ospfv3RetransmitInterval = config.RetransmitInterval
            }, IPAddress.IPv6Any, 0, cost, false);

        internal Neighbor? VirtualEdge(TopologyDevice device, TopologyOspfv3VirtualLink config) =>
            _virtualCandidates[device].FirstOrDefault(edge => edge.Virtual!.Area == config.TransitArea &&
                Id(edge.Remote.Device) == config.PeerRouterId);

        internal IEnumerable<(IPAddress Network, int Length, int Cost)> Prefixes(Path path, uint area) =>
            _packets != null && path.Observer != null
                ? _packets.Prefixes(path.Observer, path.Device, area)
                : AreaPorts[(path.Device, area)].Select(port => (port.Network, port.Length, port.Cost));

        internal Path[] InArea(TopologyDevice start, uint area, TopologyDevice? observer = null)
        {
            // Across an ABR, use the ABR's view of its attached area.
            observer ??= _receiver != null && (area == 0 ? Backbone(_receiver) : AreaPorts.Contains((_receiver, area)))
                ? _receiver : start;
            var key = (start, area, observer);
            if (_paths.TryGetValue(key, out var existing)) return existing;
            var queue = new PriorityQueue<Path, int>();
            var visited = new HashSet<TopologyDevice>();
            var result = new List<Path>();
            queue.Enqueue(new(start, null, 0, observer), 0);
            while (queue.TryDequeue(out var path, out _))
            {
                if (!visited.Add(path.Device)) continue;
                result.Add(path);
                var edges = _edges[(path.Device, area)];
                foreach (var edge in area == 0 ? edges.Concat(_virtualEdges[path.Device]) : edges)
                {
                    if (visited.Contains(edge.Remote.Device)) continue;
                    int? linkCost = _packets == null ? edge.Local.Cost : _packets.LinkCost(observer, edge);
                    if (linkCost == null || edge.Virtual != null && _packets != null && !_packets.Full(edge))
                        continue;
                    int cost = path.Cost + linkCost.Value;
                    queue.Enqueue(new(edge.Remote.Device, path.First ?? edge.Virtual?.FirstHop ?? edge,
                        cost, observer, path, edge), cost);
                }
            }
            return _paths[key] = result.ToArray();
        }
    }

    private static IEnumerable<NssaAdvertisement> NssaAdvertisements(NetworkTopologyData topology, AreaGraph graph, Func<string, bool>? includeProtocol = null)
    {
        foreach (var group in graph.AreaPorts.Where(group => TypeOf(group.Key.Item1, group.Key.Item2) == AreaType.Nssa))
        {
            var (device, area) = group.Key;
            var nssa = device.Cli.RoutingFeatures.Ospfv3.NssaAreas[area];
            bool abr = graph.Backbone(device);
            if (abr && nssa.DefaultOriginate && !nssa.NoSummary)
                yield return new(area, device, new(new(IPAddress.IPv6Any, 0, 0), DefaultCost(device, area), 2, 0), false);
            if (abr && nssa.NoRedistribution) continue;
            // A dual-attached ASBR already originates a Type 5 in its normal area.
            bool propagate = !graph.DevicePorts[device].Any(port => TypeOf(device, port.Config.Ospfv3Area) == AreaType.Normal);
            foreach (var route in Externals(topology, device, graph.DevicePorts[device], includeProtocol))
                yield return new(area, device, route, propagate);
        }
    }

    private static IEnumerable<Translation> Translate(AreaGraph graph, IEnumerable<NssaAdvertisement> advertisements)
    {
        foreach (var advertisement in advertisements.Where(entry => entry.Propagate))
        {
            var candidates = graph.InArea(advertisement.Origin, advertisement.Area)
                .Where(path => graph.Backbone(path.Device) &&
                    path.Device.Cli.RoutingFeatures.Ospfv3.NssaAreas[advertisement.Area].Translator != "never")
                .OrderByDescending(path => TopologyStaticRouting.ParseIp(Id(path.Device), out uint id) ? id : 0)
                .ThenBy(path => path.Device.Id, StringComparer.Ordinal)
                .ToArray();
            var forced = candidates.Where(path =>
                path.Device.Cli.RoutingFeatures.Ospfv3.NssaAreas[advertisement.Area].Translator == "always").ToArray();
            foreach (var candidate in forced.Length > 0 ? forced : candidates.Take(1))
                yield return new(advertisement, candidate.Device);
        }
    }

    private static int DefaultCost(TopologyDevice device, uint area) =>
        device.Cli.RoutingFeatures.Ospfv3.StubDefaultCosts.GetValueOrDefault(area, 1);

    private static IEnumerable<External> Externals(NetworkTopologyData topology, TopologyDevice device,
        IEnumerable<Port> ports, Func<string, bool>? includeProtocol = null)
    {
        var settings = device.Cli.RoutingFeatures.Ospfv3;
        var attached = ports.ToArray();
        if (settings.Redistribution.Count == 0 || !attached.Any(port => TypeOf(device, port.Config.Ospfv3Area) != AreaType.Stub))
            yield break;

        var internalPrefixes = attached.Select(port => $"{port.Network}/{port.Length}").ToHashSet();
        foreach (var (protocol, config) in settings.Redistribution)
        {
            if (includeProtocol != null && !includeProtocol(protocol)) continue;
            IEnumerable<string> candidates = protocol switch
            {
                "static" => TopologyIpv6StaticForwarding.ActiveStaticRoutes(topology, device).Select(entry => entry.Route.Prefix),
                "isis" => TopologyIsisRouting.NativeIpv6Prefixes(topology, device, config.SourceProcess)
                    .Select(prefix => $"{prefix.Network}/{prefix.Length}"),
                "eigrp" when int.TryParse(config.SourceProcess, out int asn) =>
                    TopologyEigrpIpv6.NativePrefixes(topology, device, asn).Select(prefix => $"{prefix.Network}/{prefix.Length}"),
                "bgp" when int.TryParse(config.SourceProcess, out int asn) =>
                    TopologyBgpIpv6.NativeInternalPrefixes(topology, device, asn).Select(prefix => $"{prefix.Network}/{prefix.Length}"),
                "rip" => TopologyRipng.NativePrefixes(topology, device, config.SourceProcess)
                    .Select(prefix => $"{prefix.Network}/{prefix.Length}"),
                "connected" => device.Cli.Running.Where(entry => entry.Value.Vrf.Length == 0 &&
                    !attached.Any(port => port.Name.Equals(entry.Key, StringComparison.OrdinalIgnoreCase)) &&
                    TopologyLinkRuntime.IsIpMapPortOperational(topology, device, entry.Key))
                    .Select(entry => entry.Value.Ipv6Address),
                _ => Array.Empty<string>()
            };
            foreach (string candidate in candidates.Distinct())
            {
                if (!TopologyIpv6StaticForwarding.Prefix(candidate, out var text) || text == "::/0" ||
                    internalPrefixes.Contains(text)) continue;
                var parts = text.Split('/');
                var network = IPAddress.Parse(parts[0]);
                if (network.IsIPv6LinkLocal || network.IsIPv6Multicast) continue;
                var prefix = new IsisIpv6Prefix(network, int.Parse(parts[1]), 0);
                var policy = TopologyRedistribution.EvaluateOspfv3(device.Cli, config.RouteMap, prefix);
                int metric = policy.Metric ?? config.Metric ?? 20;
                int type = policy.MetricType ?? config.MetricType ?? 2;
                if (policy.Permit && metric is >= 0 and < 0xFFFFFF && type is 1 or 2)
                    yield return new(prefix, metric, type, policy.Tag ?? config.Tag ?? 0);
            }
        }
    }

    private sealed class ConsoleEvents
    {
        internal readonly Queue<(long Sequence, TopologyDevice Device, int Generation, string Message)> Logs = new();
        internal long Sequence;
    }

    private static readonly ConditionalWeakTable<NetworkTopologyData, ConsoleEvents> ConsoleLogs = new();

    internal static long SyslogCursor(NetworkTopologyData topology) =>
        ConsoleLogs.TryGetValue(topology, out var events) ? events.Sequence : 0;

    internal static string SyslogSince(NetworkTopologyData topology, TopologyDevice device, ref long cursor)
    {
        if (!ConsoleLogs.TryGetValue(topology, out var events)) return "";
        long after = cursor;
        cursor = events.Sequence;
        if (!TopologyDevicePower.Ready(device)) return "";
        return string.Join("\n", events.Logs.Where(log => log.Sequence > after &&
            log.Device == device && log.Generation == device.PowerGeneration).Select(log => log.Message));
    }

    private static void LogAdjacency(NetworkTopologyData topology, TopologyDevice device, int generation,
        string process, string peer, string port, string before, string after)
    {
        var settings = device.Cli.RoutingFeatures.Ospfv3;
        if (!TopologyDevicePower.Ready(device) || generation != device.PowerGeneration ||
            !settings.LogAdjacencyChanges || !settings.LogAdjacencyDetail && before != "FULL" && after != "FULL") return;

        string message = $"%OSPFv3-5-ADJCHG: Process {process}, Nbr {peer} on {port} from {before} to {after}";
        string stamp = DateTime.Now.ToString("MMM d HH:mm:ss.fff", CultureInfo.InvariantCulture);
        var events = ConsoleLogs.GetOrCreateValue(topology);
        events.Logs.Enqueue((++events.Sequence, device, generation, $"*{stamp}: {message}"));
        if (events.Logs.Count > TopologySyslog.Capacity) events.Logs.Dequeue();
        TopologySyslog.Emit(topology, device, message);
    }

    internal sealed class ObservationState
    {
        private sealed record Adjacency(TopologyDevice Local, string Port, string LocalRouterId,
            string Process, uint Area, AreaType Type, TopologyDevice Remote, string RemotePort, string RemoteRouterId,
            int Generation, int RemoteGeneration);
        private Dictionary<Adjacency, string> _previous = new();
        private Dictionary<LanIdentity, string> _roles = new();
        private HashSet<(TopologyDevice Device, string Process, External Route)> _external = new();
        private HashSet<NssaAdvertisement> _nssa = new();
        private HashSet<Translation> _translations = new();
        private double _nextHello = double.NegativeInfinity;
        private Dictionary<Adjacency, (int Hello, double Due)> _virtualHellos = new();

        internal void ResetCapture()
        {
            _roles.Clear();
            _external.Clear();
            _nssa.Clear();
            _translations.Clear();
            _virtualHellos.Clear();
            _nextHello = double.NegativeInfinity;
        }

        internal void Sample(NetworkTopologyData topology, double now)
        {
            if (_previous.Count == 0 && _external.Count == 0 && _nssa.Count == 0 && _translations.Count == 0 && !topology.Devices.Any(device =>
                device.Cli.RoutingFeatures.Ospfv3.Process.Length != 0)) return;

            bool capture = TopologyCapture.Enabled(topology);
            bool packetEnabled = PacketEnabled(topology);
            if (!capture && packetEnabled)
            {
                _previous.Clear();
                return;
            }

            var graph = new AreaGraph(topology);
            if (capture)
            {
                var originated = graph.DevicePorts.Where(group => group.Any(port => TypeOf(group.Key, port.Config.Ospfv3Area) == AreaType.Normal))
                    .SelectMany(group => Externals(topology, group.Key, group).Select(route =>
                        (Device: group.Key, Process: group.Key.Cli.RoutingFeatures.Ospfv3.Process, Route: route))).ToHashSet();
                foreach (var entry in _external.Except(originated))
                    RecordExternal(topology, entry.Device, entry.Process, entry.Route, "withdrawn");
                foreach (var entry in originated.Except(_external))
                    RecordExternal(topology, entry.Device, entry.Process, entry.Route, "originated");
                _external = originated;

                var nssa = NssaAdvertisements(topology, graph).ToHashSet();
                var translations = Translate(graph, nssa).ToHashSet();
                foreach (var entry in _translations.Except(translations))
                    RecordNssa(topology, entry.Advertisement, entry.Translator, "withdrawn");
                foreach (var entry in _nssa.Except(nssa))
                    RecordNssa(topology, entry, null, "withdrawn");
                foreach (var entry in nssa.Except(_nssa))
                    RecordNssa(topology, entry, null, "originated");
                foreach (var entry in translations.Except(_translations))
                    RecordNssa(topology, entry.Advertisement, entry.Translator, "translated");
                _nssa = nssa;
                _translations = translations;

                var roles = new Dictionary<LanIdentity, string>();
                foreach (var (port, election) in graph.BroadcastRoles)
                {
                    var identity = Identity(port);
                    roles[identity] = election.Role(port);
                    string old = _roles.GetValueOrDefault(identity, "DOWN");
                    if (old != roles[identity])
                        ProtocolEventJournal.Record(topology, port.Device, "OSPFv3",
                            $"IPv6 process {identity.Process}, Area {TopologyStaticRouting.Format(identity.Area)}, " +
                            $"{port.Name} role {old} -> {roles[identity]} ({election.Description})");
                }
                _roles = roles;
            }
            if (packetEnabled)
            {
                _previous.Clear();
                _virtualHellos.Clear();
                return;
            }

            var current = new Dictionary<Adjacency, string>();
            bool periodic = capture && now >= _nextHello;
            var virtualHellos = new Dictionary<Adjacency, (int Hello, double Due)>();
            var transmitted = new HashSet<(Port Source, TopologyVlans.Edge Hop)>();
            foreach (var edge in graph.Links)
            {
                var adjacency = new Adjacency(edge.Local.Device, edge.Local.Name, Id(edge.Local.Device),
                    edge.Local.Config.Ospfv3Process, edge.Local.Config.Ospfv3Area,
                    TypeOf(edge.Local.Device, edge.Local.Config.Ospfv3Area), edge.Remote.Device, edge.Remote.Name,
                    Id(edge.Remote.Device), edge.Local.Device.PowerGeneration, edge.Remote.Device.PowerGeneration);
                current[adjacency] = edge.State;
                if (!capture) continue;
                string old = _previous.GetValueOrDefault(adjacency, "DOWN");
                if (edge.Virtual is { } transit)
                {
                    int interval = Hello(edge.Local);
                    var previous = _virtualHellos.GetValueOrDefault(adjacency);
                    if (old != edge.State || interval != previous.Hello || now >= previous.Due)
                    {
                        ObserveVirtual(topology, transit, $"Hello; Area 0.0.0.0; router ID {adjacency.LocalRouterId}; interval {interval}/{Dead(edge.Local)}");
                        previous = (interval, now + interval);
                    }
                    virtualHellos[adjacency] = previous;
                    continue;
                }
                if (!periodic && old == edge.State) continue;
                string ip = TopologyIpv6StaticForwarding.LinkLocal(adjacency.Local, adjacency.Port).ToString();
                string hello = $"Hello; Area {TopologyStaticRouting.Format(adjacency.Area)}; router ID {adjacency.LocalRouterId}; " +
                    $"E-bit {(adjacency.Type == AreaType.Normal ? 1 : 0)}; N-bit {(adjacency.Type == AreaType.Nssa ? 1 : 0)}";
                if (edge.BroadcastPath is { } path)
                {
                    var election = graph.BroadcastRoles[edge.Local];
                    var hops = path.Where(hop => transmitted.Add((edge.Local, hop))).ToList();
                    TopologyVlans.Observe(topology, hops, "OSPFv3", ip, "ff02::5",
                        $"{hello}; Priority {Priority(edge.Local)}; {election.Description}");
                }
                else
                    SimulatedSpanJournal.Observe(topology, adjacency.Local, adjacency.Port, adjacency.Remote,
                        adjacency.RemotePort, "OSPFv3", ip, "ff02::5", hello + "; synthetic observation");
            }
            foreach (var (adjacency, state) in _previous.Where(pair => !current.ContainsKey(pair.Key)))
                Record(topology, adjacency, state, "DOWN");
            foreach (var (adjacency, state) in current)
            {
                string old = _previous.GetValueOrDefault(adjacency, "DOWN");
                if (old != state) Record(topology, adjacency, old, state);
            }
            if (periodic) _nextHello = now + 10;
            _previous = current;
            _virtualHellos = virtualHellos;
        }

        private static void RecordNssa(NetworkTopologyData topology, NssaAdvertisement entry, TopologyDevice? translator,
            string action)
        {
            var route = entry.Route;
            var device = translator ?? entry.Origin;
            string kind = translator == null ? $"NSSA Type 7 P-bit {(entry.Propagate ? 1 : 0)}" :
                $"NSSA Type 7 to Type 5 by {Id(translator)}";
            ProtocolEventJournal.Record(topology, device, "OSPFv3",
                $"Area {TopologyStaticRouting.Format(entry.Area)}, {kind}, {route.Prefix.Network}/{route.Prefix.Length} " +
                $"ASBR {Id(entry.Origin)} metric {route.Metric} tag {route.Tag}: {action}");
        }

        private static void RecordExternal(NetworkTopologyData topology, TopologyDevice device, string process,
            External route, string action) =>
            ProtocolEventJournal.Record(topology, device, "OSPFv3",
                $"IPv6 process {process}, AS-external {route.Prefix.Network}/{route.Prefix.Length} E{route.Type} metric {route.Metric} tag {route.Tag}: {action}");

        private static void Record(NetworkTopologyData topology, Adjacency adjacency, string before, string after)
        {
            ProtocolEventJournal.Record(topology, adjacency.Local, "OSPFv3",
                $"IPv6 process {adjacency.Process}, Area {TopologyStaticRouting.Format(adjacency.Area)}, neighbor {adjacency.RemoteRouterId} on {adjacency.Port}: {before} -> {after}");
            LogAdjacency(topology, adjacency.Local, adjacency.Generation, adjacency.Process, adjacency.RemoteRouterId,
                adjacency.Port, before, after);
        }
    }

    private static void ObserveVirtual(NetworkTopologyData topology, VirtualTransit transit, string description)
    {
        description += $"; virtual link via transit Area {TopologyStaticRouting.Format(transit.Area)}";
        foreach (var hop in transit.Hops)
        {
            string vlan = hop.Vlan == 0 ? "" : $"; VLAN {hop.Vlan}; " +
                (hop.Tag == 0 ? "untagged" : $"802.1Q tag {hop.Tag}");
            SimulatedSpanJournal.Observe(topology, hop.From, hop.FromPort, hop.To, hop.ToPort, "OSPFv3",
                transit.Source.ToString(), transit.Destination.ToString(), description + vlan + "; simulated");
        }
    }

    internal static IEnumerable<Route> Learn(NetworkTopologyData topology, TopologyDevice source, bool includeBgpImports = true) =>
        source.Cli.RoutingFeatures.Ospfv3.Process.Length == 0 ? Array.Empty<Route>() :
            Learn(topology, source, new(topology, Packets(topology), source), includeBgpImports: includeBgpImports);

    internal static IEnumerable<IsisIpv6Prefix> NativePrefixes(NetworkTopologyData topology, TopologyDevice device, string process)
    {
        if (!string.Equals(device.Cli.RoutingFeatures.Ospfv3.Process, process, StringComparison.Ordinal) || !ForwardsIpv6(device))
            return Array.Empty<IsisIpv6Prefix>();
        var graph = new AreaGraph(topology, Packets(topology), device);
        return graph.DevicePorts[device].Select(port => new IsisIpv6Prefix(port.Network, port.Length, 0))
            .Concat(Learn(topology, device, graph, includeExternal: false)
                .Select(route => new IsisIpv6Prefix(route.Network, route.Length, 0)))
            .Where(prefix => prefix.Length > 0).DistinctBy(prefix => (prefix.Network, prefix.Length));
    }

    private static IEnumerable<Route> Learn(NetworkTopologyData topology, TopologyDevice source, AreaGraph graph,
        bool includeExternal = true, bool includeBgpImports = true)
    {
        var local = source.Cli.Running.Where(entry => TopologyLinkRuntime.IsIpMapPortOperational(topology, source, entry.Key))
            .Select(entry => TopologyIpv6StaticForwarding.Prefix(entry.Value.Ipv6Address, out var prefix) ? prefix : "")
            .ToHashSet(StringComparer.Ordinal);
        var routes = new Dictionary<(IPAddress, int), Route>();
        var externalPaths = new Dictionary<TopologyDevice, Path>();

        void ReachExternal(Path path, uint area)
        {
            if (path.First == null || path.Device == source || TypeOf(path.Device, area) != AreaType.Normal) return;
            if (!externalPaths.TryGetValue(path.Device, out var current) || path.Cost < current.Cost)
                externalPaths[path.Device] = path;
        }

        void OfferPrefix(Path path, IPAddress network, int length, int cost, bool interArea)
        {
            if (path.First is not { } first || local.Contains($"{network}/{length}")) return;
            var key = (network, length);
            if (routes.TryGetValue(key, out var current) &&
                (current.InterArea == interArea ? current.Cost <= cost : interArea))
                return;
            var nextHop = TopologyIpv6StaticForwarding.LinkLocal(first.Remote.Device, first.Remote.Name);
            routes[key] = new(network, length, cost, first.Local.Name, nextHop, interArea);
        }

        void Offer(Path path, uint area, bool interArea)
        {
            foreach (var prefix in graph.Prefixes(path, area))
                OfferPrefix(path, prefix.Network, prefix.Length, path.Cost + prefix.Cost, interArea);
        }

        var sourceAreas = graph.Areas(source).ToArray();
        foreach (uint area in sourceAreas)
            foreach (var path in graph.InArea(source, area))
            {
                Offer(path, area, interArea: false);
                if (TypeOf(source, area) == AreaType.Normal) ReachExternal(path, area);
            }

        bool normalReceiver = sourceAreas.Any(area => TypeOf(source, area) == AreaType.Normal);
        // Cross-area traffic uses Area 0 between ABRs. A router with only
        // non-backbone attachments cannot be used as an inter-area shortcut.
        IEnumerable<Path> entries = sourceAreas.Contains(0u)
            ? new[] { new Path(source, null, 0) }
            : sourceAreas.Length == 1
                ? graph.InArea(source, sourceAreas[0]).Where(path => graph.Backbone(path.Device))
                : Array.Empty<Path>();
        foreach (var entry in entries)
        {
            if (sourceAreas.Length == 1)
            {
                uint area = sourceAreas[0];
                var abr = entry.Device.Cli.RoutingFeatures.Ospfv3;
                bool stub = abr.StubAreas.TryGetValue(area, out bool noSummary);
                bool suppress = noSummary || abr.NssaAreas.GetValueOrDefault(area)?.NoSummary == true;
                if (stub || suppress)
                    OfferPrefix(entry, IPAddress.IPv6Any, 0, entry.Cost + DefaultCost(entry.Device, area), interArea: true);
                if (suppress) continue;
            }

            foreach (var backbone in graph.InArea(entry.Device, 0))
            {
                var toBackbone = new Path(backbone.Device, entry.First ?? backbone.First, entry.Cost + backbone.Cost, backbone.Observer);
                Offer(toBackbone, 0, interArea: true);
                if (normalReceiver) ReachExternal(toBackbone, 0);
                foreach (uint area in graph.Areas(backbone.Device))
                {
                    if (area == 0 || (!sourceAreas.Contains(0u) && sourceAreas.Contains(area))) continue;
                    var ranges = backbone.Device.Cli.RoutingFeatures.Ospfv3.AreaRanges.Where(range => range.Area == area)
                        .Select(range => range.Prefix.Split('/'))
                        .Select(parts => (Network: IPAddress.Parse(parts[0]), Length: int.Parse(parts[1])))
                        .OrderByDescending(range => range.Length).ToArray();
                    var summaryCosts = new Dictionary<(IPAddress Network, int Length), int>();
                    foreach (var exit in graph.InArea(backbone.Device, area))
                    {
                        var path = new Path(exit.Device, toBackbone.First ?? exit.First, toBackbone.Cost + exit.Cost, exit.Observer);
                        foreach (var prefix in graph.Prefixes(path, area))
                        {
                            int cost = path.Cost + prefix.Cost;
                            var range = ranges.FirstOrDefault(candidate => candidate.Length <= prefix.Length &&
                                TopologyIpv6StaticForwarding.OnLink(prefix.Network, candidate.Network, candidate.Length));
                            if (range.Network == null)
                                OfferPrefix(path, prefix.Network, prefix.Length, cost, interArea: true);
                            else
                                summaryCosts[range] = Math.Max(summaryCosts.GetValueOrDefault(range), cost);
                        }
                        if (normalReceiver && TypeOf(backbone.Device, area) == AreaType.Normal) ReachExternal(path, area);
                    }
                    foreach (var (range, cost) in summaryCosts)
                        OfferPrefix(toBackbone, range.Network, range.Length, cost, interArea: true);
                }
            }
        }

        // BGP next-hop resolution cannot rely on an OSPFv3 route imported from BGP.
        bool IncludeProtocol(string protocol) => includeBgpImports || protocol != "bgp";

        var locallyRedistributed = new Lazy<HashSet<(IPAddress, int)>>(() =>
            Externals(topology, source, graph.DevicePorts[source], protocol => (protocol is "isis" or "rip" or "bgp") && IncludeProtocol(protocol))
                .Select(route => (route.Prefix.Network, route.Prefix.Length)).ToHashSet());
        void OfferExternal(Path path, External external, TopologyDevice asbr, bool nssa, string translator = "")
        {
            if (path.First is not { } first || asbr == source) return;
            var key = (external.Prefix.Network, external.Prefix.Length);
            // Preserve the native source path on a border originating this external.
            if (local.Contains($"{key.Network}/{key.Length}") || locallyRedistributed.Value.Contains(key)) return;
            int cost = external.Metric + (external.Type == 1 ? path.Cost : 0);
            if (routes.TryGetValue(key, out var current) && (current.ExternalType == 0 ||
                (current.ExternalType, current.Cost, current.InternalCost, !current.Nssa)
                    .CompareTo((external.Type, cost, path.Cost, !nssa)) <= 0))
                return;
            routes[key] = new(key.Network, key.Length, cost, first.Local.Name,
                TopologyIpv6StaticForwarding.LinkLocal(first.Remote.Device, first.Remote.Name), false,
                external.Type, path.Cost, external.Tag, Id(asbr), nssa, translator);
        }

        if (includeExternal)
        {
            foreach (var path in externalPaths.Values.OrderBy(path => Id(path.Device), StringComparer.Ordinal))
            {
                foreach (var external in Externals(topology, path.Device, graph.DevicePorts[path.Device], IncludeProtocol))
                    OfferExternal(path, external, path.Device, nssa: false);
                var settings = path.Device.Cli.RoutingFeatures.Ospfv3;
                if (settings.DefaultOriginate && (settings.DefaultOriginateAlways ||
                    TopologyIpv6StaticForwarding.ActiveStaticRoutes(topology, path.Device).Any(entry => entry.Route.Prefix == "::/0")))
                    OfferExternal(path, new(new(IPAddress.IPv6Any, 0, 0), 1, 2, 0), path.Device, nssa: false);
            }

            var nssaRoutes = NssaAdvertisements(topology, graph, IncludeProtocol).ToArray();
            foreach (var entry in nssaRoutes)
            {
                if (!sourceAreas.Contains(entry.Area) || TypeOf(source, entry.Area) != AreaType.Nssa ||
                    entry.Route.Prefix.Length == 0 && normalReceiver) continue;
                var path = graph.InArea(source, entry.Area).FirstOrDefault(path => path.Device == entry.Origin);
                if (path != null) OfferExternal(path, entry.Route, entry.Origin, nssa: true);
            }

            foreach (var translation in Translate(graph, nssaRoutes))
            {
                var entry = translation.Advertisement;
                if (sourceAreas.Contains(entry.Area) && TypeOf(source, entry.Area) == AreaType.Nssa ||
                    !externalPaths.TryGetValue(translation.Translator, out var path)) continue;
                int nssaCost = graph.InArea(translation.Translator, entry.Area).Single(exit => exit.Device == entry.Origin).Cost;
                OfferExternal(path with { Cost = path.Cost + nssaCost }, entry.Route, entry.Origin,
                    nssa: false, Id(translation.Translator));
            }
        }

        foreach (var route in routes.Values.OrderBy(route => route.Network.ToString(), StringComparer.Ordinal).ThenBy(route => route.Length))
            yield return route;
    }

    internal static IEnumerable<string> RouteLines(NetworkTopologyData topology, TopologyDevice device)
    {
        foreach (var route in Learn(topology, device))
        {
            string prefix = $"{route.Network}/{route.Length}";
            if (TopologyIpv6StaticForwarding.ShowRoutes(topology, device).Any(line => line.StartsWith($"S  {prefix} ", StringComparison.Ordinal)))
                continue;
            string nxType = route.ExternalType > 0 ? $"{(route.Nssa ? "nssa-type" : "type")}-{route.ExternalType}" : route.InterArea ? "inter" : "intra";
            string iosCode = route.ExternalType > 0 ? $"O{(route.Nssa ? "N" : "E")}{route.ExternalType}" : route.InterArea ? "OI" : "O ";
            yield return Nexus(device)
                ? $"{prefix}\n    *via {route.NextHop}, {route.Port}, [110/{route.Cost}], ospfv3-{device.Cli.RoutingFeatures.Ospfv3.Process}, {nxType}"
                : $"{iosCode} {prefix} [110/{route.Cost}] via {route.NextHop}, {route.Port}";
        }
    }

    internal static string Show(NetworkTopologyData topology, TopologyDevice device, string subject, string? interfaceName)
    {
        var settings = device.Cli.RoutingFeatures.Ospfv3;
        if (settings.Process.Length == 0) return "OSPFv3 is not enabled.";
        var packets = Packets(topology);
        var graph = new AreaGraph(topology, packets, device);
        var ports = graph.DevicePorts[device];
        var neighbors = graph.Links.Where(edge => edge.Local.Device == device)
            .Select(edge => packets == null ? edge : edge with { State = packets.State(edge) })
            .Where(edge => packets == null || edge.State != "DOWN").ToArray();
        if (subject is "virtual-link" or "virtual-links")
        {
            var rows = settings.VirtualLinks.Select(config =>
            {
                var edge = graph.VirtualEdge(device, config);
                bool mismatch = edge != null && !TimersMatch(edge);
                string state = edge == null || mismatch ? "DOWN" : packets?.State(edge) ?? "FULL";
                string row = $"Peer {config.PeerRouterId}, Transit area {TopologyStaticRouting.Format(config.TransitArea)}, State {state}";
                if (edge?.Virtual is { } transit)
                    row += $", Cost {edge.Local.Cost}, via {transit.FirstHop.Local.Name}, {transit.Source} -> {transit.Destination}";
                row += $", Hello {config.HelloInterval ?? TopologyOspfv3VirtualLink.DefaultHello}s, " +
                    $"Dead {config.DeadInterval ?? TopologyOspfv3VirtualLink.DefaultDead}s, " +
                    $"Retransmit {config.RetransmitInterval ?? TopologyOspfv3VirtualLink.DefaultRetransmit}s";
                return mismatch && edge != null
                    ? $"{row} (timer mismatch, peer Hello {Hello(edge.Remote)}s, Dead {Dead(edge.Remote)}s)"
                    : row;
            });
            return string.Join("\n", rows.DefaultIfEmpty("No OSPFv3 virtual links configured."));
        }
        if (subject == "database" && interfaceName == "packet")
            return packets?.ShowDatabase(device) ?? "OSPFv3 packet simulation is off.";
        if (subject == "database" && interfaceName == "retransmissions")
            return packets?.ShowPending(device) ?? "OSPFv3 packet simulation is off.";
        if (subject == "database")
        {
            var nssa = NssaAdvertisements(topology, graph).ToArray();
            if (interfaceName == "nssa-external")
            {
                var rows = nssa.Where(entry => TypeOf(device, entry.Area) == AreaType.Nssa &&
                    graph.AreaPorts.Contains((device, entry.Area)) &&
                    graph.InArea(device, entry.Area).Any(path => path.Device == entry.Origin))
                    .Select(entry => $"{entry.Route.Prefix.Network}/{entry.Route.Prefix.Length}  " +
                        $"Area {TopologyStaticRouting.Format(entry.Area)}  Type 7  " +
                        $"Router {Id(entry.Origin)}  N{entry.Route.Type}  Metric {entry.Route.Metric}  " +
                        $"Tag {entry.Route.Tag}  P-bit {(entry.Propagate ? 1 : 0)}");
                return string.Join("\n", rows.Prepend("OSPFv3 NSSA Type 7 routes (simulated)"));
            }
            var local = ports.Any(port => TypeOf(device, port.Config.Ospfv3Area) == AreaType.Normal)
                ? Externals(topology, device, ports)
                : Enumerable.Empty<External>();
            var originated = local.Select(route =>
                $"{route.Prefix.Network}/{route.Prefix.Length}  ASBR {Id(device)}  E{route.Type}  Metric {route.Metric}  Tag {route.Tag}");
            var translations = Translate(graph, nssa).Where(entry => entry.Translator == device).Select(entry =>
            {
                var route = entry.Advertisement.Route;
                return $"{route.Prefix.Network}/{route.Prefix.Length}  ASBR {Id(entry.Advertisement.Origin)}  " +
                    $"E{route.Type}  Metric {route.Metric}  Tag {route.Tag}  Type 5 translated by {Id(device)}";
            });
            var learned = Learn(topology, device, graph).Where(route => route.ExternalType > 0 && !route.Nssa)
                .Select(route => $"{route.Network}/{route.Length}  ASBR {route.Asbr}  E{route.ExternalType}  " +
                    $"Metric {route.Cost - (route.ExternalType == 1 ? route.InternalCost : 0)}  Tag {route.Tag}" +
                    (route.Translator.Length == 0 ? "" : $"  Type 5 translated by {route.Translator}"));
            return string.Join("\n", originated.Concat(translations).Concat(learned)
                .Prepend("OSPFv3 AS-external routes (simulated, selected routes and local originations)"));
        }
        if (subject == "neighbor")
        {
            var rows = neighbors.Select(edge =>
                $"{Id(edge.Remote.Device),-16} {edge.State}/{edge.RemoteRole}  " +
                $"{edge.Virtual?.Destination ?? TopologyIpv6StaticForwarding.LinkLocal(edge.Remote.Device, edge.Remote.Name),-27} {edge.Local.Name}");
            string heading = neighbors.Any(edge => edge.Virtual != null) ? "IPv6 address" : "Link-local address";
            return string.Join("\n", rows.Prepend($"Neighbor ID      State   {heading,-28}Interface"));
        }
        if (subject == "interface")
        {
            return string.Join("\n", ports.Where(port => interfaceName == null || port.Name.Equals(interfaceName, StringComparison.OrdinalIgnoreCase))
                .Select(port => $"{port.Name}, Area {TopologyStaticRouting.Format(port.Config.Ospfv3Area)}, Cost {port.Cost}, " +
                    (port.Passive ? "Passive" : PointToPoint(port) ? "POINT_TO_POINT" : "BROADCAST") +
                    (graph.BroadcastRoles.TryGetValue(port, out var election)
                        ? $", State {election.Role(port)}, Priority {Priority(port)}, {election.Description}" : "") +
                    $", Adjacent neighbors {neighbors.Count(edge => edge.Local == port && edge.State == "FULL")}")
                .DefaultIfEmpty("No active OSPFv3 interfaces."));
        }
        var activeAreas = graph.Areas(device).OrderBy(area => area).ToArray();
        return $"OSPFv3 {settings.Process}, Router ID {settings.RouterId}, IPv6 Unicast" +
            (activeAreas.Length == 0 ? "\nNo active OSPFv3 areas." :
                "\nActive areas: " + string.Join(", ", activeAreas.Select(TopologyStaticRouting.Format))) +
            (activeAreas.Length > 1 && activeAreas.Contains(0u) ? "\nArea border router" : "") +
            string.Concat(activeAreas.Where(settings.StubAreas.ContainsKey).Select(area =>
                $"\nArea {TopologyStaticRouting.Format(area)}: stub" +
                (settings.StubAreas[area] ? ", no-summary" : "") +
                $", default cost {DefaultCost(device, area)}")) +
            string.Concat(activeAreas.Where(settings.NssaAreas.ContainsKey).Select(area =>
                $"\nArea {TopologyStaticRouting.Format(area)}: NSSA" +
                (settings.NssaAreas[area].NoSummary ? ", no-summary" : "") +
                (settings.NssaAreas[area].DefaultOriginate ? ", default-information-originate" : "") +
                $", translator {(settings.NssaAreas[area].Translator is { Length: > 0 } mode ? mode : "candidate")}"));
    }

    internal static void AppendProcess(StringBuilder output, TopologyOspfv3Settings settings, bool nexus)
    {
        if (settings.Process.Length == 0) return;
        output.Append(settings.Legacy ? "\nipv6 router ospf " : "\nrouter ospfv3 ").Append(settings.Process);
        if (settings.RouterId.Length > 0) output.Append("\n router-id ").Append(settings.RouterId);
        if (!settings.LogAdjacencyChanges) output.Append("\n no log-adjacency-changes");
        else if (settings.LogAdjacencyDetail) output.Append("\n log-adjacency-changes detail");
        if (settings.PacketSimulation) output.Append("\n simulation packet-mode");
        if (!nexus)
            foreach (string port in settings.PassiveInterfaces) output.Append("\n passive-interface ").Append(port);
        if (!nexus && !settings.Legacy && settings.Ipv6Family)
            output.Append("\n address-family ipv6 unicast");
        string indent = !nexus && !settings.Legacy && settings.Ipv6Family ? "  " : " ";
        foreach (var link in settings.VirtualLinks.OrderBy(link => link.TransitArea).ThenBy(link => link.PeerRouterId, StringComparer.Ordinal))
        {
            string area = nexus ? TopologyStaticRouting.Format(link.TransitArea) :
                link.TransitArea.ToString(System.Globalization.CultureInfo.InvariantCulture);
            output.Append($"\n{indent}area {area} virtual-link {link.PeerRouterId}");
            string separator = nexus ? "\n" + indent + " " : " ";
            if (link.HelloInterval is int hello) output.Append($"{separator}hello-interval {hello}");
            if (link.DeadInterval is int dead) output.Append($"{separator}dead-interval {dead}");
            if (link.RetransmitInterval is int retry) output.Append($"{separator}retransmit-interval {retry}");
        }
        foreach (var area in settings.StubAreas.Keys.Union(settings.NssaAreas.Keys).Union(settings.StubDefaultCosts.Keys).Order())
        {
            string id = nexus ? TopologyStaticRouting.Format(area) : area.ToString(System.Globalization.CultureInfo.InvariantCulture);
            if (settings.StubAreas.TryGetValue(area, out bool noSummary))
                output.Append($"\n{indent}area {id} stub{(noSummary ? " no-summary" : "")}");
            if (settings.NssaAreas.TryGetValue(area, out var nssa))
            {
                output.Append($"\n{indent}area {id} nssa");
                if (nssa.NoRedistribution) output.Append(" no-redistribution");
                if (nssa.DefaultOriginate) output.Append(" default-information-originate");
                if (nssa.NoSummary) output.Append(" no-summary");
                if (nssa.Translator.Length > 0)
                    output.Append($"\n{indent}area {id} nssa translate type7 {nssa.Translator}");
            }
            if (settings.StubDefaultCosts.TryGetValue(area, out int cost))
                output.Append($"\n{indent}area {id} default-cost {cost}");
        }
        foreach (var range in settings.AreaRanges.OrderBy(range => range.Area).ThenBy(range => range.Prefix, StringComparer.Ordinal))
            output.Append($"\n{indent}area {range.Area} range {range.Prefix}");
        if (settings.DefaultOriginate)
            output.Append($"\n{indent}default-information originate{(settings.DefaultOriginateAlways ? " always" : "")}");
        if (nexus && settings.Redistribution.Count > 0) output.Append("\n address-family ipv6 unicast");
        foreach (var (protocol, rule) in settings.Redistribution.OrderBy(entry => entry.Key, StringComparer.Ordinal))
        {
            string source = nexus && protocol == "connected" ? "direct" : protocol;
            output.Append(nexus ? "\n  " : "\n" + indent).Append("redistribute ").Append(source);
            if (rule.SourceProcess.Length > 0) output.Append(' ').Append(rule.SourceProcess);
            if (rule.Metric is int metric) output.Append($" metric {metric}");
            if (rule.MetricType is int type) output.Append($" metric-type {type}");
            if (rule.Tag is uint tag) output.Append($" tag {tag}");
            if (rule.RouteMap.Length > 0) output.Append($" route-map {rule.RouteMap}");
        }
        if (!nexus && !settings.Legacy && settings.Ipv6Family)
            output.Append("\n exit-address-family");
        output.Append("\n!");
    }

    internal static void AppendPort(StringBuilder output, TopologyCliInterface port, TopologyOspfv3Settings settings, bool nexus)
    {
        if (port.Ospfv3Process.Length > 0)
        {
            if (nexus) output.Append($"\n ipv6 router ospfv3 {port.Ospfv3Process} area {TopologyStaticRouting.Format(port.Ospfv3Area)}");
            else if (settings.Legacy) output.Append($"\n ipv6 ospf {port.Ospfv3Process} area {port.Ospfv3Area}");
            else output.Append($"\n ospfv3 {port.Ospfv3Process} ipv6 area {port.Ospfv3Area}");
        }
        string keyword = settings.Legacy ? "ipv6 ospf" : "ospfv3";
        if (port.Ospfv3PointToPoint) output.Append($"\n {keyword} network point-to-point");
        if (port.Ospfv3Priority is int priority) output.Append($"\n {keyword} priority {priority}");
        if (port.Ospfv3HelloInterval is int hello) output.Append($"\n {keyword} hello-interval {hello}");
        if (port.Ospfv3DeadInterval is int dead) output.Append($"\n {keyword} dead-interval {dead}");
        if (port.Ospfv3RetransmitInterval is int retry) output.Append($"\n {keyword} retransmit-interval {retry}");
        if (port.Ospfv3Cost is int cost) output.Append($"\n {keyword} cost {cost}");
        if (port.Ospfv3Passive) output.Append("\n ospfv3 passive-interface");
    }
}

public sealed partial class TopologyCliEngine
{
    private const int Ospfv3Mode = 30;
    private const int Ospfv3FamilyMode = 31;
    private const int Ospfv3VirtualLinkMode = 32;
    private static readonly string[] Ospfv3VirtualLinkTimers = { "hello-interval", "dead-interval", "retransmit-interval" };
    private (uint Area, string Peer) _ospfv3VirtualLink;

    private IEnumerable<string[]> Ospfv3Grammar(int mode)
    {
        if (_device.Kind != "Router" && !IsNxos) yield break;
        if (mode == 1)
        {
            foreach (string kind in new[] { "hello", "lsu", "lsack" })
                yield return new[] { "debug", "ospfv3", "simulate", "drop", kind, "<count>" };
            foreach (string spelling in IsNxos ? new[] { "show ipv6 ospfv3", "show ospfv3" } :
                new[] { "show ospfv3", "show ipv6 ospf" })
            {
                yield return spelling.Split(' ');
                yield return (spelling + " <tag>").Split(' ');
                string virtualLinks = IsNxos ? "virtual-link" : "virtual-links";
                yield return (spelling + " " + virtualLinks).Split(' ');
                yield return (spelling + " <tag> " + virtualLinks).Split(' ');
                if (IsNxos)
                {
                    yield return (spelling + " virtual-link brief").Split(' ');
                    yield return (spelling + " <tag> virtual-link brief").Split(' ');
                }
                else if (spelling == "show ospfv3")
                {
                    yield return (spelling + " ipv6 virtual-links").Split(' ');
                    yield return (spelling + " <tag> ipv6 virtual-links").Split(' ');
                }
                yield return (spelling + " interface <interface>").Split(' ');
                yield return (spelling + " <tag> interface <interface>").Split(' ');
                foreach (string subject in new[] { "packet", "retransmissions" })
                {
                    yield return (spelling + " database " + subject).Split(' ');
                    yield return (spelling + " <tag> database " + subject).Split(' ');
                }
                yield return (spelling + " database external").Split(' ');
                yield return (spelling + " <tag> database external").Split(' ');
                yield return (spelling + " database nssa-external").Split(' ');
                yield return (spelling + " <tag> database nssa-external").Split(' ');
                foreach (string subject in new[] { IsNxos ? "neighbors" : "neighbor", "interface" })
                {
                    yield return (spelling + " " + subject).Split(' ');
                    yield return (spelling + " <tag> " + subject).Split(' ');
                }
            }
            yield break;
        }
        if (mode == Ospfv3VirtualLinkMode)
        {
            yield return new[] { "exit" };
            yield return new[] { "end" };
            foreach (string timer in Ospfv3VirtualLinkTimers)
            {
                yield return new[] { timer, "<seconds>" };
                yield return new[] { "no", timer };
            }
            yield break;
        }
        if (mode is Ospfv3Mode or Ospfv3FamilyMode)
        {
            yield return new[] { "exit" };
            yield return new[] { "end" };
            yield return new[] { "log-adjacency-changes" };
            yield return new[] { "log-adjacency-changes", "detail" };
            yield return new[] { "no", "log-adjacency-changes" };
            yield return new[] { "no", "log-adjacency-changes", "detail" };
            yield return new[] { "simulation", "packet-mode" };
            yield return new[] { "no", "simulation", "packet-mode" };
            if (!IsNxos)
            {
                yield return new[] { "area", "<area>", "range", "<ipv6-prefix>" };
                yield return new[] { "no", "area", "<area>", "range", "<ipv6-prefix>" };
                yield return new[] { "default-information", "originate" };
                yield return new[] { "default-information", "originate", "always" };
                yield return new[] { "no", "default-information", "originate" };
            }
            string[] virtualLink = { "area", "<area>", "virtual-link", "<ipv4>" };
            yield return new[] { "no", "area", "<area>", "virtual-link", "<ipv4>" };
            if (IsNxos) yield return virtualLink;
            else
                foreach (var form in IgpOptions(virtualLink,
                    Ospfv3VirtualLinkTimers.Select(timer => new[] { timer, "<seconds>" }).ToList()))
                    yield return form;
            yield return new[] { "area", "<area>", "stub" };
            yield return new[] { "area", "<area>", "stub", "no-summary" };
            yield return new[] { "no", "area", "<area>", "stub" };
            yield return new[] { "no", "area", "<area>", "stub", "no-summary" };
            yield return new[] { "area", "<area>", "default-cost", "<cost>" };
            yield return new[] { "no", "area", "<area>", "default-cost" };
            yield return new[] { "no", "area", "<area>", "default-cost", "<cost>" };
            string[] nssa = { "area", "<area>", "nssa" };
            foreach (var form in IgpOptions(nssa, new()
            {
                new[] { "no-redistribution" }, new[] { "default-information-originate" }, new[] { "no-summary" }
            }))
            {
                yield return form;
                yield return form.Prepend("no").ToArray();
            }
            if (!IsNxos)
            {
                yield return nssa.Concat(new[] { "default-information-originate", "nssa-only" }).ToArray();
                yield return nssa.Concat(new[] { "default-information-originate", "nssa-only" }).Prepend("no").ToArray();
            }
            foreach (string translator in IsNxos ? new[] { "always", "never" } : new[] { "always" })
            {
                var form = nssa.Concat(new[] { "translate", "type7", translator }).ToArray();
                yield return form;
                yield return form.Prepend("no").ToArray();
            }
            foreach (string protocol in IsNxos ? new[] { "static", "direct" } : new[] { "static", "connected", "isis", "eigrp", "rip", "bgp" })
            {
                var command = protocol switch
                {
                    "isis" or "rip" => new[] { "redistribute", protocol, "<name>" },
                    "eigrp" or "bgp" => new[] { "redistribute", protocol, "<as>" },
                    _ => new[] { "redistribute", protocol }
                };
                yield return command.Prepend("no").ToArray();
                if (IsNxos)
                {
                    yield return new[] { "redistribute", protocol, "route-map", "<name>" };
                    yield return new[] { "no", "redistribute", protocol, "route-map", "<name>" };
                    continue;
                }
                var options = new List<string[]>
                {
                    new[] { "metric", "<metric>" }, new[] { "metric-type", "<type>" },
                    new[] { "tag", "<tag>" }, new[] { "route-map", "<name>" }
                };
                foreach (var form in IgpOptions(command, options))
                    yield return form;
            }
            if (mode == Ospfv3Mode)
            {
                yield return new[] { "router-id", "<ipv4>" };
                yield return new[] { "address-family", "ipv6", "unicast" };
            }
            else yield return new[] { "exit-address-family" };
            if (!IsNxos)
            {
                yield return new[] { "passive-interface", "<interface>" };
                yield return new[] { "no", "passive-interface", "<interface>" };
            }
            yield break;
        }

        if (mode == 3)
            foreach (string keyword in IsNxos ? new[] { "ospfv3" } : new[] { "ospfv3", "ipv6 ospf" })
                foreach (string timer in new[] { "hello-interval", "dead-interval", "retransmit-interval" })
                {
                    yield return (keyword + " " + timer + " <seconds>").Split(' ');
                    yield return ("no " + keyword + " " + timer).Split(' ');
                }

        string[] commands = mode switch
        {
            2 when IsNxos => new[] { "router ospfv3 <tag>" },
            2 => new[] { "router ospfv3 <process>", "ipv6 router ospf <process>" },
            3 when IsNxos => new[] { "ipv6 router ospfv3 <tag> area <area>", "ospfv3 passive-interface",
                "ospfv3 network point-to-point", "ospfv3 network broadcast", "ospfv3 priority <priority>", "ospfv3 cost <cost>" },
            3 => new[] { "ospfv3 <process> ipv6 area <area>", "ospfv3 <process> area <area> ipv6",
                "ipv6 ospf <process> area <area>", "ospfv3 network point-to-point", "ospfv3 cost <cost>",
                "ospfv3 network broadcast", "ospfv3 priority <priority>", "ipv6 ospf priority <priority>",
                "ipv6 ospf network broadcast", "ipv6 ospf network point-to-point", "ipv6 ospf cost <cost>" },
            _ => Array.Empty<string>()
        };
        foreach (string command in commands)
        {
            yield return command.Split(' ');
            yield return ("no " + (command.EndsWith(" <cost>", StringComparison.Ordinal) ? command[..^7] : command)).Split(' ');
            if (command.EndsWith(" <priority>", StringComparison.Ordinal))
                yield return ("no " + command[..^11]).Split(' ');
            if (command.EndsWith(" network point-to-point", StringComparison.Ordinal))
                yield return ("no " + command[..^15]).Split(' ');
        }
    }

    private string ShowOspfv3Routes()
    {
        if (_topology == null) return "% Topology unavailable";
        var lines = TopologyOspfv3.RouteLines(_topology, _device).ToArray();
        return lines.Length == 0 ? "No IPv6 OSPFv3 routes." : string.Join("\n", lines);
    }

    private static bool TryOspfv3Area(string area, out uint areaId) =>
        uint.TryParse(area, System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out areaId) ||
        TopologyStaticRouting.ParseIp(area, out areaId);

    private string ConfigureOspfv3VirtualLink(TopologyOspfv3Settings settings, string[] tokens, bool remove)
    {
        if (!TryOspfv3Area(tokens[1], out uint area) || area == 0)
            return "% OSPFv3 virtual links require a nonzero transit area.";
        if (!TopologyStaticRouting.ParseIp(tokens[3], out uint peer) || peer == 0)
            return "% Invalid OSPFv3 virtual-link peer router ID.";
        string routerId = TopologyStaticRouting.Format(peer);
        var links = settings.VirtualLinks;
        int index = links.FindIndex(link => link.TransitArea == area && link.PeerRouterId == routerId);
        if (remove)
        {
            if (index >= 0) links.RemoveAt(index);
            return "";
        }
        if (routerId == settings.RouterId)
            return "% An OSPFv3 virtual link requires a different router ID.";
        if (settings.StubAreas.ContainsKey(area) || settings.NssaAreas.ContainsKey(area))
            return "% OSPFv3 virtual links require a normal transit area.";

        var config = index < 0 ? new(area, routerId) : links[index];
        for (int offset = 4; offset < tokens.Length; offset += 2)
        {
            if (!TryOspfv3Interval(tokens[offset + 1], out int seconds)) return Ospfv3IntervalError;
            config = SetVirtualLinkTimer(config, tokens[offset], seconds);
        }
        if (index < 0) links.Add(config);
        else links[index] = config;
        if (IsNxos)
        {
            _ospfv3VirtualLink = (area, routerId);
            _mode = Ospfv3VirtualLinkMode;
        }
        return "";
    }

    private const string Ospfv3IntervalError = "% OSPFv3 interval must be between 1 and 65535 seconds.";
    private static bool TryOspfv3Interval(string value, out int seconds) =>
        int.TryParse(value, out seconds) && seconds is >= 1 and <= 65535;

    private static TopologyOspfv3VirtualLink SetVirtualLinkTimer(TopologyOspfv3VirtualLink config, string timer, int? seconds) =>
        timer switch
        {
            "hello-interval" => config with { HelloInterval = seconds },
            "dead-interval" => config with { DeadInterval = seconds },
            "retransmit-interval" => config with { RetransmitInterval = seconds },
            _ => throw new ArgumentOutOfRangeException(nameof(timer))
        };

    private string ConfigureOspfv3StubArea(TopologyOspfv3Settings settings, string[] tokens, bool remove)
    {
        if (!TryOspfv3Area(tokens[1], out uint area)) return "% Invalid OSPFv3 area ID.";
        if (area == 0) return "% OSPFv3 Area 0 cannot be configured as stub or NSSA.";
        if (!remove && tokens[2] == "stub" && settings.NssaAreas.ContainsKey(area))
            return "% Remove NSSA configuration before configuring the area as stub.";
        if (tokens[2] == "stub")
        {
            if (!remove && settings.VirtualLinks.Any(link => link.TransitArea == area))
                return "% Remove OSPFv3 virtual links before configuring the transit area as stub.";
            if (!remove) settings.StubAreas[area] = tokens.Length == 4;
            else if (tokens.Length == 3) settings.StubAreas.Remove(area);
            else if (settings.StubAreas.ContainsKey(area)) settings.StubAreas[area] = false;
        }
        else if (remove) settings.StubDefaultCosts.Remove(area);
        else
        {
            if (!int.TryParse(tokens[3], out int cost) || cost is < 0 or >= 0xFFFFFF)
                return "% OSPFv3 default cost must be between 0 and 16777214.";
            settings.StubDefaultCosts[area] = cost;
        }
        return "";
    }

    private static string ConfigureOspfv3Nssa(TopologyOspfv3Settings settings, string[] tokens, bool remove)
    {
        if (!TryOspfv3Area(tokens[1], out uint area)) return "% Invalid OSPFv3 area ID.";
        if (area == 0) return "% OSPFv3 Area 0 cannot be configured as NSSA.";
        if (settings.StubAreas.ContainsKey(area))
            return "% Remove stub configuration before configuring the area as NSSA.";
        if (remove && tokens.Length == 3)
        {
            settings.NssaAreas.Remove(area);
            return "";
        }

        if (!remove && settings.VirtualLinks.Any(link => link.TransitArea == area))
            return "% Remove OSPFv3 virtual links before configuring the transit area as NSSA.";
        var current = settings.NssaAreas.GetValueOrDefault(area);
        if (remove && current == null) return "";
        current ??= new();
        foreach (string option in tokens.Skip(3))
            current = option switch
            {
                "default-information-originate" => current with { DefaultOriginate = !remove },
                "no-summary" => current with { NoSummary = !remove },
                "no-redistribution" => current with { NoRedistribution = !remove },
                "always" or "never" when !remove || current.Translator == option =>
                    current with { Translator = remove ? "" : option },
                _ => current
            };
        settings.NssaAreas[area] = current;
        return "";
    }

    private string ConfigureOspfv3Redistribution(TopologyOspfv3Settings settings, string[] tokens, bool remove)
    {
        if (!settings.Ipv6Family) return "% Configure the IPv6 unicast address family first.";
        string protocol = tokens[1] == "direct" ? "connected" : tokens[1];
        bool hasSource = protocol is "isis" or "eigrp" or "rip" or "bgp";
        string source = hasSource ? tokens[2] : "";
        if (protocol is "eigrp" or "bgp")
        {
            if (!int.TryParse(source, out int asn) || asn is < 1 or > 65535)
                return $"% Invalid IPv6 {protocol.ToUpperInvariant()} AS number.";
            source = asn.ToString();
        }
        if (hasSource && remove)
        {
            if (settings.Redistribution.TryGetValue(protocol, out var existing) &&
                existing.SourceProcess.Equals(source, StringComparison.OrdinalIgnoreCase))
                settings.Redistribution.Remove(protocol);
            return "";
        }
        if (remove)
        {
            if (tokens.Length == 2 || settings.Redistribution.TryGetValue(protocol, out var current) &&
                current.RouteMap.Equals(tokens[3], StringComparison.OrdinalIgnoreCase))
                settings.Redistribution.Remove(protocol);
            return "";
        }

        int? metric = null, type = null;
        uint? tag = null;
        string map = "";
        for (int i = hasSource ? 3 : 2; i < tokens.Length; i += 2)
        {
            string value = tokens[i + 1];
            switch (tokens[i])
            {
                case "metric":
                    if (!int.TryParse(value, out int parsed) || parsed is < 0 or >= 0xFFFFFF)
                        return "% OSPFv3 external metric must be between 0 and 16777214.";
                    metric = parsed;
                    break;
                case "metric-type":
                    if (value is not ("1" or "2")) return "% OSPFv3 metric type must be 1 or 2.";
                    type = int.Parse(value);
                    break;
                case "tag":
                    if (!uint.TryParse(value, out uint number)) return "% Invalid OSPFv3 route tag.";
                    tag = number;
                    break;
                case "route-map":
                    map = value;
                    break;
            }
        }
        settings.Redistribution[protocol] = new(map, metric, type, tag, source);
        return "";
    }

    private bool TryOspfv3(string[] tokens, out string response)
    {
        response = "";
        bool exec = _mode == 1 || tokens[0] == "do";
        if (tokens[0] == "do") tokens = tokens.Skip(1).ToArray();
        bool remove = tokens[0] == "no";
        if (remove) tokens = tokens.Skip(1).ToArray();
        var settings = _state.RoutingFeatures.Ospfv3;
        if (exec && tokens is ["debug", "ospfv3", "simulate", "drop", var kind, var count])
        {
            response = _topology == null ? "% Topology unavailable" :
                !int.TryParse(count, out int number) || number is < 0 or > 1000
                    ? "% Drop count must be between 0 and 1000."
                    : TopologyOspfv3.DropPackets(_topology, _device, kind, number);
            return true;
        }
        if (exec && tokens[0] == "show")
        {
            int offset = tokens.Length > 1 && tokens[1] == "ipv6" ? 2 : 1;
            if (tokens.Length <= offset || tokens[offset] != "ospfv3" &&
                !(offset == 2 && !IsNxos && tokens[offset] == "ospf")) return false;
            var args = tokens.Skip(offset + 1).ToArray();
            string? tag = args.FirstOrDefault();
            if (tag is "neighbor" or "neighbors" or "interface" or "database" or "virtual-link" or "virtual-links" ||
                tag == "ipv6" && args.LastOrDefault() == "virtual-links") tag = null;
            var query = args.Skip(tag == null ? 0 : 1).ToArray();
            if (query is ["ipv6", "virtual-links"]) query = new[] { "virtual-links" };
            string subject = query.FirstOrDefault() ?? "";
            if (tag != null && tag != settings.Process)
                response = "% OSPFv3 process not found.";
            else response = _topology == null ? "% Topology unavailable" :
                TopologyOspfv3.Show(_topology, _device, subject == "neighbors" ? "neighbor" : subject,
                    query.ElementAtOrDefault(1));
            return true;
        }
        if (_mode == 2 && (tokens is ["router", "ospfv3", _] || tokens is ["ipv6", "router", "ospf", _]))
        {
            bool legacy = tokens[0] == "ipv6";
            string process = tokens[^1];
            if (IsNxos && !_state.RoutingFeatures.NxosFeatures.Contains("ospfv3"))
                response = "% Enable feature ospfv3 before configuring it.";
            else if (!IsNxos && !remove && !_state.Ipv6UnicastRouting)
                response = "% IPv6 routing not enabled";
            else if (!IsNxos && (!int.TryParse(process, out int number) || number is < 1 or > 65535) ||
                IsNxos && (process.Length > 20 || !process.All(char.IsAsciiLetterOrDigit)))
                response = "% Invalid OSPFv3 process identifier.";
            else if (settings.Process.Length > 0 && settings.Process != process)
                response = "% This phase supports one OSPFv3 process per device.";
            else if (remove)
                ClearOspfv3();
            else
            {
                settings.Process = process;
                settings.Legacy = legacy;
                settings.Ipv6Family |= legacy || IsNxos;
                _mode = Ospfv3Mode;
            }
        }
        else if (_mode == Ospfv3VirtualLinkMode)
        {
            if (tokens is ["exit"]) _mode = Ospfv3Mode;
            else if (!Ospfv3VirtualLinkTimers.Contains(tokens[0])) return false;
            else
            {
                int index = settings.VirtualLinks.FindIndex(link =>
                    (link.TransitArea, link.PeerRouterId) == _ospfv3VirtualLink);
                if (index < 0)
                {
                    _mode = Ospfv3Mode;
                    response = "% OSPFv3 virtual link no longer exists.";
                }
                else if (remove)
                    settings.VirtualLinks[index] = SetVirtualLinkTimer(settings.VirtualLinks[index], tokens[0], null);
                else if (!TryOspfv3Interval(tokens[1], out int seconds))
                    response = Ospfv3IntervalError;
                else
                    settings.VirtualLinks[index] = SetVirtualLinkTimer(settings.VirtualLinks[index], tokens[0], seconds);
            }
        }
        else if (_mode is Ospfv3Mode or Ospfv3FamilyMode)
        {
            if (tokens is ["exit"] or ["exit-address-family"])
                _mode = _mode == Ospfv3FamilyMode ? Ospfv3Mode : 2;
            else if (tokens is ["address-family", "ipv6", "unicast"])
            {
                if (settings.Legacy) response = "% This process already uses IPv6.";
                else { settings.Ipv6Family = true; _mode = Ospfv3FamilyMode; }
            }
            else if (tokens[0] == "log-adjacency-changes")
            {
                if (!remove || tokens.Length == 1) settings.LogAdjacencyChanges = !remove;
                settings.LogAdjacencyDetail = !remove && tokens.Length == 2;
            }
            else if (tokens is ["simulation", "packet-mode"])
                settings.PacketSimulation = !remove;
            else if (tokens[0] == "redistribute")
                response = ConfigureOspfv3Redistribution(settings, tokens, remove);
            else if (tokens is ["area", _, "virtual-link", _, ..])
                response = ConfigureOspfv3VirtualLink(settings, tokens, remove);
            else if (tokens is ["area", _, "nssa", ..])
                response = ConfigureOspfv3Nssa(settings, tokens, remove);
            else if (!IsNxos && tokens is ["area", var rangeArea, "range", var rangePrefix])
            {
                if (!TryOspfv3Area(rangeArea, out uint area) || !TopologyIpv6StaticForwarding.Prefix(rangePrefix, out string prefix))
                    response = "% Expected an OSPFv3 area and IPv6 summary prefix.";
                else
                {
                    var range = new TopologyOspfv3Range(area, prefix);
                    settings.AreaRanges.Remove(range);
                    if (!remove) settings.AreaRanges.Add(range);
                }
            }
            else if (!IsNxos && tokens is ["default-information", "originate", ..])
            {
                settings.DefaultOriginate = !remove;
                settings.DefaultOriginateAlways = !remove && tokens.Length == 3;
            }
            else if (tokens[0] == "area")
                response = ConfigureOspfv3StubArea(settings, tokens, remove);
            else if (tokens is ["router-id", var id])
            {
                if (!TopologyStaticRouting.ParseIp(id, out uint number) || number == 0)
                    response = "% Invalid OSPFv3 router ID.";
                else settings.RouterId = TopologyStaticRouting.Format(number);
            }
            else if (tokens is ["passive-interface", var port])
            {
                settings.PassiveInterfaces.RemoveAll(name => name.Equals(port, StringComparison.OrdinalIgnoreCase));
                if (!remove) settings.PassiveInterfaces.Add(port);
            }
            else return false;
        }
        else if (_mode == 3 && _state.Running.TryGetValue(_iface, out var nic) &&
            (tokens[0] == "ospfv3" || tokens is ["ipv6", "ospf", ..] || tokens is ["ipv6", "router", "ospfv3", ..]))
        {
            int areaIndex = Array.IndexOf(tokens, "area");
            int action = tokens[0] == "ipv6" ? 2 : 1;
            if (IsNxos && !_state.RoutingFeatures.NxosFeatures.Contains("ospfv3"))
                response = "% Enable feature ospfv3 before configuring it.";
            else if (IsNxos && _iface.StartsWith("Ethernet", StringComparison.OrdinalIgnoreCase) && !nic.RoutedPort)
                response = "% Configure no switchport before assigning Layer 3 settings.";
            else if (areaIndex > 0)
            {
                string area = tokens[areaIndex + 1];
                string process = tokens[tokens[0] == "ospfv3" ? 1 : tokens[1] == "ospf" ? 2 : 3];
                if (!TryOspfv3Area(area, out uint areaId))
                    response = "% Invalid OSPFv3 area ID.";
                else if (settings.Process != process || !settings.Ipv6Family)
                    response = "% Configure the matching IPv6 OSPFv3 process first.";
                else if (!remove || nic.Ospfv3Process == process && nic.Ospfv3Area == areaId)
                {
                    nic.Ospfv3Process = remove ? "" : process;
                    nic.Ospfv3Area = remove ? 0 : areaId;
                }
            }
            else if (tokens[action] == "network") nic.Ospfv3PointToPoint = !remove && tokens[action + 1] == "point-to-point";
            else if (tokens[action] == "priority")
            {
                if (remove) nic.Ospfv3Priority = null;
                else if (!int.TryParse(tokens[action + 1], out int priority) || priority is < 0 or > 255)
                    response = "% OSPFv3 priority must be between 0 and 255.";
                else nic.Ospfv3Priority = priority;
            }
            else if (tokens[action] == "passive-interface") nic.Ospfv3Passive = !remove;
            else if (tokens[action] is "hello-interval" or "dead-interval" or "retransmit-interval")
            {
                int seconds = 0;
                if (!remove && !TryOspfv3Interval(tokens[action + 1], out seconds))
                    response = Ospfv3IntervalError;
                else
                {
                    int? interval = remove ? null : seconds;
                    switch (tokens[action])
                    {
                        case "hello-interval": nic.Ospfv3HelloInterval = interval; break;
                        case "dead-interval": nic.Ospfv3DeadInterval = interval; break;
                        case "retransmit-interval": nic.Ospfv3RetransmitInterval = interval; break;
                    }
                }
            }
            else if (tokens[action] == "cost")
            {
                if (remove) nic.Ospfv3Cost = null;
                else if (!int.TryParse(tokens[action + 1], out int cost) || cost is < 1 or > 65535)
                    response = "% OSPFv3 cost must be between 1 and 65535.";
                else nic.Ospfv3Cost = cost;
            }
        }
        else return false;

        if (response.Length == 0) ConfigurationChanged?.Invoke();
        return true;
    }

    private void ClearOspfv3()
    {
        _state.RoutingFeatures.Ospfv3 = new();
        foreach (var nic in _state.Running.Values)
        {
            nic.Ospfv3Process = "";
            nic.Ospfv3Area = 0;
            nic.Ospfv3Cost = null;
            nic.Ospfv3Priority = null;
            nic.Ospfv3HelloInterval = nic.Ospfv3DeadInterval = nic.Ospfv3RetransmitInterval = null;
            nic.Ospfv3Passive = nic.Ospfv3PointToPoint = false;
        }
    }
}
