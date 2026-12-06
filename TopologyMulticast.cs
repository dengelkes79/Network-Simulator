using System;
using System.Collections.Generic;
using System.Linq;
using System.Runtime.CompilerServices;

namespace CertExamStudio_V2._0;

// Routed IPv4 multicast for virtual IOS devices. Joins are projected along
// installed unicast RPF paths. ASM uses a static RP and models source
// registration logically. SSM builds a source-rooted tree directly.
internal static class TopologyMulticast
{
    private const double MembershipSeconds = 260;
    private const int MaximumRememberedFlows = 64;
    private sealed record Endpoint(TopologyDevice Device, string Port);
    private sealed record Hop(Endpoint Upstream, Endpoint Downstream);
    private sealed record Member(Endpoint Endpoint, TopologyMulticastJoin Join);
    private sealed record Report(Member Member, TopologyCliInterface Interface, double Expires);
    private sealed class Runtime
    {
        internal readonly Dictionary<Member, Report> Reports = new();
        internal readonly HashSet<Member> Members = new();
        internal readonly HashSet<Hop> Neighbors = new();
        internal readonly Queue<(string Source, string Group)> Flows = new();
        internal Func<double> Clock = () => Environment.TickCount64 / 1000.0;
    }
    private sealed class Tree
    {
        internal readonly HashSet<Hop> Edges = new();
        internal readonly HashSet<Endpoint> Receivers = new();
        internal void Add(IEnumerable<Hop> path, Endpoint receiver)
        {
            Edges.UnionWith(path);
            Receivers.Add(receiver);
        }
    }

    private static readonly ConditionalWeakTable<NetworkTopologyData, Runtime> States = new();
    private static TopologyMulticastSettings Settings(TopologyDevice d) => d.Cli.RoutingFeatures.Multicast;
    private static bool Enabled(TopologyDevice d) => d.PoweredOn && !d.Cli.IsBooting && Settings(d).Enabled;
    private static bool Ssm(TopologyDevice d, string group) => Settings(d).Ssm && group.StartsWith("232.", StringComparison.Ordinal);
    internal static bool Unicast(string value, out uint address) =>
        TopologyStaticRouting.ParseIp(value, out address) && address is > 0 and < 0xe0000000;
    internal static bool ValidJoin(TopologyMulticastJoin join) =>
        TopologyMospf.Group(join.Group) && (join.Source.Length == 0 || Unicast(join.Source, out _));
    internal static void UseClock(NetworkTopologyData topology, Func<double> clock) =>
        States.GetOrCreateValue(topology).Clock = clock;

    private static bool Active(NetworkTopologyData topology, Endpoint endpoint) =>
        Enabled(endpoint.Device) && endpoint.Device.Cli.Running.TryGetValue(endpoint.Port, out var port) &&
        port.PimSparseMode && port.Vrf.Length == 0 && Unicast(port.Address, out _) &&
        TopologyStaticRouting.Up(endpoint.Device, endpoint.Port, topology);

    private static bool Accepts(NetworkTopologyData topology, Member member)
    {
        var endpoint = member.Endpoint;
        if (!Active(topology, endpoint)) return false;
        var port = endpoint.Device.Cli.Running[endpoint.Port];
        return member.Join.Source.Length > 0
            ? port.IgmpVersion == 3 && Ssm(endpoint.Device, member.Join.Group)
            : !Ssm(endpoint.Device, member.Join.Group);
    }

    private static IEnumerable<Hop> Discover(NetworkTopologyData topology, IEnumerable<TopologyDevice> routers)
    {
        foreach (var router in routers)
        foreach (var (name, port) in router.Cli.Running)
        {
            var local = new Endpoint(router, name);
            if (!Active(topology, local) || !Unicast(port.Address, out uint localIp) ||
                !TopologyStaticRouting.ParseMask(port.Mask, out uint localMask)) continue;
            foreach (var peer in TopologyOspfBroadcast.Layer2Peers(router, name, topology))
            {
                var remote = new Endpoint(peer.Device, peer.Port);
                if (!Active(topology, remote)) continue;
                var peerPort = remote.Device.Cli.Running[remote.Port];
                if (!Unicast(peerPort.Address, out uint remoteIp) || localIp == remoteIp ||
                    !TopologyStaticRouting.ParseMask(peerPort.Mask, out uint remoteMask) ||
                    (localIp & localMask) != (remoteIp & localMask) ||
                    (localIp & remoteMask) != (remoteIp & remoteMask)) continue;
                var hello = new TopologyAccessLists.Packet(localIp, 0xe000000d, "pim");
                if (TopologyAccessLists.Permit(remote.Device, remote.Port, true, hello))
                    yield return new Hop(local, remote);
            }
        }
    }

    internal static void Tick(NetworkTopologyData topology)
    {
        var routers = topology.Devices.Where(Enabled).ToArray();
        if (routers.Length == 0 && !States.TryGetValue(topology, out _)) return;
        var state = States.GetOrCreateValue(topology);
        double now = state.Clock();
        var expired = state.Reports.Values.Where(report => report.Expires <= now).Select(report => report.Member).ToHashSet();
        foreach (var (member, report) in state.Reports.ToArray())
        {
            if (expired.Contains(member) || !Accepts(topology, member) ||
                !topology.Devices.Contains(member.Endpoint.Device) ||
                !ReferenceEquals(report.Interface, member.Endpoint.Device.Cli.Running.GetValueOrDefault(member.Endpoint.Port)))
                state.Reports.Remove(member);
        }
        var members = routers.SelectMany(router => router.Cli.Running.SelectMany(port =>
            port.Value.MulticastJoins.Select(join => new Member(new Endpoint(router, port.Key), join))))
            .Where(member => Accepts(topology, member)).Concat(state.Reports.Keys).ToHashSet();
        foreach (var member in members.Except(state.Members))
            Record(topology, member.Endpoint.Device, $"IGMP join {Channel(member.Join)} on {member.Endpoint.Port}");
        foreach (var member in state.Members.Except(members))
            Record(topology, member.Endpoint.Device,
                $"IGMP {(expired.Contains(member) ? "expired" : "leave")} {Channel(member.Join)} on {member.Endpoint.Port}");
        state.Members.Clear();
        state.Members.UnionWith(members);

        using var discovery = TopologyOspfBroadcast.BeginDiscoveryPass(topology);
        var hellos = Discover(topology, routers).ToHashSet();
        var neighbors = hellos.Where(hop => hellos.Contains(new Hop(hop.Downstream, hop.Upstream))).ToHashSet();
        foreach (var hop in neighbors.Except(state.Neighbors))
            Record(topology, hop.Downstream.Device, $"PIM neighbor Up {Label(hop.Upstream)} on {hop.Downstream.Port}");
        foreach (var hop in state.Neighbors.Except(neighbors))
            Record(topology, hop.Downstream.Device, $"PIM neighbor Down {Label(hop.Upstream)} on {hop.Downstream.Port}");
        state.Neighbors.Clear();
        state.Neighbors.UnionWith(neighbors);
    }

    private static void Record(NetworkTopologyData topology, TopologyDevice device, string message) =>
        ProtocolEventJournal.Record(topology, device, "MULTICAST", message);

    private static string Label(Endpoint endpoint) => $"{endpoint.Device.DisplayHostname}/{endpoint.Port}";
    private static string Channel(TopologyMulticastJoin join) =>
        $"({(join.Source.Length == 0 ? "*" : join.Source)}, {join.Group})";

    private static Endpoint? Owner(NetworkTopologyData topology, string address)
    {
        var matches = topology.Devices.Where(Enabled)
            .SelectMany(router => router.Cli.Running.Where(port => port.Value.Address == address)
                .Select(port => new Endpoint(router, port.Key)))
            .Where(endpoint => Active(topology, endpoint)).Take(2).ToArray();
        return matches.Length == 1 ? matches[0] : null;
    }

    private static TopologyStaticRouting.RouteEntry? Rpf(NetworkTopologyData topology, TopologyDevice device, uint target)
    {
        var route = TopologyStaticRouting.Best(device, topology, target);
        return route is { Wire: false } && route.NextHopVrf.Length == 0 &&
            Active(topology, new Endpoint(device, route.Port)) ? route : null;
    }

    // A join can use only the installed RPF interface and its PIM neighbor.
    // Build backwards so a unicast asymmetry cannot silently become a flood.
    private static List<Hop>? JoinPath(NetworkTopologyData topology, Runtime state, TopologyDevice receiver,
        Endpoint root, string address, Func<TopologyDevice, bool> accepts)
    {
        Unicast(address, out uint target);
        var current = receiver;
        var visited = new HashSet<TopologyDevice>();
        var path = new List<Hop>();
        while (current != root.Device)
        {
            if (!visited.Add(current) || !accepts(current)) return null;
            var route = Rpf(topology, current, target);
            if (route == null) return null;
            string next = TopologyStaticRouting.Format(route.NextHop == 0 ? target : route.NextHop);
            var hop = state.Neighbors.FirstOrDefault(edge =>
                edge.Downstream.Device == current && edge.Downstream.Port == route.Port &&
                edge.Upstream.Device.Cli.Running[edge.Upstream.Port].Address == next);
            if (hop == null) return null;
            path.Add(hop);
            current = hop.Upstream.Device;
        }
        return accepts(current) ? path : null;
    }

    private static Tree SharedTree(NetworkTopologyData topology, Runtime state, string group, string rp)
    {
        var tree = new Tree();
        if (rp.Length == 0 || Owner(topology, rp) is not { } root) return tree;
        bool SameRp(TopologyDevice d) => !Ssm(d, group) && Settings(d).Rp == rp;
        foreach (var member in state.Members.Where(m => m.Join == new TopologyMulticastJoin(group)))
            if (JoinPath(topology, state, member.Endpoint.Device, root, rp, SameRp) is { } path)
                tree.Add(path, member.Endpoint);
        return tree;
    }

    private static Tree SourceTree(NetworkTopologyData topology, Runtime state, string source, string group, bool preferSourceTree)
    {
        var tree = new Tree();
        if (Owner(topology, source) is not { } root) return tree;
        if (Ssm(root.Device, group))
        {
            foreach (var member in state.Members.Where(m => m.Join == new TopologyMulticastJoin(group, source)))
                if (JoinPath(topology, state, member.Endpoint.Device, root, source, d => Ssm(d, group)) is { } path)
                    tree.Add(path, member.Endpoint);
            return tree;
        }

        string rp = Settings(root.Device).Rp;
        if (rp.Length == 0 || Owner(topology, rp) is not { } rendezvous) return tree;
        tree = SharedTree(topology, state, group, rp);
        if (tree.Receivers.Count == 0) return tree;
        bool SameRp(TopologyDevice d) => !Ssm(d, group) && Settings(d).Rp == rp;
        var sourcePath = JoinPath(topology, state, rendezvous.Device, root, source, SameRp);
        if (sourcePath == null) return new Tree();

        if (preferSourceTree)
        {
            var shortest = new Tree();
            foreach (var receiver in tree.Receivers)
                if (JoinPath(topology, state, receiver.Device, root, source, SameRp) is { } path)
                    shortest.Add(path, receiver);
            // Preserve shared-tree delivery if any receiver cannot join the source.
            if (shortest.Receivers.SetEquals(tree.Receivers)) return shortest;
        }

        // Keep only branches reachable from the source. A router already on the
        // source-to-RP leg must not accept a second copy arriving on the RPT.
        foreach (var hop in sourcePath)
            tree.Edges.RemoveWhere(edge => edge.Downstream.Device == hop.Downstream.Device);
        tree.Edges.UnionWith(sourcePath);
        tree.Edges.RemoveWhere(edge => edge.Downstream.Device == root.Device);
        return tree;
    }

    private static string Probe(NetworkTopologyData topology, Runtime state, TopologyDevice sender,
        string source, string group, string? ingress)
    {
        var root = Owner(topology, source);
        if (root == null || (ingress == null && root.Device != sender))
            return "% Source must be an active local IPv4 PIM interface with a unique address.";
        var tree = SourceTree(topology, state, source, group, state.Flows.Contains((source, group)));
        var incoming = tree.Edges.FirstOrDefault(hop => hop.Downstream.Device == sender);
        if (ingress != null && (incoming == null || !ingress.Equals(incoming.Downstream.Port, StringComparison.OrdinalIgnoreCase)))
        {
            var expected = incoming?.Downstream.Port ?? "none";
            Record(topology, sender, $"RPF drop ({source}, {group}) on {ingress}; expected {expected}");
            return $"RPF drop on {ingress}; expected {expected}.\nDelivered members: 0";
        }

        Unicast(source, out uint sourceIp);
        TopologyStaticRouting.ParseIp(group, out uint groupIp);
        var packet = new TopologyAccessLists.Packet(sourceIp, groupIp, "udp", 5000, 5000);
        var visited = new HashSet<TopologyDevice>();
        var delivered = new HashSet<Endpoint>();
        var pending = new Queue<TopologyDevice>();
        pending.Enqueue(sender);
        while (pending.TryDequeue(out var router))
        {
            if (!visited.Add(router)) continue;
            foreach (var receiver in tree.Receivers.Where(receiver => receiver.Device == router))
                delivered.Add(receiver);
            foreach (var hop in tree.Edges.Where(edge => edge.Upstream.Device == router))
            {
                var up = hop.Upstream;
                var down = hop.Downstream;
                if (visited.Contains(down.Device)) continue;
                var link = TopologyVlans.Path(topology, router, up.Port, down.Device, down.Port);
                if (link == null) continue;
                if (!TopologyAccessLists.Permit(router, up.Port, false, packet, count: true, local: router == root.Device) ||
                    !TopologyAccessLists.Permit(down.Device, down.Port, true, packet, count: true))
                {
                    Record(topology, router, $"ACL drop ({source}, {group}) {Label(up)} -> {Label(down)}");
                    continue;
                }
                TopologyVlans.Observe(topology, link, "UDP", source, group, "IPv4 multicast probe; UDP 5000 -> 5000");
                pending.Enqueue(down.Device);
            }
        }
        if (ingress == null && delivered.Count > 0 && !state.Flows.Contains((source, group)))
        {
            if (state.Flows.Count >= MaximumRememberedFlows) state.Flows.Dequeue();
            state.Flows.Enqueue((source, group));
        }
        Record(topology, sender, $"Multicast probe ({source}, {group}); delivered members {delivered.Count}");
        return $"Simulated multicast probe ({source}, {group})\nDelivered members: {delivered.Count}\n" +
            string.Join("\n", delivered.Select(Label).OrderBy(label => label));
    }

    private static string DescribeTree(TopologyDevice device, Tree tree, string channel, string root)
    {
        var input = tree.Edges.FirstOrDefault(hop => hop.Downstream.Device == device);
        var output = tree.Edges.Where(hop => hop.Upstream.Device == device).Select(hop => hop.Upstream.Port)
            .Concat(tree.Receivers.Where(receiver => receiver.Device == device && receiver.Port != input?.Downstream.Port)
                .Select(receiver => receiver.Port)).Distinct().OrderBy(port => port).ToArray();
        if (input == null && output.Length == 0 && !tree.Receivers.Any(receiver => receiver.Device == device)) return "";
        return $"{channel} {root}\n  Incoming interface: {input?.Downstream.Port ?? "local"}\n  Outgoing interfaces: {string.Join(", ", output)}";
    }

    internal static string Execute(NetworkTopologyData topology, TopologyDevice device, string[] words)
    {
        Tick(topology);
        var state = States.GetOrCreateValue(topology);
        switch (words)
        {
            case ["show", "ip", "igmp", "groups"]:
                return "IGMP groups (global)\n" + string.Join("\n", state.Members.Where(m => m.Endpoint.Device == device)
                    .Select(m => $"{Channel(m.Join)} {m.Endpoint.Port} IGMPv{device.Cli.Running[m.Endpoint.Port].IgmpVersion}" +
                        (state.Reports.TryGetValue(m, out var report) ? $" expires in {Math.Ceiling(report.Expires - state.Clock())}s" : " local join")));
            case ["show", "ip", "pim", "neighbor"]:
                return "PIM neighbors (global)\n" + string.Join("\n", state.Neighbors.Where(h => h.Downstream.Device == device)
                    .Select(h => $"{h.Upstream.Device.Cli.Running[h.Upstream.Port].Address} on {h.Downstream.Port}"));
            case ["show", "ip", "pim", "rp", "mapping"]:
                return Settings(device).Rp.Length == 0 ? "No static RP configured." : $"Static RP: {Settings(device).Rp}";
            case ["show", "ip", "rpf", var address]:
                if (!Unicast(address, out uint target)) return "% Invalid RPF target.";
                var route = Rpf(topology, device, target);
                return route == null ? $"No multicast RPF route to {address}." :
                    $"RPF interface: {route.Port}\nRPF neighbor: {(route.NextHop == 0 ? address : TopologyStaticRouting.Format(route.NextHop))}";
            case ["test", "multicast", var source, var group, ..]:
                if (!Unicast(source, out _) || !TopologyMospf.Group(group)) return "% Invalid IPv4 source or multicast group.";
                string? ingress = words.Length == 6 ? words[5] : null;
                if (ingress != null)
                {
                    ingress = device.Cli.Running.Keys.FirstOrDefault(port => port.Equals(words[5], StringComparison.OrdinalIgnoreCase));
                    if (ingress == null || !Active(topology, new Endpoint(device, ingress)))
                        return "% Use an active PIM ingress interface.";
                }
                return Probe(topology, state, device, source, group, ingress);
            case ["test", "igmp", var action, var port, var destination, ..]:
                var name = device.Cli.Running.Keys.FirstOrDefault(candidate => candidate.Equals(port, StringComparison.OrdinalIgnoreCase));
                if (name == null) return "% Use a configured interface.";
                var join = new TopologyMulticastJoin(destination, words.Length == 7 ? words[6] : "");
                var member = new Member(new Endpoint(device, name), join);
                if (!ValidJoin(join) || !Accepts(topology, member))
                    return "% Membership requires an active PIM interface and a valid IGMP group/source for its mode.";
                if (action == "report")
                    state.Reports[member] = new Report(member, device.Cli.Running[name], state.Clock() + MembershipSeconds);
                else state.Reports.Remove(member);
                Tick(topology);
                return action == "report" ? $"Simulated IGMP report {Channel(join)} on {name}." :
                    $"Simulated IGMP leave {Channel(join)} on {name}.";
            default:
                string? filter = words.Length == 4 ? words[3] : null;
                if (filter != null && !TopologyMospf.Group(filter)) return "% Invalid multicast group.";
                var groups = state.Members.Select(m => m.Join.Group).Distinct().Where(g => filter == null || g == filter);
                var shared = groups.Where(g => !Ssm(device, g)).Select(g => DescribeTree(device,
                    SharedTree(topology, state, g, Settings(device).Rp), $"(*, {g})", $"RP {Settings(device).Rp}"));
                var flows = state.Flows.Concat(state.Members.Where(m => m.Join.Source.Length > 0)
                    .Select(m => (m.Join.Source, m.Join.Group))).Distinct();
                var specific = flows.Where(f => filter == null || f.Group == filter).Select(f => DescribeTree(device,
                    SourceTree(topology, state, f.Source, f.Group, preferSourceTree: true), $"({f.Source}, {f.Group})", ""));
                return "IPv4 multicast routing table (global)\n" + string.Join("\n", shared.Concat(specific).Where(line => line.Length > 0));
        }
    }
}
