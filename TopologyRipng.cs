using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Runtime.CompilerServices;

namespace CertExamStudio_V2._0;

public sealed record RipngDefaultAdvertisement(string Mode, int? Metric);

public sealed record RipngIsisImport(string IsisTag, int Metric, string RouteMap);
public sealed record RipngEigrpImport(int Asn, int Metric, string RouteMap);
public sealed record RipngStaticImport(int Metric, string RouteMap);
public sealed record RipngBgpImport(int Asn, int Metric, string RouteMap);
public sealed record RipngOspfv3Import(string Process, int Metric, string RouteMap);

public sealed record RipngFilter(string Process, string Name, string Direction, string Port);

internal static class TopologyRipng
{
    internal const int Distance = 120;
    private const int Infinity = 16;
    private sealed record Port(TopologyDevice Device, string Name, string Process, int Generation);
    private sealed record Prefix(IPAddress Network, int Length)
    {
        public override string ToString() => $"{Network}/{Length}";
    }
    private static readonly Prefix DefaultPrefix = new(IPAddress.IPv6Any, 0);
    internal sealed record Route(IPAddress Network, int Length, string Port, IPAddress NextHop, int Metric, bool External = false, bool FromBgp = false);
    private sealed record Advertisement(int Metric, bool External = false, bool FromBgp = false);
    private sealed record Key(TopologyDevice Device, string Process, Prefix Prefix);
    private const int Timeout = 180;
    private const int GarbageTime = 120;
    private sealed record Peer(Port Sender, Port Receiver);
    private sealed record Received(Route Route, double Expires);
    private sealed record Invalid(Route LastRoute, double FlushAt);
    private sealed class State
    {
        internal Dictionary<Key, Route> Learned = new();
        internal Dictionary<Port, Dictionary<Prefix, Advertisement>> Advertised = new();
        internal Dictionary<Peer, Dictionary<Prefix, Received>> Received = new();
        internal Dictionary<Key, Invalid> Invalid = new();
        internal HashSet<Port> Suppressed = new();
        internal double Now;
        internal double NextUpdate = double.NegativeInfinity;
    }
    private static readonly ConditionalWeakTable<NetworkTopologyData, State> States = new();

    internal static IEnumerable<Route> Routes(NetworkTopologyData topology, TopologyDevice device, bool includeBgpImports = true) =>
        States.TryGetValue(topology, out var state)
            ? state.Learned.Where(pair => pair.Key.Device == device).Select(pair => pair.Value)
                .Where(route => includeBgpImports || !route.FromBgp).OrderBy(route => route.Metric).DistinctBy(route => (route.Network, route.Length))
            : Enumerable.Empty<Route>();

    internal static IEnumerable<IsisIpv6Prefix> NativePrefixes(NetworkTopologyData topology, TopologyDevice device, string process)
    {
        if (!TopologyDevicePower.Ready(device) || !device.Cli.Ipv6UnicastRouting ||
            !device.Cli.RoutingFeatures.RipngProcesses.Contains(process, StringComparer.OrdinalIgnoreCase)) yield break;
        foreach (var (name, port) in device.Cli.Running)
            if (port.RipngProcess.Equals(process, StringComparison.OrdinalIgnoreCase) && port.Vrf.Length == 0 &&
                TopologyLinkRuntime.IsIpMapPortOperational(topology, device, name) &&
                TopologyIsisRouting.ParseIpv6Address(port.Ipv6Address, out var address, out int length) &&
                length > 0 && !address.IsIPv6LinkLocal && !address.IsIPv6Multicast)
                yield return new(IsisLeafCodec.Ipv6Network(address.GetAddressBytes(), length), length, 0);
        if (States.TryGetValue(topology, out var state))
            foreach (var (key, route) in state.Learned)
                if (key.Device == device && key.Process.Equals(process, StringComparison.OrdinalIgnoreCase) &&
                    !route.External && route.Length > 0 &&
                    TopologyLinkRuntime.IsIpMapPortOperational(topology, device, route.Port))
                    yield return new(route.Network, route.Length, (uint)route.Metric);
    }

    internal static IEnumerable<string> RouteLines(NetworkTopologyData topology, TopologyDevice device) =>
        Routes(topology, device).Select(r => $"R  {r.Network}/{r.Length} [{Distance}/{r.Metric}] via {r.NextHop}, {r.Port}");

    internal static string ShowRoutes(NetworkTopologyData topology, TopologyDevice device) =>
        string.Join("\n", RouteLines(topology, device).DefaultIfEmpty("No RIPng routes."));

    internal static string SetTransmit(NetworkTopologyData topology, TopologyDevice device, string name, bool suppress)
    {
        var port = device.Cli.Running.FirstOrDefault(p => p.Key.Equals(name, StringComparison.OrdinalIgnoreCase));
        if (port.Value == null || port.Value.RipngProcess.Length == 0) return "% Specify a RIPng-enabled interface.";
        var id = new Port(device, port.Key, port.Value.RipngProcess, device.PowerGeneration);
        var state = States.GetOrCreateValue(topology);
        if (suppress) state.Suppressed.Add(id);
        else if (state.Suppressed.Remove(id)) state.Advertised.Remove(id); // Send a full update on recovery.
        return $"RIPng transmit {(suppress ? "suppressed" : "enabled")} on {port.Key}.";
    }

    internal static string Database(NetworkTopologyData topology, TopologyDevice device)
    {
        if (!States.TryGetValue(topology, out var state)) return "No learned RIPng entries.";
        var valid = RouteLines(topology, device);
        var invalid = state.Invalid.Where(p => p.Key.Device == device).Select(p =>
            $"{p.Key.Prefix} metric 16, invalid, garbage collection in {Math.Max(0, Math.Ceiling(p.Value.FlushAt - state.Now))} s");
        return string.Join("\n", valid.Concat(invalid).DefaultIfEmpty("No learned RIPng entries."));
    }

    private static bool Permitted(Port port, string direction, Prefix prefix)
    {
        var cli = port.Device.Cli;
        foreach (var filter in cli.RoutingFeatures.RipngFilters)
        {
            if (filter.Process != port.Process || filter.Direction != direction ||
                (filter.Port.Length > 0 && filter.Port != port.Name)) continue;
            var candidate = new IsisIpv6Prefix(prefix.Network, prefix.Length, 0);
            var match = cli.PrefixLists.Where(e => e.Name.Equals(filter.Name, StringComparison.OrdinalIgnoreCase))
                .OrderBy(e => e.Sequence).FirstOrDefault(e => TopologyRedistribution.MatchesIpv6Prefix(e, candidate));
            if (match?.Permit != true) return false;
        }
        return true;
    }

    internal static void Tick(NetworkTopologyData topology, double now)
    {
        var ports = new List<Port>();
        var origins = new HashSet<Key>();
        var defaultOrigins = new HashSet<Key>();
        foreach (var device in topology.Devices.Where(d => d.Kind == "Router" && d.Cli.Ipv6UnicastRouting && TopologyDevicePower.Ready(d)))
        foreach (var (name, config) in device.Cli.Running)
        {
            if (config.RipngProcess.Length == 0 || config.Vrf.Length != 0 ||
                !device.Cli.RoutingFeatures.RipngProcesses.Contains(config.RipngProcess) ||
                !TopologyLinkRuntime.IsIpMapPortOperational(topology, device, name)) continue;
            ports.Add(new(device, name, config.RipngProcess, device.PowerGeneration));
            if (config.RipngDefaults.ContainsKey(config.RipngProcess))
                defaultOrigins.Add(new(device, config.RipngProcess, DefaultPrefix));
            if (TopologyIsisRouting.ParseIpv6Address(config.Ipv6Address, out var address, out int length) &&
                !address.IsIPv6LinkLocal && !address.IsIPv6Multicast && !address.Equals(IPAddress.IPv6Any))
                origins.Add(new(device, config.RipngProcess, new(IsisLeafCodec.Ipv6Network(address.GetAddressBytes(), length), length)));
        }
        if (ports.Count == 0 && !States.TryGetValue(topology, out _)) return;
        var state = States.GetOrCreateValue(topology);
        state.Now = now;
        state.Suppressed.RemoveWhere(p => !ports.Contains(p));
        var livePeers = new HashSet<Peer>();
        var learned = new Dictionary<Key, Route>();
        var advertisements = new Dictionary<Port, Dictionary<Prefix, Advertisement>>();
        var imports = new Dictionary<Key, Advertisement>();
        foreach (var (device, process) in ports.Select(port => (port.Device, port.Process)).Distinct())
        {
            var features = device.Cli.RoutingFeatures;
            if (features.RipngIsisImports.TryGetValue(process, out var isis))
                AddImports(TopologyIsisRouting.NativeIpv6Prefixes(topology, device, isis.IsisTag), isis.RouteMap, isis.Metric);
            if (features.RipngEigrpImports.TryGetValue(process, out var eigrp))
                AddImports(TopologyEigrpIpv6.NativePrefixes(topology, device, eigrp.Asn), eigrp.RouteMap, eigrp.Metric);

            if (features.RipngOspfv3Imports.TryGetValue(process, out var ospf))
                AddImports(TopologyOspfv3.NativePrefixes(topology, device, ospf.Process), ospf.RouteMap, ospf.Metric);

            if (features.RipngStaticImports.TryGetValue(process, out var statics))
                AddImports(TopologyIpv6StaticForwarding.NativeStaticPrefixes(topology, device), statics.RouteMap, statics.Metric);
            if (features.RipngBgpImports.TryGetValue(process, out var bgp))
                AddImports(TopologyBgpIpv6.NativeInternalPrefixes(topology, device, bgp.Asn), bgp.RouteMap, bgp.Metric, fromBgp: true);

            void AddImports(IEnumerable<IsisIpv6Prefix> prefixes, string map, int metric, bool fromBgp = false)
            {
                foreach (var prefix in prefixes)
                {
                    var key = new Key(device, process, new(prefix.Network, prefix.Length));
                    if (!origins.Contains(key) && TopologyRedistribution.EvaluateIsisIpv6(device.Cli, map, prefix).Permit &&
                        (!imports.TryGetValue(key, out var current) || metric < current.Metric))
                        imports[key] = new(metric, External: true, FromBgp: fromBgp);
                }
            }
        }
        var expired = state.Received.SelectMany(pair => pair.Value.Where(p => now >= p.Value.Expires)
            .Select(p => (Key: new Key(pair.Key.Receiver.Device, pair.Key.Receiver.Process, p.Key), p.Value.Route))).ToHashSet();
        bool periodic = now >= state.NextUpdate;
        if (periodic) state.NextUpdate = now + 30;
        foreach (var sender in ports)
        {
            if (state.Suppressed.Contains(sender)) continue;
            var vector = origins.Where(k => k.Device == sender.Device && k.Process == sender.Process)
                .ToDictionary(k => k.Prefix, _ => new Advertisement(1));
            foreach (var (key, import) in imports)
                if (key.Device == sender.Device && key.Process == sender.Process) vector.TryAdd(key.Prefix, import);
            // Simple split horizon. One sampling round moves an update one router hop.
            foreach (var (key, route) in state.Learned)
                if (key.Device == sender.Device && key.Process == sender.Process && route.Port != sender.Name &&
                    ports.Any(p => p.Device == sender.Device && p.Name == route.Port && p.Process == sender.Process))
                    vector.TryAdd(key.Prefix, new(Math.Min(Infinity, route.Metric + 1), route.External, route.FromBgp));
            foreach (var (key, invalid) in state.Invalid)
                if (key.Device == sender.Device && key.Process == sender.Process && invalid.LastRoute.Port != sender.Name &&
                    now < invalid.FlushAt)
                    vector.TryAdd(key.Prefix, new(Infinity, invalid.LastRoute.External));
            if (sender.Device.Cli.Running[sender.Name].RipngDefaults.TryGetValue(sender.Process, out var advertisement))
            {
                if (advertisement.Mode == "only") vector.Clear();
                vector[DefaultPrefix] = new(advertisement.Metric ?? 1);
            }
            else if (defaultOrigins.Contains(new(sender.Device, sender.Process, DefaultPrefix)))
                vector.Remove(DefaultPrefix);
            foreach (var prefix in vector.Keys.Where(p => !Permitted(sender, "out", p)).ToArray())
                vector.Remove(prefix);
            advertisements.Add(sender, vector);
            var previous = state.Advertised.GetValueOrDefault(sender);
            var updates = vector.Where(p => periodic || previous?.GetValueOrDefault(p.Key) != p.Value).ToList();
            bool AwaitingExpiry(Prefix prefix)
            {
                var key = new Key(sender.Device, sender.Process, prefix);
                return !origins.Contains(key) && !imports.ContainsKey(key) && !defaultOrigins.Contains(key) && state.Learned.TryGetValue(key, out var route) && expired.Contains((key, route));
            }
            updates.RemoveAll(p => p.Value.Metric < Infinity && AwaitingExpiry(p.Key));
            if (previous != null)
                updates.AddRange(previous.Where(p => p.Value.Metric < Infinity && !vector.ContainsKey(p.Key)).Select(p => KeyValuePair.Create(p.Key, new Advertisement(Infinity, p.Value.External))));
            var source = TopologyIpv6StaticForwarding.LinkLocal(sender.Device, sender.Name);
            var observed = new HashSet<TopologyVlans.Edge>();
            foreach (var receiver in ports.Where(p => p.Device != sender.Device))
            {
                var path = TopologyVlans.Path(topology, sender.Device, sender.Name, receiver.Device, receiver.Name);
                if (path == null) continue;
                var peer = new Peer(sender, receiver);
                livePeers.Add(peer);
                bool fresh = !state.Received.TryGetValue(peer, out var cache);
                if (fresh) state.Received[peer] = cache = new();
                // A newly attached receiver needs a full response even between periodic updates.
                var response = fresh ? vector.Where(p => p.Value.Metric == Infinity || !AwaitingExpiry(p.Key)).ToList() : updates;
                if (response.Count > 0)
                    Observe(path, source, periodic, response, topology, observed);
                foreach (var (prefix, advertised) in response)
                {
                    if (advertised.Metric >= Infinity || defaultOrigins.Contains(new(receiver.Device, receiver.Process, prefix))) cache!.Remove(prefix);
                    else cache![prefix] = new(new(prefix.Network, prefix.Length, receiver.Name, source, advertised.Metric, advertised.External, advertised.FromBgp), now + Timeout);
                }
            }
            if (updates.Count == 0) continue;
            foreach (var host in topology.Devices.Where(TopologyEndDevice.Supported))
            foreach (var nic in host.Interfaces)
                if (TopologyVlans.Path(topology, sender.Device, sender.Name, host, nic) is { } path)
                    Observe(path, source, periodic, updates, topology, observed);
        }
        foreach (var (peer, cache) in state.Received.ToArray())
        {
            // Silence leaves the adjacency path intact. A lost link or a removed process invalidates it immediately.
            bool silentLink = state.Suppressed.Contains(peer.Sender) && ports.Contains(peer.Receiver) &&
                TopologyVlans.Path(topology, peer.Sender.Device, peer.Sender.Name, peer.Receiver.Device, peer.Receiver.Name) != null;
            if (!livePeers.Contains(peer) && !silentLink) { state.Received.Remove(peer); continue; }
            foreach (var (prefix, entry) in cache.ToArray())
            {
                if (now >= entry.Expires || defaultOrigins.Contains(new(peer.Receiver.Device, peer.Receiver.Process, prefix))) { cache.Remove(prefix); continue; }
                var key = new Key(peer.Receiver.Device, peer.Receiver.Process, prefix);
                if (!Permitted(peer.Receiver, "in", prefix)) continue;
                if (!origins.Contains(key) && !imports.ContainsKey(key) && (!learned.TryGetValue(key, out var best) || entry.Route.Metric < best.Metric))
                    learned[key] = entry.Route;
            }
        }
        foreach (var key in state.Learned.Keys.Except(learned.Keys))
        {
            if (!origins.Contains(key) && !imports.ContainsKey(key) && ports.Any(p => p.Device == key.Device && p.Process == key.Process))
                state.Invalid[key] = new(state.Learned[key], now + GarbageTime);
            ProtocolEventJournal.Record(topology, key.Device, "RIPng", $"route {key.Prefix} withdrawn");
        }
        foreach (var (key, entry) in state.Invalid.ToArray())
        {
            if (learned.ContainsKey(key) || origins.Contains(key) || imports.ContainsKey(key) || !ports.Any(p => p.Device == key.Device && p.Process == key.Process))
                state.Invalid.Remove(key);
            else if (now >= entry.FlushAt)
            {
                state.Invalid.Remove(key);
                ProtocolEventJournal.Record(topology, key.Device, "RIPng", $"route {key.Prefix} garbage collected");
            }
        }
        foreach (var (key, route) in learned)
            if (state.Learned.GetValueOrDefault(key) != route)
                ProtocolEventJournal.Record(topology, key.Device, "RIPng", $"route {key.Prefix} installed via {route.NextHop}, {route.Port} metric {route.Metric}");
        state.Learned = learned;
        state.Advertised = advertisements;
    }

    private static void Observe(IEnumerable<TopologyVlans.Edge> path, IPAddress source, bool periodic,
        List<KeyValuePair<Prefix, Advertisement>> updates, NetworkTopologyData topology, HashSet<TopologyVlans.Edge> observed)
    {
        string detail = (periodic ? "Periodic" : "Triggered") + " Response UDP 521 -> 521; " +
            string.Join(", ", updates.Select(p => $"{p.Key} metric {p.Value.Metric}"));
        foreach (var edge in path.Where(observed.Add))
            SimulatedSpanJournal.Observe(topology, edge.From, edge.FromPort, edge.To, edge.ToPort,
                "RIPng", source.ToString(), "ff02::9", detail);
    }

}

public sealed partial class TopologyCliEngine
{
    private string _ripngProcess = "";
    private const int RipngMode = 37;
    private IEnumerable<string[]> RipngGrammar(int mode)
    {
        if (_device.Kind != "Router" || IsNxos) yield break;
        string[] commands = mode switch
        {
            1 => new[] { "show ipv6 route rip", "show ipv6 rip", "show ipv6 rip database",
                "simulate ripng suppress-tx <interface>", "simulate ripng resume-tx <interface>" },
            RipngMode => new[] { "redistribute static metric <metric> route-map <name>", "no redistribute static", "redistribute isis <name> metric <metric> route-map <name>", "no redistribute isis", "redistribute eigrp <as> metric <metric> route-map <name>", "no redistribute eigrp <as>", "redistribute ospf <process> metric <metric> route-map <name>", "no redistribute ospf <process>", "redistribute bgp <as> metric <metric> route-map <name>", "no redistribute bgp <as>" },
            2 => new[] { "ipv6 router rip <name>", "no ipv6 router rip <name>" },
            3 => new[] { "ipv6 rip <name> enable", "no ipv6 rip <name> enable" },
            _ => Array.Empty<string>()
        };
        foreach (var command in commands) yield return command.Split(' ');
        if (mode == RipngMode)
            foreach (string direction in new[] { "in", "out" })
            foreach (string prefix in new[] { "", "no " })
            {
                string command = prefix + "distribute-list prefix-list <name> " + direction;
                yield return command.Split(' ');
                yield return (command + " <interface>").Split(' ');
            }
        if (mode != 3) yield break;
        yield return "no ipv6 rip <name> default-information".Split(' ');
        foreach (string action in new[] { "originate", "only" })
        foreach (string prefix in new[] { "", "no " })
        {
            string command = prefix + "ipv6 rip <name> default-information " + action;
            yield return command.Split(' ');
            yield return (command + " metric <metric>").Split(' ');
        }
    }

    private bool TryRipng(string[] tokens, out string response)
    {
        response = "";
        var words = tokens.AsSpan();
        if (words.Length > 0 && words[0] == "do") words = words[1..];
        if (words.SequenceEqual(new[] { "show", "ipv6", "rip", "database" }))
        {
            response = _topology == null ? "% Topology unavailable" : TopologyRipng.Database(_topology, _device);
            return true;
        }
        if (words.Length == 4 && words[0] == "simulate" && words[1] == "ripng" && words[2] is "suppress-tx" or "resume-tx")
        {
            response = _topology == null ? "% Topology unavailable" : TopologyRipng.SetTransmit(_topology, _device, words[3], words[2] == "suppress-tx");
            return true;
        }
        var processes = _state.RoutingFeatures.RipngProcesses;
        if (words.SequenceEqual(new[] { "show", "ipv6", "rip" }))
        {
            response = string.Join("\n", processes.Select(tag => $"RIPng process {tag}: " +
                string.Join(", ", _state.Running.Where(p => p.Value.RipngProcess == tag).Select(p => p.Key)))
                .DefaultIfEmpty("No RIPng processes."));
            return true;
        }
        bool remove = words.Length > 0 && words[0] == "no";
        if (remove) words = words[1..];
        if (_mode == RipngMode && words is ["redistribute", "static", ..])
        {
            var imports = _state.RoutingFeatures.RipngStaticImports;
            if (remove) imports.Remove(_ripngProcess);
            else if (words.Length != 6 || !int.TryParse(words[3], out int metric) || metric is < 1 or >= 16)
            { response = "% RIPng seed metric must be 1 through 15."; return true; }
            else imports[_ripngProcess] = new(metric, words[5]);
            ConfigurationChanged?.Invoke();
            return true;
        }
        if (_mode == RipngMode && words is ["redistribute", "bgp", ..])
        {
            if ((remove ? words.Length != 3 : words.Length != 7) ||
                !int.TryParse(words[2], out int asn) || asn is < 1 or > 65535)
            { response = "% Specify a valid BGP AS number."; return true; }
            var imports = _state.RoutingFeatures.RipngBgpImports;
            if (remove)
            {
                if (imports.TryGetValue(_ripngProcess, out var existing) && existing.Asn == asn)
                    imports.Remove(_ripngProcess);
            }
            else if (!int.TryParse(words[4], out int metric) || metric is < 1 or >= 16)
            { response = "% RIPng seed metric must be 1 through 15."; return true; }
            else imports[_ripngProcess] = new(asn, metric, words[6]);
            ConfigurationChanged?.Invoke();
            return true;
        }
        if (_mode == RipngMode && words is ["redistribute", "ospf", ..])
        {
            if (!int.TryParse(words[2], out int process) || process is < 1 or > 65535)
            { response = "% Invalid OSPFv3 process ID."; return true; }
            var imports = _state.RoutingFeatures.RipngOspfv3Imports;
            if (remove)
            {
                if (imports.TryGetValue(_ripngProcess, out var existing) && existing.Process == process.ToString())
                    imports.Remove(_ripngProcess);
            }
            else if (!int.TryParse(words[4], out int metric) || metric is < 1 or >= 16)
            { response = "% RIPng seed metric must be 1 through 15."; return true; }
            else imports[_ripngProcess] = new(process.ToString(), metric, words[6]);
            ConfigurationChanged?.Invoke();
            return true;
        }
        if (_mode == RipngMode && words is ["redistribute", "eigrp", ..])
        {
            if (!int.TryParse(words[2], out int asn) || asn is < 1 or > 65535)
            { response = "% Invalid IPv6 EIGRP AS number."; return true; }
            var imports = _state.RoutingFeatures.RipngEigrpImports;
            if (remove)
            {
                if (imports.TryGetValue(_ripngProcess, out var existing) && existing.Asn == asn)
                    imports.Remove(_ripngProcess);
            }
            else if (!int.TryParse(words[4], out int metric) || metric is < 1 or >= 16)
            { response = "% RIPng seed metric must be 1 through 15."; return true; }
            else imports[_ripngProcess] = new(asn, metric, words[6]);
            ConfigurationChanged?.Invoke();
            return true;
        }
        if (_mode == RipngMode && words.Length >= 2 && words[0] == "redistribute" && words[1] == "isis")
        {
            var imports = _state.RoutingFeatures.RipngIsisImports;
            if (remove) imports.Remove(_ripngProcess);
            else if (!int.TryParse(words[4], out int metric) || metric is < 1 or >= 16)
            { response = "% RIPng seed metric must be 1 through 15."; return true; }
            else imports[_ripngProcess] = new(words[2], metric, words[6]);
            ConfigurationChanged?.Invoke();
            return true;
        }
        if (_mode == RipngMode && words.Length is 4 or 5 && words[0] == "distribute-list" && words[1] == "prefix-list")
        {
            string name = words[2], direction = words[3], filterPort = "";
            if (words.Length == 5)
            {
                var choices = InterfaceOptions(words[4]);
                if (choices.Length != 1) { response = "% Specify an unambiguous interface."; return true; }
                filterPort = choices[0];
            }
            var filters = _state.RoutingFeatures.RipngFilters;
            filters.RemoveAll(f => f.Process == _ripngProcess && f.Port == filterPort && f.Direction == direction &&
                (!remove || f.Name.Equals(name, StringComparison.OrdinalIgnoreCase)));
            if (!remove) filters.Add(new(_ripngProcess, name, direction, filterPort));
            ConfigurationChanged?.Invoke();
            return true;
        }
        if (_mode == 3 && words.Length >= 4 && words[0] == "ipv6" && words[1] == "rip" && words[3] == "default-information")
        {
            string name = words[2];
            string process = processes.FirstOrDefault(p => p.Equals(name, StringComparison.OrdinalIgnoreCase)) ?? name;
            var defaults = _state.Running[_iface].RipngDefaults;
            if (remove) defaults.Remove(process);
            else
            {
                int? metric = null;
                if (words.Length == 7)
                {
                    if (!int.TryParse(words[6], out int value) || value is < 1 or > 15)
                    {
                        response = "% Default metric must be 1 through 15.";
                        return true;
                    }
                    metric = value;
                }
                if (!processes.Contains(process)) processes.Add(process);
                defaults[process] = new(words[4], metric);
            }
            ConfigurationChanged?.Invoke();
            return true;
        }
        if (words.Length != 4 || words[0] != "ipv6") return false;
        bool global = _mode == 2 && words[1] == "router" && words[2] == "rip";
        bool port = _mode == 3 && words[1] == "rip" && words[3] == "enable";
        if (!global && !port) return false;
        string requested = words[global ? 3 : 2];
        string tag = processes.FirstOrDefault(p => p.Equals(requested, StringComparison.OrdinalIgnoreCase)) ?? requested;
        if (!remove && !processes.Contains(tag)) processes.Add(tag);
        if (global)
        {
            if (remove)
            {
                processes.Remove(tag);
                _state.RoutingFeatures.RipngIsisImports.Remove(tag);
                _state.RoutingFeatures.RipngEigrpImports.Remove(tag);
                _state.RoutingFeatures.RipngOspfv3Imports.Remove(tag);
                _state.RoutingFeatures.RipngBgpImports.Remove(tag);
                _state.RoutingFeatures.RipngStaticImports.Remove(tag);
                _state.RoutingFeatures.RipngFilters.RemoveAll(f => f.Process == tag);
                foreach (var iface in _state.Running.Values) iface.RipngDefaults.Remove(tag);
                foreach (var config in _state.Running.Values.Where(c => c.RipngProcess == tag)) config.RipngProcess = "";
            }
            else { _ripngProcess = tag; _mode = RipngMode; }
        }
        else if (_state.Running.TryGetValue(_iface, out var config) && (!remove || config.RipngProcess == tag))
            config.RipngProcess = remove ? "" : tag;
        ConfigurationChanged?.Invoke();
        return true;
    }
}
