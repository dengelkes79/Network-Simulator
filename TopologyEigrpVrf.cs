using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Runtime.CompilerServices;

namespace CertExamStudio_V2._0;

public sealed class TopologyEigrpVrfAddressFamily
{
    public string Vrf { get; set; } = "";
    public int Asn { get; set; }
    public List<string> Networks { get; set; } = new();
}

internal static class TopologyEigrpVrf
{
    private sealed class Runtime
    {
        internal readonly Dictionary<string, Domain> Domains = new(StringComparer.OrdinalIgnoreCase);
        internal readonly Queue<(long Sequence, string Router, string Message)> Logs = new();
        internal long Sequence;
    }

    private sealed class Domain
    {
        internal readonly NetworkTopologyData View = new();
        internal readonly Dictionary<string, TopologyDevice> Routers = new();
        internal HashSet<Adjacency> Adjacent = new();
    }

    private sealed record Adjacency(string Router, string Peer, string Port, uint Address, int Asn);
    private static readonly ConditionalWeakTable<NetworkTopologyData, Runtime> States = new();

    internal static long SyslogCursor(NetworkTopologyData topology) =>
        States.TryGetValue(topology, out var runtime) ? runtime.Sequence : 0;

    internal static string SyslogSince(NetworkTopologyData topology, TopologyDevice device, ref long cursor)
    {
        if (!States.TryGetValue(topology, out var runtime)) return "";
        long after = cursor;
        cursor = runtime.Sequence;
        return string.Join("\n", runtime.Logs.Where(row => row.Sequence > after && row.Router == device.Id)
            .Select(row => row.Message));
    }

    internal static void SetSimulationActive(NetworkTopologyData topology, bool active)
    {
        if (States.TryGetValue(topology, out var runtime))
            foreach (var domain in runtime.Domains.Values)
                TopologyEigrpRouting.SetSimulationActive(domain.View, active);
    }

    internal static void Poll(NetworkTopologyData topology)
    {
        var names = topology.Devices.SelectMany(device => device.Cli.RoutingFeatures.EigrpVrfAddressFamilies)
            .Select(family => family.Vrf).ToHashSet(StringComparer.OrdinalIgnoreCase);
        if (States.TryGetValue(topology, out var runtime)) names.UnionWith(runtime.Domains.Keys);
        foreach (string name in names) Sync(topology, name);
    }

    // Separate topology instances keep the existing IPv4 solver's DUAL history,
    // reliable update state and neighbor addresses independent across VRFs.
    // This stage uses directly connected router links.
    private static Domain Sync(NetworkTopologyData topology, string vrf)
    {
        var runtime = States.GetOrCreateValue(topology);
        if (!runtime.Domains.TryGetValue(vrf, out var domain)) runtime.Domains[vrf] = domain = new();
        var members = new HashSet<string>();
        foreach (var original in topology.Devices)
        {
            var family = Family(original, vrf);
            if (family == null) continue;
            members.Add(original.Id);
            if (!domain.Routers.TryGetValue(original.Id, out var router))
            {
                router = new TopologyDevice { Id = original.Id, Kind = "Router" };
                domain.Routers.Add(original.Id, router);
                domain.View.Devices.Add(router);
            }
            if (router.PowerGeneration != original.PowerGeneration)
                TopologyEigrpReliable.Reset(domain.View, router);
            router.PowerGeneration = original.PowerGeneration;
            router.PoweredOn = original.PoweredOn;
            router.Name = original.Name;
            var cli = router.Cli;
            cli.Hostname = original.DisplayHostname;
            cli.IsBooting = original.Cli.IsBooting;
            cli.EigrpEnabled = router.PoweredOn && !cli.IsBooting;
            cli.EigrpAs = family.Asn;
            cli.EigrpNetworks = family.Networks;
            cli.RoutingFeatures.AccessLists = original.Cli.RoutingFeatures.AccessLists;
            cli.RoutingFeatures.AccessBindings = original.Cli.RoutingFeatures.AccessBindings;
            cli.Running.Clear();
            foreach (var (port, cfg) in original.Cli.Running)
            {
                if (!cfg.Vrf.Equals(vrf, StringComparison.OrdinalIgnoreCase)) continue;
                cli.Running[port] = new TopologyCliInterface
                {
                    Address = cfg.Address, Mask = cfg.Mask, AdminUp = cfg.AdminUp,
                    EigrpBandwidthKbps = cfg.EigrpBandwidthKbps, EigrpDelayTensUsec = cfg.EigrpDelayTensUsec,
                    Dot1qVlan = cfg.Dot1qVlan, Dot1qNative = cfg.Dot1qNative
                };
            }
        }
        foreach (string id in domain.Routers.Keys.Where(id => !members.Contains(id)).ToArray())
        {
            var router = domain.Routers[id];
            TopologyEigrpReliable.Reset(domain.View, router);
            domain.View.Devices.Remove(router);
            domain.Routers.Remove(id);
        }
        domain.View.Links = topology.Links.Where(link =>
            domain.Routers.TryGetValue(link.FromId, out var from) && from.Cli.Running.ContainsKey(link.FromInterface) &&
            domain.Routers.TryGetValue(link.ToId, out var to) && to.Cli.Running.ContainsKey(link.ToInterface)).ToList();
        using var discovery = TopologyOspfBroadcast.BeginDiscoveryPass(domain.View);
        var adjacent = domain.View.Devices.Where(router => router.Cli.EigrpEnabled)
            .SelectMany(router => TopologyEigrpRouting.Neighbors(router, domain.View)
                .Select(peer => new Adjacency(router.Id, peer.Peer.Id, peer.Local, peer.NextHop, router.Cli.EigrpAs)))
            .ToHashSet();
        string domainName = runtime.Domains.Keys.First(name => name.Equals(vrf, StringComparison.OrdinalIgnoreCase));
        var previous = domain.Adjacent;
        domain.Adjacent = adjacent;
        foreach (var entry in previous.Except(adjacent)) Record(entry, false);
        foreach (var entry in adjacent.Except(previous)) Record(entry, true);
        TopologyEigrpReliable.Poll(domain.View);
        if (members.Count == 0)
        {
            TopologyEigrpRouting.SetSimulationActive(domain.View, false);
            runtime.Domains.Remove(vrf);
        }
        return domain;

        void Record(Adjacency entry, bool up)
        {
            var source = topology.Devices.FirstOrDefault(device => device.Id == entry.Router);
            if (source == null) return;
            string neighbor = TopologyStaticRouting.Format(entry.Address);
            string state = up ? "UP" : "DOWN";
            string reason = up ? "new adjacency" : "neighbor lost";
            ProtocolEventJournal.Record(topology, source, "EIGRP",
                $"VRF {domainName}, AS {entry.Asn}, neighbor {neighbor} on {entry.Port} {state}; {reason}");
            string stamp = DateTime.Now.ToString("MMM d HH:mm:ss.fff", CultureInfo.InvariantCulture);
            string message = $"*{stamp}: %DUAL-5-NBRCHANGE: EIGRP-IPv4 {entry.Asn}, VRF {domainName}: " +
                $"Neighbor {neighbor} ({entry.Port}) is {state.ToLowerInvariant()}: {reason} (simulated)";
            runtime.Logs.Enqueue((++runtime.Sequence, source.Id, message));
            if (runtime.Logs.Count > 2000) runtime.Logs.Dequeue();
            TopologySyslog.Emit(topology, source, message);
        }
    }

    private static TopologyEigrpVrfAddressFamily? Family(TopologyDevice device, string vrf) =>
        device.Cli.RoutingFeatures.EigrpVrfAddressFamilies.Find(family =>
            family.Vrf.Equals(vrf, StringComparison.OrdinalIgnoreCase));

    internal static IEnumerable<TopologyEigrpRouting.LearnedRoute> Learned(
        TopologyDevice device, NetworkTopologyData topology, string vrf)
    {
        if (Family(device, vrf) == null) return Array.Empty<TopologyEigrpRouting.LearnedRoute>();
        var domain = Sync(topology, vrf);
        return TopologyEigrpRouting.Learned(domain.Routers[device.Id], domain.View);
    }

    internal static string Show(TopologyDevice device, NetworkTopologyData topology, string vrf, string command)
    {
        var family = Family(device, vrf);
        if (family == null) return "% EIGRP IPv4 address family is not configured for this VRF.";
        var domain = Sync(topology, family.Vrf);
        var router = domain.Routers[device.Id];
        string title = $"EIGRP IPv4 VRF {family.Vrf}, AS {family.Asn}";
        if (command == "topology") return title + "\n" + TopologyEigrpRouting.ShowTopology(router, domain.View);
        var peers = domain.Adjacent.Where(entry => entry.Router == device.Id)
            .OrderBy(entry => entry.Address).ThenBy(entry => entry.Port)
            .Select(entry => $"{TopologyStaticRouting.Format(entry.Address),-16} {entry.Port}").ToArray();
        return title + "\n" + (peers.Length == 0 ? "No EIGRP neighbors." :
            "Address          Interface\n" + string.Join("\n", peers));
    }
}

public sealed partial class TopologyCliEngine
{
    private string _eigrpVrf = "";

    private string ConfigureEigrpVrf(string[] tokens, bool remove)
    {
        if (IsNxos || _device.Kind != "Router") return "% EIGRP VRF-Lite requires an IOS router.";
        string vrf = tokens[^3];
        if (!int.TryParse(tokens[^1], out int asn) || asn is < 1 or > 65535) return "% Invalid EIGRP AS.";
        var families = _state.RoutingFeatures.EigrpVrfAddressFamilies;
        var existing = families.Find(family => family.Vrf.Equals(vrf, StringComparison.OrdinalIgnoreCase));
        if (existing != null && existing.Asn != asn) return "% Another EIGRP AS is configured for this VRF.";
        if (remove)
        {
            if (existing != null) families.Remove(existing);
        }
        else
        {
            if (existing == null)
            {
                if (!KnownIpv4Vrf(vrf)) return "% Unknown IPv4 VRF. Assign it to an interface first.";
                families.Add(new TopologyEigrpVrfAddressFamily { Vrf = vrf, Asn = asn });
            }
            _eigrpVrf = vrf;
            _mode = 27;
        }
        ConfigurationChanged?.Invoke();
        return "";
    }

    private string ConfigureEigrpVrfNetwork(string[] tokens, bool remove)
    {
        var family = _state.RoutingFeatures.EigrpVrfAddressFamilies.Find(item =>
            item.Vrf.Equals(_eigrpVrf, StringComparison.OrdinalIgnoreCase));
        if (family == null) return "% EIGRP address family is no longer configured.";
        if (!TopologyStaticRouting.ParseIp(tokens[1], out _) ||
            tokens.Length == 3 && !TopologyStaticRouting.ParseIp(tokens[2], out _))
            return "% Invalid EIGRP network address or wildcard.";
        string expression = string.Join(" ", tokens.Skip(1));
        family.Networks.Remove(expression);
        if (!remove) family.Networks.Add(expression);
        ConfigurationChanged?.Invoke();
        return "";
    }
}
