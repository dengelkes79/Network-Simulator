using System;
using System.Collections.Generic;
using System.Linq;
using System.Runtime.CompilerServices;
using System.Text;

namespace CertExamStudio_V2._0;

public sealed class TopologyOspfVrfProcess
{
    public int Id { get; set; }
    public string Vrf { get; set; } = "";
    public string RouterId { get; set; } = "";
    public bool LogAdjacency { get; set; } = true;
    public bool LogDetail { get; set; }
    public List<TopologyOspfNetwork> Networks { get; set; } = new();
}

internal sealed class TopologyOspfVrf
{
    private static readonly ConditionalWeakTable<NetworkTopologyData, Dictionary<string, TopologyOspfVrf>> Domains = new();
    private sealed class Logs
    {
        internal long Sequence;
        internal readonly Queue<(long Sequence, string Device, string Message)> Entries = new();
    }
    private static readonly ConditionalWeakTable<NetworkTopologyData, Logs> ConsoleLogs = new();
    private readonly NetworkTopologyData _view = new();

    internal static long SyslogCursor(NetworkTopologyData topology) =>
        ConsoleLogs.TryGetValue(topology, out var logs) ? logs.Sequence : 0;

    internal static string SyslogSince(NetworkTopologyData topology, TopologyDevice device, ref long cursor)
    {
        if (!ConsoleLogs.TryGetValue(topology, out var logs)) return "";
        long after = cursor;
        cursor = logs.Sequence;
        return string.Join("\n", logs.Entries.Where(entry => entry.Sequence > after && entry.Device == device.Id)
            .Select(entry => entry.Message));
    }

    private static void RecordAdjacency(NetworkTopologyData topology, TopologyDevice device,
        TopologyOspfVrfProcess process, string neighbor, string port, string from, string to, string reason)
    {
        string identity = $"Process {process.Id}, VRF {process.Vrf}, Nbr {neighbor} on {port}";
        ProtocolEventJournal.Record(topology, device, "OSPF", $"{identity} {from} -> {to}; {reason}",
            emitOspfSyslog: false);
        if (!process.LogAdjacency || !process.LogDetail && from != "FULL" && to != "FULL") return;
        string stamp = DateTime.Now.ToString("MMM d HH:mm:ss.fff", System.Globalization.CultureInfo.InvariantCulture);
        string message = $"*{stamp}: %OSPF-5-ADJCHG: {identity} from {from} to {to}, {reason} (simulated)";
        var logs = ConsoleLogs.GetOrCreateValue(topology);
        logs.Entries.Enqueue((++logs.Sequence, device.Id, message));
        if (logs.Entries.Count > 2000) logs.Entries.Dequeue();
        TopologySyslog.Emit(topology, device, message);
    }
    private readonly Dictionary<string, (TopologyDevice Device, TopologyCliEngine Engine)> _routers = new();

    private static TopologyOspfVrf Domain(NetworkTopologyData topology, string vrf)
    {
        var domains = Domains.GetValue(topology, _ => new(StringComparer.OrdinalIgnoreCase));
        if (!domains.TryGetValue(vrf, out var domain)) domains[vrf] = domain = new();
        domain.Sync(topology, vrf);
        return domain;
    }

    internal static void Poll(NetworkTopologyData topology)
    {
        var names = topology.Devices.SelectMany(device => device.Cli.RoutingFeatures.OspfVrfProcesses)
            .Select(process => process.Vrf).ToHashSet(StringComparer.OrdinalIgnoreCase);
        if (Domains.TryGetValue(topology, out var domains))
            foreach (string stale in domains.Keys.Where(name => !names.Contains(name)).ToArray())
                domains.Remove(stale);
        foreach (string name in names) Domain(topology, name);
    }

    // Give each VRF its own adjacency state and LSDB using the existing OSPF
    // engine. This first stage projects direct routed links and intra-area routes.
    private void Sync(NetworkTopologyData topology, string vrf)
    {
        var members = new HashSet<string>();
        foreach (var original in topology.Devices)
        {
            var process = original.Cli.RoutingFeatures.OspfVrfProcesses.FirstOrDefault(
                process => process.Vrf.Equals(vrf, StringComparison.OrdinalIgnoreCase));
            if (process == null) continue;
            members.Add(original.Id);
            if (!_routers.TryGetValue(original.Id, out var router))
            {
                var device = new TopologyDevice { Id = original.Id, Kind = "Router" };
                device.Cli.OspfRuntime.FormAfterReload = true;
                router = (device, new TopologyCliEngine(device, _view));
                _routers.Add(original.Id, router);
                _view.Devices.Add(device);
            }
            var projected = router.Device;
            if (projected.PowerGeneration != original.PowerGeneration)
                projected.Cli.OspfRuntime = new() { FormAfterReload = true };
            projected.Name = original.Name;
            projected.PoweredOn = original.PoweredOn;
            projected.PowerGeneration = original.PowerGeneration;
            var cli = projected.Cli;
            cli.Hostname = original.DisplayHostname;
            cli.IsBooting = original.Cli.IsBooting;
            cli.OspfEnabled = original.PoweredOn && !cli.IsBooting;
            cli.OspfProcessId = process.Id;
            cli.OspfRouterId = process.RouterId;
            cli.OspfNetworks = process.Networks;
            router.Engine.OspfAdjacencyObserver = (neighbor, port, from, to, reason) =>
                RecordAdjacency(topology, original, process, neighbor, port, from, to, reason);
            cli.Running.Clear();
            foreach (var (port, cfg) in original.Cli.Running)
            {
                if (!cfg.Vrf.Equals(vrf, StringComparison.OrdinalIgnoreCase)) continue;
                cli.Running[port] = new TopologyCliInterface
                {
                    Address = cfg.Address, Mask = cfg.Mask, AdminUp = cfg.AdminUp,
                    OspfCost = cfg.OspfCost, OspfHelloInterval = cfg.OspfHelloInterval,
                    OspfDeadInterval = cfg.OspfDeadInterval, Dot1qVlan = cfg.Dot1qVlan,
                    Dot1qNative = cfg.Dot1qNative
                };
            }
            cli.RoutingFeatures.OspfNetworkTypes = original.Cli.RoutingFeatures.OspfNetworkTypes;
            cli.RoutingFeatures.OspfPriorities = original.Cli.RoutingFeatures.OspfPriorities;
            cli.RoutingFeatures.AccessLists = original.Cli.RoutingFeatures.AccessLists;
            cli.RoutingFeatures.AccessBindings = original.Cli.RoutingFeatures.AccessBindings;
            cli.RoutingFeatures.Authentication = original.Cli.RoutingFeatures.Authentication;
        }
        foreach (string stale in _routers.Keys.Where(id => !members.Contains(id)).ToArray())
        {
            _view.Devices.Remove(_routers[stale].Device);
            _routers.Remove(stale);
        }
        _view.Links = topology.Links.Where(link =>
            _routers.TryGetValue(link.FromId, out var from) && from.Device.Cli.Running.ContainsKey(link.FromInterface) &&
            _routers.TryGetValue(link.ToId, out var to) && to.Device.Cli.Running.ContainsKey(link.ToInterface)).ToList();
        using var discovery = TopologyOspfBroadcast.BeginDiscoveryPass(_view);
        foreach (var router in _routers.Values) router.Engine.ObserveOspfAdjacencies();
    }

    internal static IEnumerable<TopologyOspfRouting.LearnedRoute> Learned(
        TopologyDevice device, NetworkTopologyData topology, string vrf)
    {
        if (!device.Cli.RoutingFeatures.OspfVrfProcesses.Any(p => p.Vrf.Equals(vrf, StringComparison.OrdinalIgnoreCase)))
            return Array.Empty<TopologyOspfRouting.LearnedRoute>();
        var domain = Domain(topology, vrf);
        return TopologyOspfLsdb.Learned(domain._routers[device.Id].Device, domain._view);
    }

    internal static string Neighbors(TopologyDevice device, NetworkTopologyData topology, TopologyOspfVrfProcess process)
    {
        var domain = Domain(topology, process.Vrf);
        return $"OSPF process {process.Id}, VRF {process.Vrf}\n" +
            domain._routers[device.Id].Engine.ShowOspfNeighborStates();
    }

    internal static void AppendConfiguration(StringBuilder output, TopologyRoutingFeatures features)
    {
        foreach (var process in features.OspfVrfProcesses.OrderBy(process => process.Id))
        {
            output.Append("\nrouter ospf ").Append(process.Id).Append(" vrf ").Append(process.Vrf);
            if (!process.LogAdjacency) output.Append("\n no log-adjacency-changes");
            else if (process.LogDetail) output.Append("\n log-adjacency-changes detail");
            if (process.RouterId.Length > 0) output.Append("\n router-id ").Append(process.RouterId);
            foreach (var network in process.Networks)
                output.Append("\n network ").Append(network.Network).Append(' ').Append(network.Wildcard)
                    .Append(" area ").Append(network.Area);
            output.Append("\n!");
        }
    }
}

public sealed partial class TopologyCliEngine
{
    private int _ospfVrfProcessId;

    private string ConfigureOspfVrf(string[] tokens)
    {
        bool remove = tokens[0] == "no";
        int offset = remove ? 3 : 2;
        if (IsNxos || _device.Kind != "Router") return "% OSPF VRF-Lite requires an IOS router.";
        if (!int.TryParse(tokens[offset], out int id) || id is < 1 or > 65535)
            return "% Invalid OSPF process ID.";
        string vrf = tokens[offset + 2];
        var processes = _state.RoutingFeatures.OspfVrfProcesses;
        var process = processes.Find(item => item.Id == id);
        if (remove)
        {
            if (process != null && process.Vrf.Equals(vrf, StringComparison.OrdinalIgnoreCase))
            {
                processes.Remove(process);
                ConfigurationChanged?.Invoke();
            }
            return "";
        }
        if (!KnownIpv4Vrf(vrf)) return "% Unknown IPv4 VRF. Assign it to an interface first.";
        if (_state.OspfEnabled && _state.OspfProcessId == id ||
            process != null && !process.Vrf.Equals(vrf, StringComparison.OrdinalIgnoreCase))
            return "% OSPF process ID is already assigned to another routing table.";
        if (process == null)
        {
            if (processes.Any(item => item.Vrf.Equals(vrf, StringComparison.OrdinalIgnoreCase)))
                return "% An OSPF process is already configured for this VRF.";
            processes.Add(new TopologyOspfVrfProcess { Id = id, Vrf = vrf });
            ConfigurationChanged?.Invoke();
        }
        _ospfVrfProcessId = id;
        _mode = 26;
        return "";
    }

    private string ConfigureOspfVrfProcess(string[] tokens)
    {
        var process = _state.RoutingFeatures.OspfVrfProcesses.Find(item => item.Id == _ospfVrfProcessId);
        if (process == null) return "% OSPF process is no longer configured.";
        bool remove = tokens[0] == "no";
        int offset = remove ? 1 : 0;
        if (tokens[offset] == "router-id")
        {
            if (remove) process.RouterId = "";
            else
            {
                if (!TopologyStaticRouting.ParseIp(tokens[1], out uint id) || id == 0)
                    return "% Invalid OSPF router ID.";
                process.RouterId = TopologyStaticRouting.Format(id);
            }
        }
        else if (tokens[offset] == "log-adjacency-changes")
        {
            process.LogAdjacency = !remove;
            process.LogDetail = !remove && tokens.Length == 2;
        }
        else if (tokens[offset] == "network")
        {
            string network = tokens[offset + 1];
            string wildcard = tokens[offset + 2];
            if (!TopologyStaticRouting.ParseIp(network, out _) ||
                !TopologyStaticRouting.ParseIp(wildcard, out _) ||
                !int.TryParse(tokens[offset + 4], out int area) || area is < 0 or > 65535)
                return "% Invalid OSPF network statement.";
            if (!remove && process.Networks.Any(item => item.Area != area))
                return "% OSPF VRF-Lite supports one area per process.";
            process.Networks.RemoveAll(item => item.Network == network && item.Wildcard == wildcard && item.Area == area);
            if (!remove) process.Networks.Add(new TopologyOspfNetwork { Network = network, Wildcard = wildcard, Area = area });
        }
        else return "% Unsupported OSPF VRF command.";
        ConfigurationChanged?.Invoke();
        return "";
    }
}
