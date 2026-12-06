using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json;
using System.Threading.Tasks;

namespace CertExamStudio_V2._0;

// The dispatcher owns the editable topology. The worker owns its private copy
// and returns detached operational state; it never reads a WPF control.
internal sealed class TopologyRealtimeWorker
{
    private sealed record Address(string Port, string Ip, string Mask);
    private sealed record DhcpSnapshot(string Gateway, string Dns, Address[] Addresses,
        Dictionary<string, TopologyDhcpClientLease> Leases, List<TopologyDhcpBinding> Bindings,
        TopologyDhcpStatistics Statistics);
    private sealed record DeviceSnapshot(string Id, TopologyOspfRuntime Ospf, DhcpSnapshot Dhcp);
    private sealed record Result(long Revision, DeviceSnapshot[] Devices);

    private NetworkTopologyData? _simulation;
    private Task<Result>? _pending;
    private long _revision;
    private long _simulationRevision = -1;

    internal void Invalidate() => _revision++;

    // Other labs use the existing live runtime until their protocol state and
    // integrations can be handed across the worker boundary independently.
    internal static bool Supports(NetworkTopologyData topology) =>
        !TopologyTimeSync.HasDeviceClocks(topology) && topology.Devices.All(device =>
        {
            var cli = device.Cli;
            var routing = cli.RoutingFeatures;
            return (device.Kind is "Router" or "Layer3Switch" or "Switch" or "Workstation" or "PC" or "UPS") &&
                !cli.BgpEnabled && !cli.EigrpEnabled && !cli.RipEnabled &&
                !routing.BgpIpv6.Enabled && routing.EigrpIpv6.Asn == 0 && routing.RipngProcesses.Count == 0 &&
                !routing.IsisProcesses().Any() && routing.OspfVrfProcesses.Count == 0 &&
                !routing.Ospfv3.PacketSimulation && !routing.Multicast.Configured && routing.GatewayGroups.Count == 0 &&
                !cli.RetainedClockOffset.HasValue && !routing.TimeSync.Configured && !routing.OspfBfdAllInterfaces && routing.IpSla.Operations.Count == 0 &&
                routing.IpSla.InterfaceTracks.Count == 0 &&
                !cli.Running.Any(port => port.Value.OspfBfd || port.Value.Ipv6Autoconfig || port.Value.LogSpanningTreeStatus ||
                    TopologyGre.IsTunnel(port.Key));
        });

    internal void Tick(NetworkTopologyData topology, double now)
    {
        if (_pending is { } pending)
        {
            if (!pending.IsCompleted) return;
            _pending = null;
            var completed = pending.GetAwaiter().GetResult();
            if (completed.Revision == _revision) Publish(topology, completed);
        }

        var revision = _revision;
        NetworkTopologyData? replacement = null;
        if (_simulationRevision != revision)
        {
            replacement = topology.Clone();
            foreach (var (source, target) in topology.Devices.Zip(replacement.Devices))
            {
                target.PoweredOn = source.PoweredOn;
                target.PowerGeneration = source.PowerGeneration;
                target.Cli.OspfRuntime = CopyOspf(source.Cli.OspfRuntime);
                var statistics = source.Cli.DhcpStatistics;
                target.Cli.DhcpStatistics = new TopologyDhcpStatistics
                {
                    Discover = statistics.Discover, Offer = statistics.Offer, Request = statistics.Request,
                    Ack = statistics.Ack, Release = statistics.Release
                };
            }
            TopologyCapture.SetEnabled(replacement, false);
            _simulationRevision = revision;
        }

        _pending = Task.Run(() =>
        {
            if (replacement != null) _simulation = replacement;
            var simulation = _simulation!;
            TopologySimulationRuntime.Advance(simulation, now);
            return new Result(revision, simulation.Devices.Select(device =>
                new DeviceSnapshot(device.Id, CopyOspf(device.Cli.OspfRuntime), CopyDhcp(device.Cli))).ToArray());
        });
    }

    internal void ObserveAbandonedResult()
    {
        if (_pending is not { IsCompleted: true } pending) return;
        _pending = null;
        _ = pending.Exception;
    }

    private static TopologyOspfRuntime CopyOspf(TopologyOspfRuntime source)
    {
        var copy = new TopologyOspfRuntime { Initialized = source.Initialized, FormAfterReload = source.FormAfterReload };
        copy.NeighborsSeen.UnionWith(source.NeighborsSeen);
        foreach (var (key, time) in source.FormationStarted) copy.FormationStarted.Add(key, time);
        foreach (var (key, stage) in source.FormationStage) copy.FormationStage.Add(key, stage);
        foreach (var (key, details) in source.NeighborDetails) copy.NeighborDetails.Add(key, details);
        return copy;
    }

    private static DhcpSnapshot CopyDhcp(TopologyCliState source)
    {
        var state = new DhcpSnapshot(source.DefaultGateway, source.HostDnsServer,
            source.Running.Where(port => port.Value.DhcpEnabled)
                .Select(port => new Address(port.Key, port.Value.Address, port.Value.Mask)).ToArray(),
            source.HostDhcpLeases, source.DhcpBindings, source.DhcpStatistics);
        return JsonSerializer.Deserialize<DhcpSnapshot>(JsonSerializer.SerializeToUtf8Bytes(state))!;
    }

    private static void Publish(NetworkTopologyData topology, Result result)
    {
        var source = result.Devices.ToDictionary(device => device.Id);
        foreach (var device in topology.Devices)
        {
            if (!source.TryGetValue(device.Id, out var state)) continue;
            var cli = device.Cli;
            cli.OspfRuntime = state.Ospf;
            cli.DhcpStatistics = state.Dhcp.Statistics;
            cli.DhcpBindings = state.Dhcp.Bindings;
            cli.HostDhcpLeases = state.Dhcp.Leases;
            if (state.Dhcp.Addresses.Length == 0) continue;
            cli.DefaultGateway = state.Dhcp.Gateway;
            cli.HostDnsServer = state.Dhcp.Dns;
            foreach (var address in state.Dhcp.Addresses)
            {
                if (!cli.Running.TryGetValue(address.Port, out var config) || !config.DhcpEnabled) continue;
                if (config.Address != address.Ip || config.Mask != address.Mask)
                    TopologyDhcpClientEvents.Transition(topology, device, address.Port, config.Address, config.Mask,
                        address.Ip, address.Mask);
                config.Address = address.Ip;
                config.Mask = address.Mask;
            }
        }
    }
}
