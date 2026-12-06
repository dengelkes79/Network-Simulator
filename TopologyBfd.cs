using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.Runtime.CompilerServices;

namespace CertExamStudio_V2._0;

internal static class TopologyBfd
{
    private sealed class Session
    {
        internal long LastReceive;
        internal bool Up;
        internal bool Failed;
        internal string Diagnostic = "Waiting for peer";
    }

    private sealed record Endpoint(TopologyDevice Device, string Port, TopologyCliInterface Interface,
        string Vrf, string Address, string Mask);

    private static Endpoint? ConfiguredEndpoint(TopologyDevice device, string port) =>
        device.Cli.Running.TryGetValue(port, out var nic) && nic.BfdInterval > 0 &&
        TopologyStaticRouting.ParseIp(nic.Address, out _)
            ? new(device, port, nic, nic.Vrf.ToUpperInvariant(), nic.Address, nic.Mask) : null;

    private sealed class Runtime
    {
        internal readonly Stopwatch Clock = Stopwatch.StartNew();
        internal Func<long>? TestClock;
        internal long Now => TestClock?.Invoke() ?? Clock.ElapsedMilliseconds;
        internal readonly Dictionary<(string Device, string Port, string Peer, string PeerPort), Session> Sessions = new();
        internal readonly HashSet<Endpoint> SuppressedTransmit = new();
    }

    private static readonly ConditionalWeakTable<NetworkTopologyData, Runtime> Runtimes = new();

    internal static void UseClock(NetworkTopologyData topology, Func<long> clock) =>
        Runtimes.GetOrCreateValue(topology).TestClock = clock;

    internal static void SetTransmitLoss(NetworkTopologyData topology, TopologyDevice device, string port, bool suppress)
    {
        var runtime = Runtimes.GetOrCreateValue(topology);
        long now = runtime.Now;
        Evaluate(topology, runtime, now);
        if (ConfiguredEndpoint(device, port) is not { } endpoint) return;
        if (suppress) runtime.SuppressedTransmit.Add(endpoint);
        else runtime.SuppressedTransmit.Remove(endpoint);
    }

    internal static bool IsTransmitSuppressed(NetworkTopologyData topology, TopologyDevice device, string port) =>
        ConfiguredEndpoint(device, port) is { } endpoint &&
        Runtimes.TryGetValue(topology, out var runtime) && runtime.SuppressedTransmit.Contains(endpoint);

    internal static void Tick(NetworkTopologyData topology)
    {
        var runtime = Runtimes.GetOrCreateValue(topology);
        Evaluate(topology, runtime, runtime.Now);
    }

    private static void Evaluate(NetworkTopologyData topology, Runtime runtime, long now)
    {
        runtime.SuppressedTransmit.RemoveWhere(endpoint =>
            !topology.Devices.Contains(endpoint.Device) ||
            endpoint != ConfiguredEndpoint(endpoint.Device, endpoint.Port));
        var active = new HashSet<(string, string, string, string)>();
        foreach (var link in topology.Links)
        {
            var left = topology.Devices.FirstOrDefault(device => device.Id == link.FromId);
            var right = topology.Devices.FirstOrDefault(device => device.Id == link.ToId);
            if (left == null || right == null) continue;
            string leftPort = link.FromInterface, rightPort = link.ToInterface;
            if (!left.Cli.Running.TryGetValue(leftPort, out var local) ||
                !right.Cli.Running.TryGetValue(rightPort, out var remote) ||
                local.BfdInterval == 0 || remote.BfdInterval == 0 ||
                !local.Vrf.Equals(remote.Vrf, StringComparison.OrdinalIgnoreCase) ||
                !TopologyStaticRouting.ParseIp(local.Address, out uint a) ||
                !TopologyStaticRouting.ParseIp(remote.Address, out uint b) ||
                !TopologyStaticRouting.ParseMask(local.Mask, out uint mask) ||
                !TopologyStaticRouting.ParseMask(remote.Mask, out uint peerMask) ||
                a == b || (a & mask) != (b & mask) || (a & peerMask) != (b & peerMask))
                continue;

            bool carrier = left.PoweredOn && right.PoweredOn &&
                TopologyLinkRuntime.IsCableOperational(link, left, leftPort, right, rightPort);
            bool leftReceives = carrier && !IsTransmitSuppressed(topology, right, rightPort) &&
                TopologyAccessLists.Permit(left, leftPort, true, new(b, a, "udp", 49152, 3784));
            bool rightReceives = carrier && !IsTransmitSuppressed(topology, left, leftPort) &&
                TopologyAccessLists.Permit(right, rightPort, true, new(a, b, "udp", 49152, 3784));
            bool exchangeAvailable = leftReceives && rightReceives;
            Update(left, leftPort, right, rightPort, local, remote, leftReceives);
            Update(right, rightPort, left, leftPort, remote, local, rightReceives);

            void Update(TopologyDevice device, string port, TopologyDevice peer, string peerPort,
                TopologyCliInterface receiver, TopologyCliInterface sender, bool receiving)
            {
                var key = (device.Id, port, peer.Id, peerPort);
                active.Add(key);
                if (!runtime.Sessions.TryGetValue(key, out var session))
                    runtime.Sessions.Add(key, session = new Session { LastReceive = now });
                int receiveInterval = Math.Max(sender.BfdInterval, receiver.BfdMinReceive);
                int detectionTime = receiveInterval * sender.BfdMultiplier;
                if (receiving) session.LastReceive = now;
                bool up = carrier && (exchangeAvailable || session.Up &&
                    (receiving || now - session.LastReceive < detectionTime));
                string diagnostic = up ? "None" : !carrier ? "Link down" :
                    now - session.LastReceive >= detectionTime ? "Detection time expired" : "Waiting for peer";
                bool changed = up != session.Up;
                session.Failed = !up && (session.Up || session.Failed);
                session.Up = up;
                session.Diagnostic = diagnostic;
                if (changed)
                {
                    string detail = $"Peer {sender.Address} on {port} VRF {(receiver.Vrf.Length == 0 ? "global" : receiver.Vrf)} {(up ? "Up" : "Down")}; {diagnostic}";
                    ProtocolEventJournal.Record(topology, device, "BFD", detail);
                    TopologySyslog.Emit(topology, device, $"%BFD-5-SESSION_{(up ? "UP" : "DOWN")}: {detail}");
                }
            }
        }
        foreach (var key in runtime.Sessions.Keys.Where(key => !active.Contains(key)).ToArray())
            runtime.Sessions.Remove(key);
    }

    internal static bool Failed(NetworkTopologyData topology, TopologyDevice local, string port,
        TopologyDevice peer, string peerPort)
    {
        var sessions = Runtimes.GetOrCreateValue(topology).Sessions;
        return sessions.TryGetValue((local.Id, port, peer.Id, peerPort), out var incoming) && incoming.Failed ||
            sessions.TryGetValue((peer.Id, peerPort, local.Id, port), out var outgoing) && outgoing.Failed;
    }

    internal static bool Available(NetworkTopologyData topology, TopologyDevice device, string address, string port = "")
    {
        foreach (var entry in Runtimes.GetOrCreateValue(topology).Sessions)
        {
            var key = entry.Key;
            if (key.Device != device.Id || port.Length != 0 && key.Port != port) continue;
            var peer = topology.Devices.FirstOrDefault(candidate => candidate.Id == key.Peer);
            if (peer?.Cli.Running.GetValueOrDefault(key.PeerPort)?.Address == address &&
                entry.Value.Up && !Failed(topology, device, key.Port, peer, key.PeerPort)) return true;
        }
        return false;
    }

    internal static string Show(NetworkTopologyData topology, TopologyDevice device)
    {
        Tick(topology);
        var rows = Runtimes.GetOrCreateValue(topology).Sessions
            .Where(entry => entry.Key.Device == device.Id)
            .OrderBy(entry => entry.Key.Port, StringComparer.OrdinalIgnoreCase)
            .Select(entry =>
            {
                var key = entry.Key;
                var local = device.Cli.Running[key.Port];
                var peer = topology.Devices.First(candidate => candidate.Id == key.Peer).Cli.Running[key.PeerPort];
                int receive = Math.Max(local.BfdMinReceive, peer.BfdInterval);
                int transmit = Math.Max(local.BfdInterval, peer.BfdMinReceive);
                return $"{peer.Address} {key.Port} VRF {(local.Vrf.Length == 0 ? "global" : local.Vrf)} " +
                    $"{(entry.Value.Up ? "Up" : "Down")} Tx {transmit} ms Rx {receive} ms " +
                    $"Detect {receive * peer.BfdMultiplier} ms Mult {peer.BfdMultiplier} {entry.Value.Diagnostic}";
            }).ToArray();
        return rows.Length == 0 ? "No single-hop BFD sessions." : string.Join("\n", rows);
    }
}
