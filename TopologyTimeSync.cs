using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Runtime.CompilerServices;
using System.Text;

namespace CertExamStudio_V2._0;

public sealed class TopologyTimeSyncSettings
{
    public bool NtpLogging { get; set; }
    public int NtpMasterStratum { get; set; }
    public HashSet<string> NtpServers { get; set; } = new(StringComparer.Ordinal);
    public string PtpMode { get; set; } = "";
    public int PtpDomain { get; set; }
    public bool PtpDomainExplicit { get; set; }
    public int PtpPriority { get; set; } = 128;
    public HashSet<string> PtpPorts { get; set; } = new(StringComparer.OrdinalIgnoreCase);

    internal bool Configured => NtpLogging || NtpMasterStratum != 0 || NtpServers.Count != 0 ||
        PtpMode.Length != 0 || PtpDomainExplicit || PtpDomain != 0 || PtpPriority != 128 || PtpPorts.Count != 0;

    internal void AppendGlobals(StringBuilder output)
    {
        if (NtpLogging) output.Append("\nntp logging");
        if (NtpMasterStratum != 0) output.Append($"\nntp master {NtpMasterStratum}");
        foreach (string server in NtpServers.Order(StringComparer.Ordinal))
            output.Append($"\nntp server {server}");
        if (PtpMode.Length != 0) output.Append($"\nptp mode {PtpMode}");
        if (PtpDomainExplicit || PtpDomain != 0) output.Append($"\nptp domain {PtpDomain}");
        if (PtpPriority != 128) output.Append($"\nptp priority1 {PtpPriority}");
    }
}

// A deterministic control-plane model. Protocol observations are runtime-only.
internal static class TopologyTimeSync
{
    private sealed record NtpPeer(string Address, int Stratum, double LastReply, double Offset, TimeSpan ReferenceOffset);
    private sealed record PtpPath(TopologyDevice Grandmaster, TopologyDevice? Parent, string Port, int Hops);
    private sealed record Link(TopologyDevice A, string APort, TopologyDevice B, string BPort);
    private sealed class Runtime
    {
        internal double Next = double.NegativeInfinity;
        internal double Now;
        internal double? Start;
        internal readonly DateTimeOffset Epoch = DateTimeOffset.UtcNow;
        internal Dictionary<ClockKey, NtpPeer> Ntp = new();
        internal Dictionary<ClockKey, PtpPath> Ptp = new();
        internal List<Link> Links = new();
        internal readonly HashSet<ClockKey> PtpDebug = new();
        internal HashSet<(ClockKey Clock, string Address)> Reachable = new();
        internal readonly Queue<(long Sequence, TopologyDevice Device, string Message)> Events = new();
        internal long Sequence;
        internal readonly Dictionary<ClockKey, TimeSpan> Clocks = new();

        internal DateTimeOffset BaseTime => Epoch.AddSeconds(Now - Start.GetValueOrDefault(Now));
    }

    private readonly record struct ClockKey(TopologyDevice Device, int Generation);
    private static ClockKey Key(TopologyDevice device) => new(device, device.PowerGeneration);
    private static readonly ConditionalWeakTable<NetworkTopologyData, Runtime> States = new();
    private static TopologyTimeSyncSettings Config(TopologyDevice device) => device.Cli.RoutingFeatures.TimeSync;
    private static bool Active(TopologyDevice device) => TopologyRemoteAccess.Managed(device) && TopologyDevicePower.Ready(device);

    internal static long LogCursor(NetworkTopologyData? topology) =>
        topology != null && States.TryGetValue(topology, out var state) ? state.Sequence : 0;

    internal static IEnumerable<string> History(NetworkTopologyData topology, TopologyDevice device, long after = 0) =>
        States.TryGetValue(topology, out var state)
            ? state.Events.Where(e => e.Device == device && e.Sequence > after).Select(e => e.Message).ToArray()
            : Array.Empty<string>();

    internal static string SyslogTimestamp(NetworkTopologyData? topology, TopologyDevice device)
    {
        Runtime? state = null;
        if (topology != null) States.TryGetValue(topology, out state);
        var key = Key(device);
        var time = state != null && state.Clocks.TryGetValue(key, out var offset)
            ? state.BaseTime + offset
            : device.Cli.RetainedClockOffset is { } retained ? (state?.BaseTime ?? DateTimeOffset.UtcNow) + retained : DateTimeOffset.Now;
        return time.ToString("MMM d HH:mm:ss.fff", CultureInfo.InvariantCulture);
    }

    private static void Log(NetworkTopologyData topology, Runtime state, TopologyDevice device, string message, bool forward = true)
    {
        string stamped = $"*{SyslogTimestamp(topology, device)}: {message}";
        state.Events.Enqueue((++state.Sequence, device, stamped));
        if (state.Events.Count > 500) state.Events.Dequeue();
        if (forward) TopologySyslog.Emit(topology, device, stamped);
    }

    internal static void ResetSynchronization(NetworkTopologyData? topology, TopologyDevice device)
    {
        if (topology == null || !States.TryGetValue(topology, out var state)) return;
        var key = Key(device);
        state.Ntp.Remove(key);
        state.PtpDebug.Remove(key);
        state.Ptp.Remove(key);
        state.Reachable.RemoveWhere(peer => peer.Clock == key);
    }

    internal static void InvalidatePtpDomain(NetworkTopologyData? topology, TopologyDevice device)
    {
        if (topology == null || !States.TryGetValue(topology, out var state)) return;
        var pending = new Queue<TopologyDevice>();
        pending.Enqueue(device);
        while (pending.TryDequeue(out var changed))
        {
            foreach (var child in state.Ptp.Where(entry => entry.Value.Parent == changed).Select(entry => entry.Key.Device))
                pending.Enqueue(child);
            state.Ptp.Remove(Key(changed));
        }
    }

    internal static bool SetPtpDebug(NetworkTopologyData topology, TopologyDevice device, bool enabled)
    {
        var key = Key(device);
        if (enabled) return States.GetOrCreateValue(topology).PtpDebug.Add(key);
        return States.TryGetValue(topology, out var state) && state.PtpDebug.Remove(key);
    }

    internal static bool HasDeviceClocks(NetworkTopologyData topology) =>
        States.TryGetValue(topology, out var state) && state.Clocks.Count != 0;

    internal static void SetClock(NetworkTopologyData topology, TopologyDevice device, DateTimeOffset value)
    {
        var state = States.GetOrCreateValue(topology);
        TimeSpan offset = value - state.BaseTime;
        device.Cli.RetainedClockOffset = offset;
        state.Clocks[Key(device)] = offset;
    }

    internal static void Tick(NetworkTopologyData topology, double now)
    {
        if (!States.TryGetValue(topology, out var state) && !topology.Devices.Any(d => Config(d).Configured || d.Cli.RetainedClockOffset.HasValue)) return;
        state ??= States.GetOrCreateValue(topology);
        if (now < state.Next) return;
        state.Start ??= now;
        state.Now = now;
        state.Next = now + 1;
        var devices = topology.Devices.Where(d => Active(d) && Config(d).Configured).ToArray();
        foreach (var device in topology.Devices.Where(Active))
            if (device.Cli.RetainedClockOffset is { } offset)
                state.Clocks.TryAdd(Key(device), offset);
        var synchronized = TickNtp(topology, state, devices, now);
        var ptpLinks = TickPtp(topology, state, devices);
        // Preserve the last disciplined time during an outage, without
        // continuing to report a selected source after holdover expires.
        var live = topology.Devices.Where(Active).Select(Key).ToHashSet();
        foreach (var key in state.Clocks.Keys.Where(key => !live.Contains(key)).ToArray())
            state.Clocks.Remove(key);
        foreach (var (key, peer) in state.Ntp)
            state.Clocks[key] = peer.ReferenceOffset + TimeSpan.FromMilliseconds(peer.Offset);
        foreach (var (key, path) in state.Ptp)
            if (path.Parent != null)
                state.Clocks[key] = state.Clocks.GetValueOrDefault(Key(path.Grandmaster)) + TimeSpan.FromTicks(path.Hops);
        // A restart discards peer state, but the simulated hardware clock
        // retains the most recently applied time.
        foreach (var key in state.Clocks.Keys)
            key.Device.Cli.RetainedClockOffset = state.Clocks[key];
        state.PtpDebug.RemoveWhere(key => !live.Contains(key));
        if (state.PtpDebug.Count != 0)
            TracePtpMessages(topology, state, ptpLinks);
        foreach (var (device, address) in synchronized)
            Log(topology, state, device, $"%NTP-5-PEERSYNC: NTP synced to peer {address}");
    }

    private static List<(TopologyDevice Device, string Address)> TickNtp(
        NetworkTopologyData topology, Runtime state, TopologyDevice[] devices, double now)
    {
        var clocks = new Dictionary<ClockKey, NtpPeer>();
        var clients = devices.Where(d => Config(d).NtpServers.Count != 0).ToArray();
        var candidates = new List<(TopologyDevice Client, TopologyDevice Server, string Address)>();
        foreach (var client in clients)
        foreach (string address in Config(client).NtpServers.Order(StringComparer.Ordinal))
        {
            TopologyDevice? server = null;
            if (TopologyStaticRouting.CanFlow(client, topology, address, "udp", 123, 123,
                accepts: (d, port) =>
                {
                    if (d == client || port != 123 || !Active(d) ||
                        Config(d).NtpMasterStratum == 0 && Config(d).NtpServers.Count == 0) return false;
                    server = d;
                    return true;
                }) && server != null)
                candidates.Add((client, server, address));
        }

        // Seed from explicit reference clocks. A relay can only advertise a
        // strictly worse stratum than its source, so peer loops cannot sustain sync.
        foreach (var device in devices)
            if (Config(device).NtpMasterStratum is > 0 and < 16)
                clocks[Key(device)] = new("local reference", Config(device).NtpMasterStratum, now, 0, state.Clocks.GetValueOrDefault(Key(device)));

        for (int stratum = 1; stratum < 15; stratum++)
        foreach (var (client, server, address) in candidates)
        {
            if (!clocks.TryGetValue(Key(server), out var upstream) || upstream.Stratum != stratum) continue;
            var key = Key(client);
            if (clocks.TryGetValue(key, out var existing) && existing.Stratum <= stratum + 1) continue;
            var old = state.Ntp.GetValueOrDefault(key);
            double offset = old?.Address == address ? old.Offset * 0.25 : 8;
            clocks[key] = new(address, stratum + 1, now, offset, upstream.ReferenceOffset + TimeSpan.FromMilliseconds(upstream.Offset));
        }

        // Retain the last estimate briefly after replies stop. Holdover samples
        // never act as fresh references for other clients.
        foreach (var client in clients)
        {
            var key = Key(client);
            if (!clocks.ContainsKey(key) && state.Ntp.TryGetValue(key, out var old) &&
                Config(client).NtpServers.Contains(old.Address) && now - old.LastReply < 3)
                clocks.Add(key, old);
        }
        var reachable = candidates.Select(c => (Key(c.Client), c.Address)).ToHashSet();
        var synchronized = new List<(TopologyDevice Device, string Address)>();
        foreach (var client in devices.Where(d => Config(d).NtpLogging))
        {
            var key = Key(client);
            foreach (string address in Config(client).NtpServers.Order(StringComparer.Ordinal))
            {
                bool wasReachable = state.Reachable.Contains((key, address));
                bool isReachable = reachable.Contains((key, address));
                if (isReachable && !wasReachable)
                    Log(topology, state, client, $"%NTP-6-PEERREACH: Peer {address} is reachable");
                else if (!isReachable && wasReachable)
                    Log(topology, state, client, $"%NTP-4-PEERUNREACH: Peer {address} is unreachable");
            }
            var previous = state.Ntp.GetValueOrDefault(key);
            var current = clocks.GetValueOrDefault(key);
            if (current != null && current.LastReply == now && current.Address != "local reference" &&
                (previous?.Address != current.Address || !state.Reachable.Contains((key, current.Address))) &&
                reachable.Contains((key, current.Address)))
                synchronized.Add((client, current.Address));
            else if (current == null && previous != null)
                Log(topology, state, client, "%NTP-4-UNSYNC: NTP sync is lost");
        }
        state.Reachable = reachable;
        state.Ntp = clocks;
        return synchronized;
    }

    private static List<Link> TickPtp(NetworkTopologyData topology, Runtime state, TopologyDevice[] devices)
    {
        var byId = devices.Where(d => Config(d).PtpMode.Length != 0).ToDictionary(d => d.Id);
        var links = new List<Link>();
        foreach (var link in topology.Links)
        {
            if (!byId.TryGetValue(link.FromId, out var a) || !byId.TryGetValue(link.ToId, out var b) ||
                !Config(a).PtpPorts.Contains(link.FromInterface) || !Config(b).PtpPorts.Contains(link.ToInterface) ||
                !TopologyLinkRuntime.IsCableOperational(link, a, link.FromInterface, b, link.ToInterface)) continue;
            links.Add(new(a, link.FromInterface, b, link.ToInterface));
        }
        var operational = links;
        links = operational.Where(link => Config(link.A).PtpDomain == Config(link.B).PtpDomain).ToList();
        state.Links = links;
        var paths = new Dictionary<ClockKey, PtpPath>();
        foreach (var root in byId.Values.Where(d => Config(d).PtpMode == "grandmaster")
                     .OrderBy(d => Config(d).PtpPriority).ThenBy(d => d.Id, StringComparer.Ordinal))
        {
            if (!paths.TryAdd(Key(root), new(root, null, "", 0))) continue;
            var queue = new Queue<TopologyDevice>();
            queue.Enqueue(root);
            while (queue.TryDequeue(out var current))
            {
                var path = paths[Key(current)];
                foreach (var link in links)
                {
                    if (link.A != current && link.B != current) continue;
                    var peer = link.A == current ? link.B : link.A;
                    string port = link.A == current ? link.BPort : link.APort;
                    if (!paths.TryAdd(Key(peer), new(root, current, port, path.Hops + 1))) continue;
                    if (Config(peer).PtpMode == "boundary") queue.Enqueue(peer);
                }
            }
        }
        state.Ptp = paths;
        return operational;
    }

    private static void TracePtpMessages(NetworkTopologyData topology, Runtime state, List<Link> links)
    {
        foreach (var link in links)
        {
            if (!state.PtpDebug.Contains(Key(link.A)) && !state.PtpDebug.Contains(Key(link.B))) continue;
            TraceDirection(link.A, link.APort, link.B, link.BPort);
            TraceDirection(link.B, link.BPort, link.A, link.APort);
        }

        void TraceDirection(TopologyDevice source, string sourcePort, TopologyDevice target, string targetPort)
        {
            var parent = state.Ptp.GetValueOrDefault(Key(source));
            if (parent == null || parent.Parent != null &&
                (Config(source).PtpMode != "boundary" || parent.Port == sourcePort)) return;
            int domain = Config(source).PtpDomain;
            bool mismatch = domain != Config(target).PtpDomain;
            var downstream = state.Ptp.GetValueOrDefault(Key(target));
            bool selected = downstream?.Parent == source && downstream.Port == targetPort;
            if (!mismatch && !selected) return;

            Trace(source, sourcePort, $"Tx Announce domain {domain} grandmaster {parent.Grandmaster.Name} to {target.Name}");
            Trace(target, targetPort, mismatch
                ? $"Rx Announce from {source.Name} discarded: domain {domain} != local domain {Config(target).PtpDomain}"
                : $"Rx Announce domain {domain} grandmaster {parent.Grandmaster.Name} from {source.Name}");
            if (mismatch) return;
            Exchange("Sync", source, sourcePort, target, targetPort);
            Exchange("Follow_Up", source, sourcePort, target, targetPort);
            Exchange("Delay_Req", target, targetPort, source, sourcePort);
            Exchange("Delay_Resp", source, sourcePort, target, targetPort);

            void Exchange(string message, TopologyDevice sender, string outgoing, TopologyDevice receiver, string incoming)
            {
                Trace(sender, outgoing, $"Tx {message} domain {domain} to {receiver.Name}");
                Trace(receiver, incoming, $"Rx {message} domain {domain} from {sender.Name}");
            }
        }

        void Trace(TopologyDevice device, string port, string message)
        {
            if (state.PtpDebug.Contains(Key(device)))
                Log(topology, state, device, $"%PTP-7-MESSAGE: {port} {message} (modeled)", forward: false);
        }
    }

    internal static string Show(NetworkTopologyData? topology, TopologyDevice device, string[] command)
    {
        Runtime? state = null;
        if (topology != null) States.TryGetValue(topology, out state);
        var config = Config(device);
        var ntp = state?.Ntp.GetValueOrDefault(Key(device));
        var ptp = state?.Ptp.GetValueOrDefault(Key(device));
        if (command[1] == "clock")
        {
            var key = Key(device);
            TimeSpan offset = state?.Clocks.GetValueOrDefault(key, device.Cli.RetainedClockOffset.GetValueOrDefault())
                ?? device.Cli.RetainedClockOffset.GetValueOrDefault();
            var clock = (state?.BaseTime ?? DateTimeOffset.UtcNow) + offset;
            string source = ptp != null ? "PTP" : ntp != null ? "NTP" :
                (state?.Clocks.ContainsKey(key) == true || device.Cli.RetainedClockOffset.HasValue) ? "local clock" : "unsynchronized";
            return $"{clock:HH:mm:ss.fff} UTC {clock:yyyy-MM-dd} ({source}, simulated)";
        }
        if (command[1] == "ntp")
        {
            if (command[2] == "status")
                return ntp == null ? "Clock is unsynchronized, stratum 16" :
                    FormattableString.Invariant($"Clock is synchronized, stratum {ntp.Stratum}, reference is {ntp.Address}\nClock offset is {ntp.Offset:F3} ms (modeled)");
            return config.NtpServers.Count == 0 ? "No NTP servers configured." :
                string.Join("\n", config.NtpServers.Order(StringComparer.Ordinal).Select(server =>
                    server == ntp?.Address ? $"* {server}  selected" : $"  {server}  not selected"));
        }

        if (command[2] == "clock")
            return ptp == null ? $"PTP domain {config.PtpDomain}: unsynchronized" :
                $"PTP domain {config.PtpDomain}: {(ptp.Parent == null ? "grandmaster" : "synchronized")}\nGrandmaster: {ptp.Grandmaster.Name}\nOffset: {ptp.Hops * 100} ns, path delay: {ptp.Hops * 1000} ns (modeled)";
        return config.PtpPorts.Count == 0 ? "No PTP ports enabled." :
            string.Join("\n", config.PtpPorts.Order(StringComparer.Ordinal).Select(port =>
            {
                if (ptp != null && port.Equals(ptp.Port, StringComparison.OrdinalIgnoreCase)) return $"{port}  SLAVE";
                bool downstream = state?.Links.Any(link =>
                    link.A == device && link.APort.Equals(port, StringComparison.OrdinalIgnoreCase) && state.Ptp.GetValueOrDefault(Key(link.B)) is { } b && b.Parent == device && b.Port == link.BPort ||
                    link.B == device && link.BPort.Equals(port, StringComparison.OrdinalIgnoreCase) && state.Ptp.GetValueOrDefault(Key(link.A)) is { } a && a.Parent == device && a.Port == link.APort) == true;
                return $"{port}  {(downstream ? "MASTER" : "LISTENING")}";
            }));
    }
}

public sealed partial class TopologyCliEngine
{
    private IEnumerable<string[]> TimeSyncGrammar(int mode)
    {
        if (!TopologyRemoteAccess.Managed(_device) || IsNxos) yield break;
        if (mode is 0 or 1)
        {
            yield return new[] { "show", "clock" };
            yield return new[] { "show", "ntp", "status" };
            yield return new[] { "show", "ntp", "associations" };
            yield return new[] { "show", "ptp", "clock" };
            yield return new[] { "show", "ptp", "port" };
        }
        if (mode == 1)
        {
            yield return new[] { "clock", "set", "<time>", "<day-or-month>", "<month-or-day>", "<year>" };
            yield return new[] { "debug", "ptp", "messages" };
            yield return new[] { "undebug", "ptp", "messages" };
        }
        if (mode == 2)
        {
            yield return new[] { "ntp", "logging" };
            yield return new[] { "no", "ntp", "logging" };
            yield return new[] { "ntp", "master" };
            yield return new[] { "ntp", "master", "<stratum>" };
            yield return new[] { "no", "ntp", "master" };
            yield return new[] { "ntp", "server", "<ipv4>" };
            yield return new[] { "no", "ntp", "server", "<ipv4>" };
            yield return new[] { "ptp", "mode", "grandmaster" };
            yield return new[] { "ptp", "mode", "boundary" };
            yield return new[] { "ptp", "mode", "ordinary" };
            yield return new[] { "no", "ptp", "mode" };
            yield return new[] { "ptp", "domain", "<domain>" };
            yield return new[] { "no", "ptp", "domain" };
            yield return new[] { "ptp", "priority1", "<priority>" };
            yield return new[] { "no", "ptp", "priority1" };
        }
        if (mode == 3)
        {
            yield return new[] { "ptp", "enable" };
            yield return new[] { "no", "ptp", "enable" };
        }
    }

    private bool TryTimeSync(string[] tokens, out string response)
    {
        response = "";
        if (!TopologyRemoteAccess.Managed(_device) || IsNxos) return false;
        var args = tokens[0] == "do" ? tokens[1..] : tokens;
        if (args is ["show", "clock"] or ["show", "ntp", "status" or "associations"] or ["show", "ptp", "clock" or "port"])
        {
            response = TopologyTimeSync.Show(_topology, _device, args);
            return true;
        }

        if (tokens is ["debug" or "undebug", "ptp", "messages"])
        {
            bool enabled = tokens[0] == "debug";
            if (_topology == null) response = "% Topology unavailable.";
            else
            {
                TopologyTimeSync.SetPtpDebug(_topology, _device, enabled);
                response = $"PTP message debugging is {(enabled ? "on" : "off")}.";
            }
            return true;
        }

        if (tokens is ["clock", "set", ..])
        {
            string[] formats = { "H:mm:ss d MMMM yyyy", "H:mm:ss MMMM d yyyy", "H:mm:ss d MMM yyyy", "H:mm:ss MMM d yyyy" };
            if (!DateTimeOffset.TryParseExact(string.Join(" ", tokens.Skip(2)), formats, CultureInfo.InvariantCulture,
                    DateTimeStyles.AssumeUniversal, out var time) || time.Year is < 1970 or > 9998)
                response = "% Usage: clock set HH:mm:ss day month year (UTC).";
            else if (_topology == null)
                response = "% Topology unavailable.";
            else
            {
                TopologyTimeSync.SetClock(_topology, _device, time);
                ConfigurationChanged?.Invoke();
            }
            return true;
        }

        var settings = _state.RoutingFeatures.TimeSync;
        switch (tokens)
        {
            case ["ntp", "logging"]: settings.NtpLogging = true; break;
            case ["no", "ntp", "logging"]: settings.NtpLogging = false; break;
            case ["ntp", "master"]: settings.NtpMasterStratum = 8; break;
            case ["ntp", "master", var stratum]:
                if (!int.TryParse(stratum, out int s) || s is < 1 or > 15)
                { response = "% NTP stratum must be 1 through 15."; return true; }
                settings.NtpMasterStratum = s;
                break;
            case ["no", "ntp", "master"]: settings.NtpMasterStratum = 0; break;
            case ["ntp", "server", _]:
            case ["no", "ntp", "server", _]:
                string value = tokens[^1];
                if (!TopologyIpv4Canonical.TryNormalize(value, out string canonical) || canonical == "0.0.0.0")
                { response = "% Enter an IPv4 NTP server address."; return true; }
                if (tokens[0] == "no") settings.NtpServers.Remove(canonical);
                else settings.NtpServers.Add(canonical);
                break;
            case ["ptp", "mode", var mode]: settings.PtpMode = mode; break;
            case ["no", "ptp", "mode"]: settings.PtpMode = ""; break;
            case ["ptp", "domain", var domain]:
                if (!int.TryParse(domain, out int d) || d is < 0 or > 127)
                { response = "% PTP domain must be 0 through 127."; return true; }
                if (settings.PtpDomain != d) TopologyTimeSync.InvalidatePtpDomain(_topology, _device);
                settings.PtpDomain = d;
                settings.PtpDomainExplicit = true;
                break;
            case ["no", "ptp", "domain"]:
                if (settings.PtpDomain != 0) TopologyTimeSync.InvalidatePtpDomain(_topology, _device);
                settings.PtpDomain = 0;
                settings.PtpDomainExplicit = false;
                break;
            case ["ptp", "priority1", var priority]:
                if (!int.TryParse(priority, out int p) || p is < 0 or > 255)
                { response = "% PTP priority must be 0 through 255."; return true; }
                settings.PtpPriority = p;
                break;
            case ["no", "ptp", "priority1"]: settings.PtpPriority = 128; break;
            case ["ptp", "enable"]:
            case ["no", "ptp", "enable"]:
                if (!_device.Interfaces.Contains(_iface, StringComparer.OrdinalIgnoreCase) || !TopologyDiscovery.Ethernet(_iface))
                { response = "% PTP requires a physical Ethernet port."; return true; }
                if (tokens[0] == "no") settings.PtpPorts.Remove(_iface);
                else settings.PtpPorts.Add(_iface);
                break;
            default: return false;
        }
        ConfigurationChanged?.Invoke();
        return true;
    }
}
