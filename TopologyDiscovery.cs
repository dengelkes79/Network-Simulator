using System;
using System.Collections.Generic;
using System.Linq;
using System.Runtime.CompilerServices;
using System.Text;

namespace CertExamStudio_V2._0;

public sealed class TopologyDiscoverySettings
{
    public bool CdpEnabled { get; set; } = true;
    public bool CdpVersion2 { get; set; } = true;
    public int CdpTimer { get; set; } = 60;
    public int CdpHoldtime { get; set; } = 180;
    public bool LldpEnabled { get; set; }
    public int LldpTimer { get; set; } = 30;
    public int LldpHoldtime { get; set; } = 120;
    public int LldpReinit { get; set; } = 2;

    internal bool Configured => !CdpEnabled || !CdpVersion2 || CdpTimer != 60 || CdpHoldtime != 180 ||
        LldpEnabled || LldpTimer != 30 || LldpHoldtime != 120 || LldpReinit != 2;

    internal void AppendConfig(StringBuilder output, bool nxos)
    {
        if (!CdpEnabled) output.Append("\nno cdp run");
        if (!CdpVersion2) output.Append("\nno cdp advertise-v2");
        if (CdpTimer != 60) output.Append("\ncdp timer ").Append(CdpTimer);
        if (CdpHoldtime != 180) output.Append("\ncdp holdtime ").Append(CdpHoldtime);
        if (LldpEnabled) output.Append(nxos ? "\nfeature lldp" : "\nlldp run");
        if (LldpTimer != 30) output.Append("\nlldp timer ").Append(LldpTimer);
        if (LldpHoldtime != 120) output.Append("\nlldp holdtime ").Append(LldpHoldtime);
        if (LldpReinit != 2) output.Append("\nlldp reinit ").Append(LldpReinit);
    }
}

public sealed record TopologyLldpMedPolicy(int Vlan, int Priority, int Dscp)
{
    internal string Describe(string application) =>
        $"{application}, tagged VLAN {Vlan}, priority {Priority}, DSCP {Dscp}";
}

internal static class TopologyDiscovery
{
    private record LinkDirection(TopologyDevice Sender, string Out, TopologyDevice Receiver, string In, bool Lldp);
    private record Advertisement(string Name, string Platform, string Capabilities, string Chassis, string Address,
        string Description, int Version, double Expires, bool MedEndpoint, string Med, int? NativeVlan);
    private sealed class DeviceLog(int generation)
    {
        internal int Generation { get; } = generation;
        internal bool Packets, Events;
        internal readonly Queue<(long Id, string Text)> Messages = new();
    }

    private sealed class State
    {
        internal double Now;
        internal long LogSequence;
        internal readonly Dictionary<TopologyDevice, DeviceLog> Logs = new();
        internal readonly Dictionary<LinkDirection, double> ReinitUntil = new();
        internal readonly Dictionary<LinkDirection, (int Local, int Remote)> Mismatches = new();
        internal readonly Dictionary<LinkDirection, (double Time, string Med)> LastSent = new();
        internal readonly Dictionary<LinkDirection, Advertisement> Neighbors = new();
        internal readonly Dictionary<(TopologyDevice Device, bool Lldp), (long Sent, long Received)> Counters = new();
    }

    private static readonly ConditionalWeakTable<NetworkTopologyData, State> States = new();
    private static DeviceLog LogFor(State state, TopologyDevice device)
    {
        if (!state.Logs.TryGetValue(device, out var log) || log.Generation != device.PowerGeneration)
            state.Logs[device] = log = new(device.PowerGeneration);
        return log;
    }

    internal static void SetDebug(NetworkTopologyData topology, TopologyDevice device, string action, bool enabled)
    {
        var log = LogFor(States.GetOrCreateValue(topology), device);
        if (action is "packets" or "all") log.Packets = enabled;
        if (action is "events" or "all") log.Events = enabled;
    }

    internal static long LogCursor(NetworkTopologyData topology) =>
        States.TryGetValue(topology, out var state) ? state.LogSequence : 0;

    internal static IEnumerable<string> History(NetworkTopologyData topology, TopologyDevice device, long after = 0)
    {
        if (!States.TryGetValue(topology, out var state) || !state.Logs.TryGetValue(device, out var log) ||
            log.Generation != device.PowerGeneration) return Array.Empty<string>();
        return log.Messages.Where(message => message.Id > after).Select(message => message.Text).ToArray();
    }

    private static void Log(State state, TopologyDevice device, string message, string? debug = null)
    {
        if (debug != null && (!state.Logs.TryGetValue(device, out var existing) ||
            existing.Generation != device.PowerGeneration || !(debug == "packets" ? existing.Packets : existing.Events))) return;
        var log = LogFor(state, device);
        string stamp = DateTime.Now.ToString("MMM d HH:mm:ss.fff", System.Globalization.CultureInfo.InvariantCulture);
        log.Messages.Enqueue((++state.LogSequence, $"*{stamp}: {message}"));
        if (log.Messages.Count > 200) log.Messages.Dequeue();
    }

    private static int? NativeVlan(TopologyDevice device, string port) =>
        device.Cli.Running.GetValueOrDefault(port) is { Trunk: true } config ? config.TrunkNativeVlan : null;

    internal static bool Supports(TopologyDevice device) => device.Kind is "Router" or "Switch" or "Layer3Switch";
    internal static bool Ethernet(string port) => port.Contains("Ethernet", StringComparison.OrdinalIgnoreCase) &&
        !TopologyVlans.Subinterface(port);

    private static bool Enabled(TopologyDevice device, bool lldp) => Supports(device) &&
        (lldp ? device.Cli.RoutingFeatures.Discovery.LldpEnabled : device.Cli.RoutingFeatures.Discovery.CdpEnabled);

    private static bool Allows(TopologyDevice device, string port, bool lldp, bool transmit)
    {
        var config = device.Cli.Running.GetValueOrDefault(port);
        return Enabled(device, lldp) && (lldp
            ? (transmit ? config?.LldpTransmit : config?.LldpReceive) != false
            : config?.CdpEnabled != false);
    }

    internal static void AppendMedConfig(StringBuilder output, TopologyCliInterface config)
    {
        if (config.LldpMedEndpoint) output.Append("\n lldp med endpoint");
        foreach (var (application, policy) in config.LldpMedPolicies.OrderBy(pair => pair.Key, StringComparer.Ordinal))
            output.Append($"\n lldp med network-policy {application} vlan {policy.Vlan} priority {policy.Priority} dscp {policy.Dscp}");
    }

    internal static void Tick(NetworkTopologyData topology, double now)
    {
        var state = States.GetOrCreateValue(topology);
        state.Now = now;
        var byId = topology.Devices.ToDictionary(device => device.Id);
        var active = new HashSet<LinkDirection>();
        foreach (var link in topology.Links)
        {
            if (!Ethernet(link.FromInterface) || !Ethernet(link.ToInterface) ||
                !byId.TryGetValue(link.FromId, out var a) || !byId.TryGetValue(link.ToId, out var b) ||
                !TopologyDevicePower.Ready(a) || !TopologyDevicePower.Ready(b) ||
                !TopologyLinkRuntime.IsUp(a, link.FromInterface, b, link.ToInterface)) continue;
            SendBoth(a, link.FromInterface, b, link.ToInterface, false);
            SendBoth(a, link.FromInterface, b, link.ToInterface, true);
        }

        foreach (var (key, until) in state.ReinitUntil.ToArray())
            if (until <= now || !byId.ContainsKey(key.Sender.Id) || !byId.ContainsKey(key.Receiver.Id))
                state.ReinitUntil.Remove(key);
        foreach (var key in state.LastSent.Keys.Where(key => !active.Contains(key) ||
            !Allows(key.Sender, key.Out, key.Lldp, true)).ToArray())
        {
            state.LastSent.Remove(key);
            if (key.Lldp)
                state.ReinitUntil[key] = now + key.Sender.Cli.RoutingFeatures.Discovery.LldpReinit;
        }
        foreach (var (key, entry) in state.Neighbors.ToArray())
            if (entry.Expires <= now || !active.Contains(key) || !Allows(key.Receiver, key.In, key.Lldp, false))
            {
                state.Neighbors.Remove(key);
                state.Mismatches.Remove(key);
                if (!key.Lldp)
                {
                    string reason = !active.Contains(key) ? "link down" : entry.Expires <= now ? "holdtime expired" : "receive disabled";
                    Log(state, key.Receiver, $"CDP event: removed {entry.Name} on {key.In} ({reason})", "events");
                }
            }
        foreach (var device in state.Logs.Keys.Where(device => !byId.ContainsKey(device.Id) ||
            !TopologyDevicePower.Ready(device)).ToArray()) state.Logs.Remove(device);
        foreach (var key in state.Counters.Keys.Where(key => !byId.ContainsKey(key.Device.Id) ||
            !TopologyDevicePower.Ready(key.Device)).ToArray()) state.Counters.Remove(key);

        void SendBoth(TopologyDevice left, string leftPort, TopologyDevice right, string rightPort, bool lldp)
        {
            Send(new(left, leftPort, right, rightPort, lldp));
            Send(new(right, rightPort, left, leftPort, lldp));
        }

        void Send(LinkDirection key)
        {
            if (!Supports(key.Sender) || !active.Add(key) || !Allows(key.Sender, key.Out, key.Lldp, true)) return;
            if (key.Lldp && state.ReinitUntil.TryGetValue(key, out double until) && now < until) return;
            var global = key.Sender.Cli.RoutingFeatures.Discovery;
            int interval = key.Lldp ? global.LldpTimer : global.CdpTimer;
            var port = key.Sender.Cli.Running.GetValueOrDefault(key.Out);
            bool medEndpoint = key.Lldp && port?.LldpMedEndpoint == true;
            string med = "";
            if (medEndpoint)
                med = "LLDP-MED capabilities: Endpoint Class III";
            else if (key.Lldp && Allows(key.Sender, key.Out, lldp: true, transmit: false) &&
                state.Neighbors.TryGetValue(new(key.Receiver, key.In, key.Sender, key.Out, true), out var neighbor) &&
                neighbor.MedEndpoint && neighbor.Expires > now)
            {
                med = "LLDP-MED capabilities: Network Connectivity";
                if (port != null)
                    foreach (var (application, policy) in port.LldpMedPolicies.OrderBy(pair => pair.Key, StringComparer.Ordinal))
                        med += "\nLLDP-MED network policy: " + policy.Describe(application);
            }

            if (state.LastSent.TryGetValue(key, out var last) && now - last.Time < interval && last.Med == med) return;
            state.LastSent[key] = (now, med);
            int hold = key.Lldp ? global.LldpHoldtime : global.CdpHoldtime;
            int version = global.CdpVersion2 ? 2 : 1;
            string protocol = key.Lldp ? "LLDP" : "CDP";
            int? advertisedNative = !key.Lldp && version == 2 ? NativeVlan(key.Sender, key.Out) : null;
            if (!key.Lldp) Log(state, key.Sender, $"CDP packet: sent version {version} on {key.Out}", "packets");
            string frame = key.Lldp ? "EtherType 0x88CC to 01:80:C2:00:00:0E" :
                $"version {version}, SNAP PID 0x2000 to 01:00:0C:CC:CC:CC";
            SimulatedSpanJournal.Observe(topology, key.Sender, key.Out, key.Receiver, key.In, protocol, "", "",
                $"{protocol} advertisement ({frame}, TTL {hold}s, device {key.Sender.DisplayHostname}, port {key.Out})" + (med.Length == 0 ? "" : "; " + med.Replace("\n", "; ")) +
                (advertisedNative.HasValue ? $"; native VLAN {advertisedNative}" : ""));
            var sentKey = (key.Sender, key.Lldp);
            var sent = state.Counters.GetValueOrDefault(sentKey);
            state.Counters[sentKey] = (sent.Sent + 1, sent.Received);
            if (!Allows(key.Receiver, key.In, key.Lldp, false)) return;
            if (!key.Lldp)
            {
                Log(state, key.Receiver, $"CDP packet: received from {key.Sender.DisplayHostname} on {key.In}", "packets");
                if (!state.Neighbors.ContainsKey(key))
                    Log(state, key.Receiver, $"CDP event: learned {key.Sender.DisplayHostname} on {key.In}", "events");
                if (advertisedNative is int remote && NativeVlan(key.Receiver, key.In) is int local && local != remote)
                {
                    if (!state.Mismatches.TryGetValue(key, out var previous) || previous != (local, remote))
                    {
                        state.Mismatches[key] = (local, remote);
                        string message = $"%CDP-4-NATIVE_VLAN_MISMATCH: Native VLAN mismatch on {key.In} ({local}), with {key.Sender.DisplayHostname} {key.Out} ({remote}).";
                        Log(state, key.Receiver, message);
                        TopologySyslog.Emit(topology, key.Receiver, message);
                    }
                }
                else state.Mismatches.Remove(key);
            }
            var receivedKey = (key.Receiver, key.Lldp);
            var received = state.Counters.GetValueOrDefault(receivedKey);
            state.Counters[receivedKey] = (received.Sent, received.Received + 1);
            string address = port == null ? "" : TopologyStaticRouting.ParseIp(port.Address, out _) ?
                port.Address : port.Ipv6Address.Split('/')[0];
            string capability = key.Sender.Kind switch { "Router" => "R", "Layer3Switch" => key.Lldp ? "B R" : "S R", _ => key.Lldp ? "B" : "S" };
            string platform = string.IsNullOrWhiteSpace(key.Sender.ComponentModel) ? key.Sender.Kind : key.Sender.ComponentModel;
            state.Neighbors[key] = new(key.Sender.DisplayHostname, platform, capability,
                key.Sender.BaseMacAddress, address, port?.Description ?? "", version, now + hold, medEndpoint, med, advertisedNative);
        }
    }

    internal static void Clear(NetworkTopologyData? topology, TopologyDevice device, bool lldp, bool counters)
    {
        if (topology == null || !States.TryGetValue(topology, out var state)) return;
        if (counters) state.Counters.Remove((device, lldp));
        else foreach (var key in state.Neighbors.Keys.Where(k => k.Receiver == device && k.Lldp == lldp).ToArray())
            state.Neighbors.Remove(key);
    }

    internal static string Show(NetworkTopologyData? topology, TopologyDevice device, bool lldp, string[] args)
    {
        string protocol = lldp ? "LLDP" : "CDP";
        var config = device.Cli.RoutingFeatures.Discovery;
        string action = args.FirstOrDefault()?.ToLowerInvariant() ?? "";
        if (action.Length == 0)
            return $"{protocol} is {(Enabled(device, lldp) ? "enabled" : "disabled")}\n" +
                $"Advertisements every {(lldp ? config.LldpTimer : config.CdpTimer)} seconds\n" +
                $"Hold time: {(lldp ? config.LldpHoldtime : config.CdpHoldtime)} seconds" +
                (lldp ? $"\nReinitialization delay: {config.LldpReinit} seconds" : $"\nCDPv2 advertisements: {(config.CdpVersion2 ? "enabled" : "disabled")}");
        var state = topology == null ? new State() : States.GetOrCreateValue(topology);
        if (action == "traffic" && args.Length == 1)
        {
            var counts = state.Counters.GetValueOrDefault((device, lldp));
            return $"{protocol} advertisements sent: {counts.Sent}\n{protocol} advertisements received: {counts.Received}";
        }

        if (action == "interface" && args.Length <= 2)
        {
            var interfaces = device.Interfaces.Where(Ethernet).Where(port => args.Length == 1 ||
                TopologyCliEngine.InterfaceNameMatches(port, args[1])).ToArray();
            if (interfaces.Length == 0) return "No matching Ethernet interfaces.";
            return string.Join("\n", interfaces.Select(port =>
                $"{port}: Tx {(Allows(device, port, lldp, true) ? "enabled" : "disabled")}, " +
                $"Rx {(Allows(device, port, lldp, false) ? "enabled" : "disabled")}"));
        }

        bool entryLookup = action == "entry" && args.Length == 2;
        bool detail = entryLookup || args.LastOrDefault()?.Equals("detail", StringComparison.OrdinalIgnoreCase) == true;
        string? portFilter = !entryLookup && args.Length > (detail ? 2 : 1) ? args[1] : null;
        if (!entryLookup && (action != "neighbors" || args.Length > (detail ? 3 : 2)))
            return $"% Use show {protocol.ToLowerInvariant()} [entry <name | *> | neighbors [interface] [detail] | interface [interface] | traffic].";
        var rows = state.Neighbors.Where(row => row.Key.Receiver == device && row.Key.Lldp == lldp &&
                Allows(device, row.Key.In, lldp, false) &&
                (!entryLookup || args[1] == "*" || row.Value.Name.Equals(args[1], StringComparison.OrdinalIgnoreCase)) && (portFilter == null ||
                    TopologyCliEngine.InterfaceNameMatches(row.Key.In, portFilter)))
            .OrderBy(row => row.Key.In).ThenBy(row => row.Value.Name).ToArray();
        if (rows.Length == 0) return $"No {protocol} neighbors.";
        int Hold(Advertisement entry) => (int)Math.Ceiling(entry.Expires - state.Now);
        if (detail) return string.Join("\n\n", rows.Select(row =>
            $"{(lldp ? "System Name" : "Device ID")}: {row.Value.Name}\n" +
            $"Local Interface: {row.Key.In}\nPort ID: {row.Key.Out}\nHoldtime: {Hold(row.Value)} sec\n" +
            $"Platform: {row.Value.Platform}\nCapabilities: {row.Value.Capabilities}\n" +
            (lldp ? $"Chassis ID: {row.Value.Chassis}\n" : $"Advertisement version: {row.Value.Version}\n") +
            (row.Value.NativeVlan is int native ? $"Native VLAN: {native}\n" : "") +
            (row.Value.Description.Length > 0 ? $"Port Description: {row.Value.Description}\n" : "") +
            $"Management Address: {(row.Value.Address.Length > 0 ? row.Value.Address : "unadvertised")}" +
            (row.Value.Med.Length > 0 ? "\n" + row.Value.Med : "")));

        return "Device ID               Local Interface        Holdtime  Capability  Port ID\n" +
            string.Join("\n", rows.Select(row =>
                $"{row.Value.Name,-23} {row.Key.In,-22} {Hold(row.Value),8}  {row.Value.Capabilities,-10}  {row.Key.Out}")) +
            $"\nTotal entries displayed: {rows.Length}";
    }
}

public sealed partial class TopologyCliEngine
{
    private IEnumerable<string[]> DiscoveryGrammar(int mode)
    {
        if (!TopologyDiscovery.Supports(_device)) yield break;
        if (mode == 1)
        {
            yield return new[] { "debug", "cdp", "packets" };
            yield return new[] { "debug", "cdp", "events" };
            yield return new[] { "undebug", "cdp", "packets" };
            yield return new[] { "undebug", "cdp", "events" };
            yield return new[] { "undebug", "all" };
        }
        if (mode == 2 && !IsNxos)
        {
            yield return new[] { "lldp", "reinit", "<seconds>" };
            yield return new[] { "no", "lldp", "reinit" };
        }
        if (mode == 3 && TopologyDiscovery.Ethernet(_iface))
        {
            yield return new[] { "lldp", "med", "endpoint" };
            yield return new[] { "no", "lldp", "med", "endpoint" };
            foreach (string application in new[] { "voice", "voice-signaling" })
            {
                yield return new[] { "lldp", "med", "network-policy", application, "vlan", "<vlan>",
                    "priority", "<priority>", "dscp", "<dscp>" };
                yield return new[] { "no", "lldp", "med", "network-policy", application };
            }
        }
        foreach (string protocol in new[] { "cdp", "lldp" })
        {
            if (mode is 0 or 1)
            {
                yield return new[] { "show", protocol };
                yield return new[] { "show", protocol, "neighbors" };
                yield return new[] { "show", protocol, "neighbors", "detail" };
                yield return new[] { "show", protocol, "neighbors", "<interface>" };
                yield return new[] { "show", protocol, "neighbors", "<interface>", "detail" };
                yield return new[] { "show", protocol, "interface" };
                yield return new[] { "show", protocol, "interface", "<interface>" };
                yield return new[] { "show", protocol, "traffic" };
                yield return new[] { "show", protocol, "entry", "<name>" };
                if (mode == 1)
                {
                    yield return new[] { "clear", protocol, "table" };
                    yield return new[] { "clear", protocol, "counters" };
                }
            }
            if (mode == 2)
            {
                yield return new[] { protocol, "run" };
                yield return new[] { "no", protocol, "run" };
                foreach (string option in new[] { "timer", "holdtime" })
                {
                    yield return new[] { protocol, option, "<seconds>" };
                    yield return new[] { "no", protocol, option };
                }
                if (protocol == "cdp")
                {
                    yield return new[] { protocol, "advertise-v2" };
                    yield return new[] { "no", protocol, "advertise-v2" };
                }
            }
            if (mode == 3)
                foreach (string option in protocol == "cdp" ? new[] { "enable" } : new[] { "transmit", "receive" })
                {
                    yield return new[] { protocol, option };
                    yield return new[] { "no", protocol, option };
                }
        }
    }

    private bool TryDiscoveryCommand(string input, out string response)
    {
        response = "";
        if (!TopologyDiscovery.Supports(_device) || input.EndsWith('?')) return false;
        string[] words = Words(input);
        int mode = _mode;
        if (words.FirstOrDefault() == "do" && mode >= 2)
        {
            mode = 1;
            words = words[1..];
        }
        string[] lower = words.Select(word => word.ToLowerInvariant()).ToArray();
        if (lower.Length < 2 && lower.FirstOrDefault() is not ("cdp" or "lldp")) return false;
        if (mode == 1 && (lower is ["undebug", "all"] ||
            lower is ["debug" or "undebug", "cdp", "packets" or "events"]))
        {
            bool enabled = lower[0] == "debug";
            if (_topology != null) TopologyDiscovery.SetDebug(_topology, _device, lower[^1], enabled);
            bool clearedPtp = lower.Length == 2 && _topology != null && TopologyTimeSync.SetPtpDebug(_topology, _device, false);
            response = lower.Length == 2 ? (clearedPtp ? "CDP and PTP debugging are off." : "CDP debugging is off.") :
                $"CDP {lower[^1]} debugging is {(enabled ? "on" : "off")}.";
            return true;
        }
        bool remove = lower[0] == "no";
        int index = lower[0] is "no" or "show" or "clear" ? 1 : 0;
        bool nxosFeature = IsNxos && lower.Skip(remove ? 1 : 0).SequenceEqual(new[] { "feature", "lldp" });
        if (!nxosFeature && (index >= lower.Length || lower[index] is not ("cdp" or "lldp"))) return false;
        bool lldp = nxosFeature || lower[index] == "lldp";
        var args = words[(index + 1)..];
        string protocol = lldp ? "LLDP" : "CDP";
        string action = nxosFeature ? "run" : args.FirstOrDefault()?.ToLowerInvariant() ?? "";
        if (lower[0] == "show" && mode is 0 or 1)
        {
            response = TopologyDiscovery.Show(_topology, _device, lldp, args);
            return true;
        }
        if (lower[0] == "clear" && mode == 1 && lower.Length == 3 && action is "table" or "counters")
        {
            TopologyDiscovery.Clear(_topology, _device, lldp, action == "counters");
            return true;
        }

        if (lower[0] is "show" or "clear")
        {
            response = $"% Invalid {protocol} EXEC command in this mode.";
            return true;
        }
        var global = _state.RoutingFeatures.Discovery;
        if (mode == 2 &&
            (nxosFeature || (args.Length == 1 && action is "run" or "advertise-v2" && (action == "run" || !lldp))))
        {
            if (action == "advertise-v2") global.CdpVersion2 = !remove;
            else if (lldp) global.LldpEnabled = !remove;
            else global.CdpEnabled = !remove;
        }
        else if (mode == 2 && lldp && !IsNxos && action == "reinit")
        {
            if (remove && args.Length == 1) global.LldpReinit = 2;
            else if (!remove && args.Length == 2 && int.TryParse(args[1], out int delay) && delay is >= 2 and <= 5)
                global.LldpReinit = delay;
            else { response = "% LLDP reinit requires 2–5 seconds."; return true; }
        }
        else if (mode == 2 && action is "timer" or "holdtime")
        {
            int minimum = action == "timer" ? 5 : lldp ? 0 : 10;
            int maximum = action == "timer" && lldp ? 65534 : 255;
            int seconds = action == "timer" ? lldp ? 30 : 60 : lldp ? 120 : 180;
            if (!(remove && args.Length == 1) &&
                (args.Length != 2 || !int.TryParse(args[1], out seconds) || seconds < minimum || seconds > maximum))
            {
                response = $"% {protocol} {action} requires {minimum}–{maximum} seconds.";
                return true;
            }
            if (action == "timer") { if (lldp) global.LldpTimer = seconds; else global.CdpTimer = seconds; }
            else if (lldp) global.LldpHoldtime = seconds;
            else global.CdpHoldtime = seconds;
        }
        else if (mode == 3 && lldp && action == "med" && TopologyDiscovery.Ethernet(_iface) &&
            _state.Running.TryGetValue(_iface, out var medPort))
        {
            response = ConfigureMed(medPort, lower[(index + 1)..], remove);
            if (response.Length != 0) return true;
        }
        else if (mode == 3 && args.Length == 1 && TopologyDiscovery.Ethernet(_iface) &&
            _state.Running.TryGetValue(_iface, out var port) && (lldp ? action is "transmit" or "receive" : action == "enable"))
        {
            if (!lldp) port.CdpEnabled = !remove;
            else if (action == "transmit") port.LldpTransmit = !remove;
            else port.LldpReceive = !remove;
        }
        else
        {
            response = $"% Invalid {protocol} command in this mode.";
            return true;
        }

        ConfigurationChanged?.Invoke();
        return true;
    }

    private static string ConfigureMed(TopologyCliInterface port, string[] args, bool remove)
    {
        if (args is ["med", "endpoint"])
        {
            if (!remove && port.LldpMedPolicies.Count != 0)
                return "% Remove LLDP-MED network policies before enabling endpoint mode.";
            port.LldpMedEndpoint = !remove;
            return "";
        }

        if (args.Length < 3 || args[1] != "network-policy" || args[2] is not ("voice" or "voice-signaling"))
            return "% Use lldp med endpoint or lldp med network-policy {voice | voice-signaling} vlan <id> priority <value> dscp <value>.";
        string application = args[2];
        if (remove && args.Length == 3)
        {
            port.LldpMedPolicies.Remove(application);
            return "";
        }
        if (remove || args.Length != 9 || args[3] != "vlan" || args[5] != "priority" || args[7] != "dscp" ||
            !int.TryParse(args[4], out int vlan) || vlan is < 1 or > 4094 ||
            !int.TryParse(args[6], out int priority) || priority is < 0 or > 7 ||
            !int.TryParse(args[8], out int dscp) || dscp is < 0 or > 63)
            return "% LLDP-MED requires VLAN 1–4094, priority 0–7, and DSCP 0–63.";
        if (port.LldpMedEndpoint) return "% LLDP-MED endpoints cannot advertise network policies.";
        port.LldpMedPolicies[application] = new(vlan, priority, dscp);
        return "";
    }

}
