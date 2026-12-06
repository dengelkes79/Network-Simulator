using System;
using System.Collections.Generic;
using System.Linq;
using System.Runtime.CompilerServices;
using System.Text;
using System.Text.Json.Serialization;

namespace CertExamStudio_V2._0;

public sealed class TopologySecurePort
{
    public bool Enabled { get; set; }
    public int Maximum { get; set; } = 1;
    public string Violation { get; set; } = "shutdown";
    public HashSet<ulong> Configured { get; set; } = new();
    public bool Sticky { get; set; }
    public HashSet<ulong> StickyAddresses { get; set; } = new();
    internal int PersistentCount => Configured.Count + StickyAddresses.Count;
    [JsonIgnore] internal HashSet<ulong> Learned { get; } = new();
    [JsonIgnore] internal ulong LastSource { get; set; }
    [JsonIgnore] internal int LastVlan { get; set; }
    [JsonIgnore] internal int Violations { get; set; }
    [JsonIgnore] internal bool Disabled { get; set; }
}

internal static class TopologySwitchSecurity
{
    private sealed class ViolationLog
    {
        internal long Sequence;
        internal readonly Queue<(long Sequence, string Message)> Messages = new();
    }

    private static readonly ConditionalWeakTable<TopologyDevice, ViolationLog> Logs = new();
    [ThreadStatic] private static bool _sendingSyslog;

    internal static string[] Syslog(TopologyDevice device, long after, out long cursor)
    {
        cursor = after;
        if (!Logs.TryGetValue(device, out var log)) return Array.Empty<string>();
        lock (log)
        {
            cursor = log.Sequence;
            return log.Messages.Where(entry => entry.Sequence > after).Select(entry => entry.Message).ToArray();
        }
    }

    private static void RecordViolation(NetworkTopologyData topology, TopologyDevice device, string body)
    {
        var log = Logs.GetOrCreateValue(device);
        string stamp = DateTime.Now.ToString("MMM d HH:mm:ss.fff", System.Globalization.CultureInfo.InvariantCulture);
        lock (log)
        {
            log.Messages.Enqueue((++log.Sequence, $"*{stamp}: {body}"));
            if (log.Messages.Count > 200) log.Messages.Dequeue();
        }

        // A syslog datagram can itself cross another secured port.
        if (_sendingSyslog) return;
        _sendingSyslog = true;
        try { TopologySyslog.Emit(topology, device, body); }
        finally { _sendingSyslog = false; }
    }

    internal static bool SourceAllowed(NetworkTopologyData topology, TopologyDevice device, string port, ulong source, int vlan, bool count)
    {
        if (!device.Cli.RoutingFeatures.SwitchAcl.SecurePorts.TryGetValue(port, out var security) || !security.Enabled)
            return true;
        bool shutdown;
        lock (security)
        {
            if (security.Disabled) return false;
            if (security.Configured.Contains(source) || security.StickyAddresses.Contains(source) || security.Learned.Contains(source)) return true;
            if (security.PersistentCount + security.Learned.Count < security.Maximum)
            {
                if (count) (security.Sticky ? security.StickyAddresses : security.Learned).Add(source);
                return true;
            }
            if (!count || security.Violation == "protect") return false;
            security.LastSource = source;
            security.LastVlan = vlan;
            security.Violations++;
            shutdown = security.Disabled = security.Violation == "shutdown";
        }

        if (shutdown)
        {
            string shortPort = ShortPort(port);
            RecordViolation(topology, device,
                $"%PM-4-ERR_DISABLE: psecure-violation error detected on {shortPort}, putting {shortPort} in err-disable state");
        }
        RecordViolation(topology, device,
            $"%PORT_SECURITY-2-PSECURE_VIOLATION: Security violation occurred, caused by MAC address {TopologyMacRule.Mac(source)} on port {port}.");
        if (shutdown)
        {
            RecordViolation(topology, device, $"%LINEPROTO-5-UPDOWN: Line protocol on Interface {port}, changed state to down");
            RecordViolation(topology, device, $"%LINK-3-UPDOWN: Interface {port}, changed state to down");
        }
        return false;
    }

    internal static string ShortPort(string port) => port
        .Replace("GigabitEthernet", "Gi", StringComparison.OrdinalIgnoreCase)
        .Replace("FastEthernet", "Fa", StringComparison.OrdinalIgnoreCase)
        .Replace("Ethernet", "Eth", StringComparison.OrdinalIgnoreCase);

    internal static void Reset(TopologyDevice device, string port)
    {
        if (!device.Cli.RoutingFeatures.SwitchAcl.SecurePorts.TryGetValue(port, out var security)) return;
        lock (security)
        {
            security.Disabled = false;
            security.Learned.Clear();
        }
    }

    internal static bool DhcpReply(NetworkTopologyData topology, TopologyDevice server, string serverPort,
        TopologyDevice client, string clientPort)
    {
        if (!topology.Devices.Any(device => device.Cli.RoutingFeatures.SwitchAcl.SnoopingEnabled)) return true;
        var path = TopologyVlans.Path(topology, server, serverPort, client, clientPort);
        if (path == null) return false;
        for (int index = 0; index < path.Count; index++)
        {
            var edge = path[index];
            var settings = edge.To.Cli.RoutingFeatures.SwitchAcl;
            if (!settings.SnoopingEnabled || !settings.SnoopingVlans.Contains(edge.Vlan) ||
                settings.DhcpTrusted.Contains(edge.ToPort)) continue;
            TopologyVlans.Observe(topology, path.Take(index + 1).ToList(), "DHCP", "", "",
                $"DHCP snooping dropped server reply at {edge.To.DisplayHostname}/{edge.ToPort}");
            return false;
        }
        return true;
    }

    internal static bool HasSnoopingBinding(NetworkTopologyData topology, TopologyVlans.Edge edge,
        TopologyDevice source, string sourcePort, string? address) =>
        source.Cli.HostDhcpLeases.TryGetValue(sourcePort, out var lease) && !lease.Released &&
                lease.Address.Length > 0 && lease.Address == address &&
                (!lease.ExpiresUtc.HasValue || lease.ExpiresUtc > DateTime.UtcNow) &&
                topology.Devices.FirstOrDefault(device => device.Id == lease.ServerId) is { } server &&
                server.Cli.Running.FirstOrDefault(item => item.Value.Address == lease.ServerAddress).Key is { } serverPort &&
                TopologyVlans.Path(topology, server, serverPort, source, sourcePort) is { } reply &&
                reply.Any(hop => hop.To == edge.To && hop.Vlan == edge.Vlan &&
                    edge.To.Cli.RoutingFeatures.SwitchAcl.SnoopingEnabled && edge.To.Cli.RoutingFeatures.SwitchAcl.SnoopingVlans.Contains(hop.Vlan) && edge.To.Cli.RoutingFeatures.SwitchAcl.DhcpTrusted.Contains(hop.ToPort)) &&
                reply.Any(hop => hop.From == edge.To && hop.Vlan == edge.Vlan &&
                    hop.FromPort.Equals(edge.ToPort, StringComparison.OrdinalIgnoreCase));

    internal static bool ArpAllowed(NetworkTopologyData topology, List<TopologyVlans.Edge> path,
        TopologyDevice source, string sourcePort, bool count)
    {
        for (int index = 0; index < path.Count; index++)
        {
            var edge = path[index];
            var settings = edge.To.Cli.RoutingFeatures.SwitchAcl;
            if (!settings.InspectionVlans.Contains(edge.Vlan) || settings.ArpTrusted.Contains(edge.ToPort)) continue;
            string? address = source.Cli.Running.GetValueOrDefault(sourcePort)?.Address;
            if (HasSnoopingBinding(topology, edge, source, sourcePort, address)) continue;
            if (count)
                TopologyVlans.Observe(topology, path.Take(index + 1).ToList(), "ARP", address ?? "", "",
                    $"Dynamic ARP inspection dropped an unbound sender at {edge.To.DisplayHostname}/{edge.ToPort}");
            return false;
        }
        return true;
    }

    internal static void AppendPort(StringBuilder output, TopologySwitchAclConfig config, string port)
    {
        if (config.SourceGuardPorts.Contains(port)) output.Append("\n ip verify source");
        if (config.SecurePorts.TryGetValue(port, out var security) && security.Enabled)
        {
            output.Append("\n switchport port-security");
            if (security.Maximum != 1) output.Append($"\n switchport port-security maximum {security.Maximum}");
            if (security.Violation != "shutdown") output.Append($"\n switchport port-security violation {security.Violation}");
            if (security.Sticky) output.Append("\n switchport port-security mac-address sticky");
            foreach (ulong mac in security.StickyAddresses.Order())
                output.Append($"\n switchport port-security mac-address sticky {TopologyMacRule.Mac(mac)}");
            foreach (ulong mac in security.Configured.Order())
                output.Append($"\n switchport port-security mac-address {TopologyMacRule.Mac(mac)}");
        }
        if (config.DhcpTrusted.Contains(port)) output.Append("\n ip dhcp snooping trust");
        if (config.ArpTrusted.Contains(port)) output.Append("\n ip arp inspection trust");
    }
}

public sealed partial class TopologyCliEngine
{
    private IEnumerable<string[]> SwitchSecurityGrammar(int mode)
    {
        if (!IsSwitch || IsNxos) yield break;
        var commands = mode switch
        {
            1 => new[] { "show port-security", "show port-security address", "show port-security interface <interface>", "show ip dhcp snooping",
                "show ip dhcp snooping binding", "show ip arp inspection", "show ip verify source", "show dot1x all" },
            2 => new[] { "dot1x system-auth-control", "no dot1x system-auth-control", "ip dhcp snooping", "no ip dhcp snooping", "ip dhcp snooping vlan <vlan>",
                "no ip dhcp snooping vlan <vlan>", "ip arp inspection vlan <vlan>", "no ip arp inspection vlan <vlan>" },
            3 => new[] { "switchport port-security", "no switchport port-security", "switchport port-security maximum <value>",
                "switchport port-security violation protect", "switchport port-security violation restrict",
                "switchport port-security violation shutdown", "switchport port-security mac-address <value>",
                "no switchport port-security mac-address <value>",
                "switchport port-security mac-address sticky", "no switchport port-security mac-address sticky",
                "switchport port-security mac-address sticky <value>", "no switchport port-security mac-address sticky <value>", "ip dhcp snooping trust", "no ip dhcp snooping trust",
                "ip arp inspection trust", "no ip arp inspection trust", "ip verify source", "no ip verify source", "switchport voice vlan <vlan>", "no switchport voice vlan", "power inline auto", "power inline never", "authentication port-control auto", "authentication port-control force-authorized" },
            _ => Array.Empty<string>()
        };
        foreach (string command in commands) yield return command.Split(' ');
    }

    private bool ExecuteSwitchSecurity(string[] tokens, out string response)
    {
        response = "";
        if (!IsSwitch || IsNxos || tokens.Length == 0) return false;
        bool remove = tokens[0] == "no";
        var words = remove ? tokens[1..] : tokens;
        var config = _state.RoutingFeatures.SwitchAcl;
        if (_mode == 1 && words is ["show", "port-security", ..])
        {
            if (words is ["show", "port-security", "address"])
            {
                var rows = new List<string>();
                foreach (var (name, security) in config.SecurePorts.Where(entry => entry.Value.Enabled))
                {
                    lock (security)
                    {
                        rows.AddRange(security.Configured.Order().Select(mac => $"{TopologyMacRule.Mac(mac)} SecureConfigured {name}"));
                        rows.AddRange(security.StickyAddresses.Order().Select(mac => $"{TopologyMacRule.Mac(mac)} SecureSticky {name}"));
                        rows.AddRange(security.Learned.Order().Select(mac => $"{TopologyMacRule.Mac(mac)} SecureDynamic {name}"));
                    }
                }
                response = string.Join("\n", rows.DefaultIfEmpty("No secure MAC addresses."));
                return true;
            }
            if (words.Length == 2)
            {
                var summary = new StringBuilder();
                summary.AppendLine("Secure Port  MaxSecureAddr  CurrentAddr  SecurityViolation  Security Action");
                summary.AppendLine("                   (Count)      (Count)             (Count)");
                string separator = new('-', 75);
                summary.AppendLine(separator);
                int additionalAddresses = 0;
                foreach (var (name, security) in config.SecurePorts.OrderBy(entry => entry.Key))
                {
                    lock (security)
                    {
                        if (!security.Enabled) continue;
                        int current = security.PersistentCount + security.Learned.Count;
                        additionalAddresses += Math.Max(0, current - 1);
                        string action = char.ToUpperInvariant(security.Violation[0]) + security.Violation[1..];
                        summary.AppendLine($"{TopologySwitchSecurity.ShortPort(name),-11}  {security.Maximum,13}  {current,11}  {security.Violations,17}  {action}");
                    }
                }
                summary.AppendLine(separator);
                summary.Append($"Total Addresses in System (excluding one MAC per port): {additionalAddresses}");
                response = summary.ToString();
                return true;
            }
            var ports = InterfaceOptions(words[3]);
            if (ports.Length != 1) { response = "% Specify a switchport."; return true; }
            if (!config.SecurePorts.TryGetValue(ports[0], out var port) || !port.Enabled)
            {
                response = "Port Security              : Disabled";
                return true;
            }

            lock (port)
            {
                string status = port.Disabled ? "Secure-shutdown" :
                    _state.Running.GetValueOrDefault(ports[0])?.AdminUp == false ? "Secure-down" : "Secure-up";
                string action = char.ToUpperInvariant(port.Violation[0]) + port.Violation[1..];
                response = string.Join("\n", new[]
                {
                    "Port Security              : Enabled",
                    $"Port Status                : {status}",
                    $"Violation Mode             : {action}",
                    "Aging Time                 : 0 mins",
                    "Aging Type                 : Absolute",
                    "SecureStatic Address Aging : Disabled",
                    $"Maximum MAC Addresses      : {port.Maximum}",
                    $"Total MAC Addresses        : {port.PersistentCount + port.Learned.Count}",
                    $"Configured MAC Addresses   : {port.Configured.Count}",
                    $"Sticky MAC Addresses       : {port.StickyAddresses.Count}",
                    $"Last Source Address:Vlan   : {TopologyMacRule.Mac(port.LastSource)}:{port.LastVlan}",
                    $"Security Violation Count   : {port.Violations}"
                });
            }
            return true;
        }
        if (_mode == 1 && words is ["show", "ip", "dhcp", "snooping", ..])
        {
            if (words.Length == 5 && _topology != null)
            {
                var bindings = new List<string>();
                foreach (var host in _topology.Devices)
                foreach (var (port, lease) in host.Cli.HostDhcpLeases)
                {
                    if (lease.Released || lease.Address.Length == 0 || lease.ExpiresUtc <= DateTime.UtcNow) continue;
                    var server = _topology.Devices.FirstOrDefault(device => device.Id == lease.ServerId);
                    var uplink = server?.Cli.Running.FirstOrDefault(item => item.Value.Address == lease.ServerAddress).Key;
                    if (server == null || uplink == null ||
                        TopologyVlans.Path(_topology, server, uplink, host, port) is not { } path) continue;
                    foreach (var edge in path.Where(edge => edge.From == _device && config.SnoopingEnabled &&
                        config.SnoopingVlans.Contains(edge.Vlan) && !config.DhcpTrusted.Contains(edge.FromPort) &&
                        path.Any(input => input.To == _device && config.DhcpTrusted.Contains(input.ToPort))))
                        bindings.Add($"{host.MacAddressFor(port)} {lease.Address} VLAN {edge.Vlan} {edge.FromPort}");
                }
                response = string.Join("\n", bindings.Distinct().DefaultIfEmpty("No DHCP snooping bindings."));
            }
            else response = $"DHCP snooping {(config.SnoopingEnabled ? "enabled" : "disabled")}; VLANs {string.Join(",", config.SnoopingVlans)}";
            return true;
        }
        if (_mode == 1 && words is ["show", "ip", "arp", "inspection"])
        {
            response = $"Dynamic ARP inspection VLANs {string.Join(",", config.InspectionVlans)}";
            return true;
        }

        if (_mode == 2 && words is ["ip", "dhcp", "snooping"])
            config.SnoopingEnabled = !remove;
        else if (_mode == 2 && (words is ["ip", "dhcp", "snooping", "vlan", _] ||
            words is ["ip", "arp", "inspection", "vlan", _]))
        {
            if (!int.TryParse(words[4], out int vlan) || vlan is < 1 or > 4094)
            { response = "% Specify a VLAN from 1 to 4094."; return true; }
            var selection = words[1] == "dhcp" ? config.SnoopingVlans : config.InspectionVlans;
            if (remove) selection.Remove(vlan); else selection.Add(vlan);
        }
        else if (words is ["show", "dot1x", "all"])
        {
            response = TopologyDot1x.Show(_topology, _device);
        }
        else if (_mode == 2 && words is ["dot1x", "system-auth-control"])
        {
            if (_state.Dot1xEnabled == remove) TopologyDot1x.Clear(_topology, _device);
            _state.Dot1xEnabled = !remove;
        }
        else if (_mode == 3 && words is ["authentication", "port-control", var authorization])
        {
            if (!_state.Running.TryGetValue(_iface, out var authPort) || authPort.RoutedPort || authPort.Trunk ||
                _iface.StartsWith("Vlan", StringComparison.OrdinalIgnoreCase))
            { response = "% Requires a Layer 2 access port."; return true; }
            bool auto = authorization == "auto";
            if (authPort.Dot1xAuto != auto) TopologyDot1x.Clear(_topology, _device, _iface);
            authPort.Dot1xAuto = auto;
        }
        else if (words is ["show", "ip", "verify", "source"])
        {
            response = config.SourceGuardPorts.Count == 0 ? "No IP Source Guard ports configured." :
                "IP Source Guard interfaces\n" + string.Join("\n", config.SourceGuardPorts.Order());
        }
        else if (_mode == 3 && (words is ["switchport", "voice", "vlan", ..] or ["power", "inline", _]))
        {
            if (!_state.Running.TryGetValue(_iface, out var voicePort) || voicePort.RoutedPort || voicePort.Trunk ||
                _iface.StartsWith("Vlan", StringComparison.OrdinalIgnoreCase))
            { response = "% Requires a Layer 2 access port."; return true; }
            if (words[0] == "power")
            {
                if (!TopologyVoice.PoeCapable(_device)) { response = "% This model does not supply PoE."; return true; }
                voicePort.PoeDisabled = words[2] == "never";
            }
            else if (remove) voicePort.VoiceVlan = 0;
            else if (words.Length != 4 || !int.TryParse(words[3], out int vlan) || vlan is < 1 or > 4094)
            { response = "% Specify a VLAN from 1 to 4094."; return true; }
            else voicePort.VoiceVlan = vlan;
        }
        else if (_mode == 3 && words is ["ip", "verify", "source"])
        {
            if (!_state.Running.TryGetValue(_iface, out var guardPort) || guardPort.RoutedPort || guardPort.Trunk ||
                _iface.StartsWith("Vlan", StringComparison.OrdinalIgnoreCase))
            { response = "% IP Source Guard requires a Layer 2 access port."; return true; }
            if (remove) config.SourceGuardPorts.Remove(_iface); else config.SourceGuardPorts.Add(_iface);
        }
        else if (_mode == 3 && (words is ["switchport", "port-security", ..] ||
            words is ["ip", "dhcp", "snooping", "trust"] or ["ip", "arp", "inspection", "trust"]))
        {
            if (!_state.Running.TryGetValue(_iface, out var port) || port.RoutedPort ||
                _iface.StartsWith("Vlan", StringComparison.OrdinalIgnoreCase))
            { response = "% Requires a Layer 2 switchport."; return true; }
            if (words[0] == "ip")
            {
                var trusted = words[1] == "dhcp" ? config.DhcpTrusted : config.ArpTrusted;
                if (remove) trusted.Remove(_iface); else trusted.Add(_iface);
            }
            else
            {
                if (port.Trunk) { response = "% This port-security subset requires an access port."; return true; }
                if (!config.SecurePorts.TryGetValue(_iface, out var security)) config.SecurePorts[_iface] = security = new();
                lock (security)
                {
                    if (words.Length == 2)
                    {
                        security.Enabled = !remove;
                        if (remove) TopologySwitchSecurity.Reset(_device, _iface);
                    }
                    else if (words is [_, _, "maximum", var value] && !remove && int.TryParse(value, out int limit) &&
                             limit is >= 1 and <= 128 && limit >= security.PersistentCount)
                    {
                        security.Maximum = limit;
                        TopologySwitchSecurity.Reset(_device, _iface);
                    }
                    else if (words is [_, _, "violation", var mode] && !remove && mode is "protect" or "restrict" or "shutdown")
                        security.Violation = mode;
                    else if (words is [_, _, "mac-address", "sticky"])
                    {
                        security.Sticky = !remove;
                        if (remove)
                        {
                            security.Learned.UnionWith(security.StickyAddresses);
                            security.StickyAddresses.Clear();
                        }
                        else
                        {
                            security.StickyAddresses.UnionWith(security.Learned);
                            security.Learned.Clear();
                        }
                    }
                    else if ((words is [_, _, "mac-address", _] or [_, _, "mac-address", "sticky", _]) &&
                             TopologySwitchAcl.Mac(words[^1], out ulong mac))
                    {
                        bool stickyAddress = words.Length == 5;
                        var addresses = stickyAddress ? security.StickyAddresses : security.Configured;
                        if (remove) addresses.Remove(mac);
                        else if (stickyAddress && !security.Sticky)
                        { response = "% Enable sticky MAC learning first."; return true; }
                        else if (!addresses.Contains(mac))
                        {
                            var otherAddresses = stickyAddress ? security.Configured : security.StickyAddresses;
                            if (otherAddresses.Contains(mac))
                            { response = "% MAC address already configured with a different secure type."; return true; }
                            if (security.PersistentCount >= security.Maximum)
                            { response = "% Secure MAC limit reached."; return true; }
                            addresses.Add(mac);
                        }
                        TopologySwitchSecurity.Reset(_device, _iface);
                    }
                    else { response = "% Invalid port-security configuration."; return true; }
                }
            }
        }
        else return false;
        ConfigurationChanged?.Invoke();
        return true;
    }
}
