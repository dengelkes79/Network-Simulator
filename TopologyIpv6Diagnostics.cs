using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Runtime.CompilerServices;

namespace CertExamStudio_V2._0;

internal static class TopologyIpv6Neighbors
{
    private sealed record Entry(string Port, IPAddress Address, TopologyDevice Peer, string Mac, long Seen, int Generation);
    private static readonly ConditionalWeakTable<TopologyDevice, Dictionary<(string, IPAddress), Entry>> Tables = new();

    internal static void Learn(TopologyDevice local, string port, IPAddress address, TopologyDevice peer, string peerPort)
    {
        var table = Tables.GetOrCreateValue(local);
        lock (table)
            table[(port, address)] = new(port, address, peer, peer.MacAddressFor(peerPort), Environment.TickCount64, local.PowerGeneration);
    }

    internal static void ClearPort(TopologyDevice local, string port)
    {
        if (!Tables.TryGetValue(local, out var table)) return;
        lock (table)
            foreach (var key in table.Keys.Where(k => k.Item1 == port || TopologyVlans.Parent(k.Item1) == port).ToArray())
                table.Remove(key);
    }

    internal static string Show(TopologyDevice local, string? port, string selector)
    {
        var table = Tables.GetOrCreateValue(local);
        long now = Environment.TickCount64;
        Entry[] entries;
        lock (table)
        {
            foreach (var pair in table.Where(p => p.Value.Generation != local.PowerGeneration ||
                         !TopologyLinkRuntime.AdministrativeUp(local, p.Value.Port) || now - p.Value.Seen >= 14400000).ToArray())
                table.Remove(pair.Key);
            entries = table.Values.ToArray();
        }
        if (selector == "statistics")
        {
            int reachable = entries.Count(e => now - e.Seen < 30000);
            return $"Total entries: {entries.Length}\nReachable: {reachable}\nStale: {entries.Length - reachable}";
        }
        if (port != null) entries = entries.Where(e => e.Port == port).ToArray();
        else if (selector.Length > 0)
        {
            entries = IPAddress.TryParse(selector, out var ip)
                ? entries.Where(e => e.Address.Equals(ip)).ToArray()
                : entries.Where(e => string.Equals(e.Peer.DisplayHostname, selector, StringComparison.OrdinalIgnoreCase)).ToArray();
        }
        var rows = new List<string> { "IPv6 Address                               Age  Link-layer Addr   State  Interface" };
        foreach (var e in entries.OrderBy(e => e.Port).ThenBy(e => e.Address.ToString()))
        {
            string mac = string.Join(".", e.Mac.Where(Uri.IsHexDigit).Chunk(4).Select(c => new string(c))).ToLowerInvariant();
            string state = now - e.Seen < 30000 ? "REACH" : "STALE";
            rows.Add($"{e.Address,-41} {(now - e.Seen) / 60000,4}  {mac,-16}  {state,-5}  {e.Port}");
        }
        return string.Join("\n", rows);
    }
}

internal sealed class TopologyIpv6Traffic
{
    private static readonly ConditionalWeakTable<TopologyDevice, TopologyIpv6Traffic> Tables = new();
    private readonly Dictionary<string, long> input = new(), output = new(), transit = new();
    private readonly Dictionary<int, long> lengths = new();
    private int generation;

    private void ResetIfRestarted(TopologyDevice device)
    {
        if (generation == device.PowerGeneration) return;
        generation = device.PowerGeneration;
        input.Clear(); output.Clear(); transit.Clear(); lengths.Clear();
    }

    internal static void Receive(TopologyDevice device, string port)
    {
        var t = Tables.GetOrCreateValue(device);
        lock (t)
        {
            t.ResetIfRestarted(device);
            t.input[port] = t.input.GetValueOrDefault(port) + 1;
        }
    }

    internal static void Transmit(TopologyDevice device, string port, bool forwarded, int length)
    {
        var t = Tables.GetOrCreateValue(device);
        lock (t)
        {
            t.ResetIfRestarted(device);
            t.output[port] = t.output.GetValueOrDefault(port) + 1;
            if (!forwarded) return;
            t.transit[port] = t.transit.GetValueOrDefault(port) + 1;
            t.lengths[length] = t.lengths.GetValueOrDefault(length) + 1;
        }
    }

    internal static string Show(TopologyDevice device, IEnumerable<string> interfaces, bool perPort, bool byLength)
    {
        var t = Tables.GetOrCreateValue(device);
        lock (t)
        {
            t.ResetIfRestarted(device);
            if (byLength)
                return string.Join("\n", new[] { "Prefix length  Forwarded packets" }
                    .Concat(t.lengths.OrderBy(p => p.Key).Select(p => $"/{p.Key}  {p.Value}")));
            var rows = new List<string> { "Simulated IPv6 data traffic (packets)" };
            if (perPort)
                foreach (var port in interfaces)
                    rows.Add($"{port}: received {t.input.GetValueOrDefault(port)}, sent {t.output.GetValueOrDefault(port)}, forwarded {t.transit.GetValueOrDefault(port)}");
            else rows.Add($"Received: {t.input.Values.Sum()}  Sent: {t.output.Values.Sum()}  Forwarded: {t.transit.Values.Sum()}");
            return string.Join("\n", rows);
        }
    }
}

public sealed partial class TopologyCliEngine
{
    private static readonly string[][] Ipv6DiagnosticGrammar = BuildIpv6DiagnosticGrammar();
    private static string[][] BuildIpv6DiagnosticGrammar()
    {
        var commands = new List<string> { "show ipv6 protocols", "show ipv6 static", "ping ipv6 <destination>", "traceroute ipv6 <destination>" };
        commands.AddRange(new[] { "show ipv6 cef", "show ipv6 cef <address-prefix-or-interface>", "show ipv6 cef <type> <number>", "show ipv6 cef summary",
            "show ipv6 cef traffic prefix-length", "show ipv6 traffic", "show ipv6 traffic interface",
            "show ipv6 traffic interface <interface>", "show ipv6 traffic interface <type> <number>" });
        foreach (string detail in new[] { "", " brief" })
        foreach (string port in new[] { "", " <interface>", " <type> <number>" })
        foreach (string prefix in new[] { "", " prefix" })
            commands.Add("show ipv6 interface" + detail + port + prefix);
        commands.AddRange(new[] { "show ipv6 neighbors", "show ipv6 neighbors statistics",
            "show ipv6 neighbors <interface-address-or-hostname>", "show ipv6 neighbors <type> <number>" });
        return commands.Select(c => c.Split(' ')).ToArray();
    }

    private string ShowIpv6Diagnostic(string[] cmd)
    {
        if (cmd[2] == "protocols") return ShowIpv6Protocols();
        if (cmd[2] == "static") return ShowIpv6Static();
        if (cmd[2] == "cef")
        {
            if (cmd.Length == 5 && cmd[3] == "traffic") return TopologyIpv6Traffic.Show(_device, Array.Empty<string>(), false, true);
            if (_topology == null) return "% Topology unavailable.";
            string query = string.Concat(cmd.Skip(3));
            var selectedPort = _device.Interfaces.Concat(_state.Running.Keys).FirstOrDefault(p => InterfaceNameMatches(p, query));
            return TopologyIpv6StaticForwarding.ShowCef(_topology, _device, selectedPort == null ? query : "", selectedPort);
        }
        if (cmd[2] == "traffic")
        {
            var all = _device.Interfaces.Concat(_state.Running.Keys).Distinct(StringComparer.OrdinalIgnoreCase);
            string filter = string.Concat(cmd.Skip(4));
            var selected = all.Where(p => filter.Length == 0 || InterfaceNameMatches(p, filter)).OrderBy(p => p).ToArray();
            if (filter.Length > 0 && selected.Length == 0) return "% Unknown interface.";
            return TopologyIpv6Traffic.Show(_device, selected, cmd.Length > 3, false);
        }
        bool neighbors = cmd[2] == "neighbors";
        var args = cmd.Skip(3).ToList();
        bool brief = !neighbors && args.FirstOrDefault() == "brief";
        if (brief) args.RemoveAt(0);
        bool prefix = !neighbors && args.LastOrDefault() == "prefix";
        if (prefix) args.RemoveAt(args.Count - 1);
        string selector = string.Concat(args);
        var ports = _device.Interfaces.Concat(_state.Running.Keys).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
        string? port = ports.FirstOrDefault(p => InterfaceNameMatches(p, selector));
        if (port == null && selector.Length > 0 && (!neighbors || args.Count > 1))
            return "% Unknown interface.";
        if (neighbors) return TopologyIpv6Neighbors.Show(_device, port, selector);
        var lines = new List<string>();
        foreach (string name in port == null ? ports : new[] { port })
        {
            var cfg = _state.Running.GetValueOrDefault(name);
            bool admin = cfg?.AdminUp ?? TopologyLinkRuntime.DefaultAdministrativeUp(_device);
            bool up = admin && TopologyDevicePower.Ready(_device) && (name.StartsWith("Loopback", StringComparison.OrdinalIgnoreCase) ||
                (_topology != null && TopologyLinkRuntime.IsOperational(_topology, _device, name)));
            string state = !admin ? "administratively down" : up ? "up" : "down";
            string protocol = up ? "up" : "down";
            string address = cfg?.Ipv6Address ?? "";
            bool global = TopologyIsisRouting.ParseIpv6Address(address, out var ip, out int length);
            bool enabled = global || cfg?.Ipv6LinkLocalEnabled == true || cfg?.Ipv6LinkLocalAddress.Length > 0 || cfg?.RipngProcess.Length > 0;
            var linkLocal = TopologyIpv6StaticForwarding.LinkLocal(_device, name);
            if (prefix)
            {
                lines.Add($"IPv6 Prefix Advertisements {name}");
                if (global && length == 64 && up && _state.Ipv6UnicastRouting && cfg?.Ipv6SuppressRa == false &&
                    !name.StartsWith("Loopback", StringComparison.OrdinalIgnoreCase))
                    lines.Add($"  {IsisLeafCodec.Ipv6Network(ip.GetAddressBytes(), length)}/{length} (interface address)");
                else lines.Add("  No advertised prefixes.");
            }
            else if (brief)
            {
                lines.Add($"{name} [{state}/{protocol}]");
                lines.Add(enabled ? "    " + linkLocal : "    unassigned");
                if (global) lines.Add("    " + ip);
            }
            else
            {
                lines.Add($"{name} is {state}, line protocol is {protocol}");
                lines.Add(enabled ? $"  IPv6 is enabled, link-local address is {linkLocal}" : "  IPv6 is disabled");
                if (global) lines.Add($"  Global unicast address: {ip}, subnet is {IsisLeafCodec.Ipv6Network(ip.GetAddressBytes(), length)}/{length}");
                if (enabled && _device.Kind == "Router" && !name.StartsWith("Loopback", StringComparison.OrdinalIgnoreCase))
                    lines.Add(_state.Ipv6UnicastRouting && cfg?.Ipv6SuppressRa == false
                        ? "  ND router advertisements are enabled" : "  ND router advertisements are disabled");
            }
        }
        return string.Join("\n", lines);
    }

    private string ShowIpv6Static()
    {
        var routes = _state.RoutingFeatures.Ipv6StaticRoutes.Where(route => route.Vrf.Length == 0).ToArray();
        if (routes.Length == 0) return "No IPv6 static routes configured.";
        if (_topology == null) return "% Topology unavailable.";
        var installed = TopologyIpv6StaticForwarding.ActiveStaticRoutes(_topology, _device)
            .ToLookup(entry => entry.Route, entry => entry.Port);
        var interfaces = TopologyIpv6StaticForwarding.Interfaces(_topology, _device).ToArray();
        var lines = new List<string> { "IPv6 Static routes", "Code: * - active static route" };
        foreach (var route in routes.OrderBy(r => r.Prefix).ThenBy(r => r.Distance).ThenBy(r => r.NextHop))
        {
            string? port = installed[route].FirstOrDefault();
            string marker = port == null ? " " : "*";
            string status = "";
            if (port == null)
            {
                port = IPNetwork.TryParse(route.Prefix, out var prefix)
                    ? TopologyIpv6StaticForwarding.ResolveStatic(_topology, route, interfaces, prefix.BaseAddress)?.Port.Port
                    : null;
                status = port == null ? ", unresolved next hop" : ", standby";
            }
            string outgoing = port == null || port == route.NextHop ? status : $", {port}{status}";
            lines.Add($"{marker} {route.Prefix} via {route.NextHop}{outgoing}, distance {route.Distance}");
        }
        return string.Join("\n", lines);
    }

    private string ShowIpv6Protocols()
    {
        var features = _state.RoutingFeatures;
        var lines = new List<string> {
            "IPv6 unicast forwarding: " + (TopologyOspfv3.ForwardsIpv6(_device) ? "enabled" : "disabled")
        };
        void Protocol(string name) => lines.Add($"IPv6 Routing Protocol is \"{name}\"");
        void Interfaces(Func<TopologyCliInterface, bool> matches)
        {
            foreach (var item in _state.Running.Where(p => matches(p.Value)).OrderBy(p => p.Key))
                lines.Add("  Interface: " + item.Key);
        }
        Protocol("connected");
        Protocol("static");
        lines.Add($"  Configured routes: {features.Ipv6StaticRoutes.Count}");
        foreach (string tag in features.RipngProcesses.OrderBy(t => t))
        {
            Protocol("rip " + tag);
            Interfaces(c => c.RipngProcess.Equals(tag, StringComparison.OrdinalIgnoreCase));
        }
        var ospf = features.Ospfv3;
        if (ospf.Process.Length > 0 && ospf.Ipv6Family)
        {
            Protocol("ospf " + ospf.Process);
            if (ospf.RouterId.Length > 0) lines.Add("  Router ID: " + ospf.RouterId);
            Interfaces(c => c.Ospfv3Process == ospf.Process);
        }
        var eigrp = features.EigrpIpv6;
        if (eigrp.AutonomousSystem() > 0 && (!IsNxos || eigrp.NxosIpv6Family))
        {
            Protocol("eigrp " + eigrp.AutonomousSystem());
            if (eigrp.RouterId.Length > 0) lines.Add("  Router ID: " + eigrp.RouterId);
            if (eigrp.Shutdown) lines.Add("  Administratively shut down");
        }
        foreach (var process in features.IsisProcesses())
        {
            bool Bound(TopologyCliInterface c) => c.IsisIpv6Enabled &&
                features.BoundIsisTag(c.IsisProcessTag).Equals(process.Tag, StringComparison.OrdinalIgnoreCase);
            if (!_state.Running.Values.Any(Bound)) continue;
            Protocol(("isis " + process.Tag).TrimEnd());
            Interfaces(Bound);
        }
        var bgp = features.BgpIpv6;
        if (_state.BgpEnabled && bgp.Enabled)
        {
            Protocol("bgp " + _state.BgpAs);
            if (_state.BgpRouterId.Length > 0) lines.Add("  Router ID: " + _state.BgpRouterId);
            foreach (var peer in bgp.Peers.Where(p => bgp.Active.Contains(p.Key)).OrderBy(p => p.Key))
                lines.Add($"  IPv6 unicast neighbor: {peer.Key}, remote AS {peer.Value}");
            foreach (string network in bgp.Networks.OrderBy(n => n)) lines.Add("  Network: " + network);
        }
        return string.Join("\n", lines);
    }

    private static string Ipv6HelpLine(string option)
    {
        string description = option switch
        {
            "cef" => "IPv6 forwarding table and next-hop lookup",
            "traffic" => "IPv6 packet statistics",
            "<address-prefix-or-interface>" => "Look up an IPv6 address, prefix, or outgoing interface",
            "summary" => "Count IPv6 forwarding prefixes",
            "prefix-length" => "Count forwarded packets by matched prefix length",
            "protocols" => "Overview of configured IPv6 routing protocols",
            "static" => "Configured IPv6 static routes and installation status",
            "interface" => "IPv6 interface status and addresses",
            "neighbors" => "IPv6 Neighbor Discovery cache",
            "eigrp" => "IPv6 EIGRP information",
            "ospf" or "ospfv3" => "OSPFv3 process and interface information",
            "prefix-list" => "Configured IPv6 prefix lists",
            "rip" => "RIPng process and route information",
            "route" => "IPv6 routing table entries",
            "brief" => "Summarize interface state and addresses",
            "prefix" => "Show interface prefix advertisements",
            "statistics" => "Summarize Neighbor Discovery cache entries",
            "<interface-address-or-hostname>" => "Filter by interface, IPv6 address, or neighbor hostname",
            "<type>" => "Interface type, followed by its number",
            "<number>" => "Interface number",
            "<cr>" => "Run the command",
            _ => "Select this interface"
        };
        return $"  {option,-18} {description}";
    }
}
