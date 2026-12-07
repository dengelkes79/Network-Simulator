using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Net;
using System.Text;
using System.Text.Json.Serialization;
using System.Threading;

namespace CertExamStudio_V2._0;

public sealed class TopologyMacRule
{
    public int Sequence { get; set; }
    public bool Permit { get; set; }
    public ulong Source { get; set; }
    public ulong SourceMask { get; set; }
    public ulong Destination { get; set; }
    public ulong DestinationMask { get; set; }
    public int EtherType { get; set; } = -1;
    public int TypeMask { get; set; } = 65535;
    [JsonIgnore] public long Hits;
    internal string Text => $"{Sequence} {(Permit ? "permit" : "deny")} {Address(Source, SourceMask)} {Address(Destination, DestinationMask)}" +
        (EtherType < 0 ? "" : $" 0x{EtherType:x4} 0x{(65535 ^ TypeMask):x4}");
    internal static string Mac(ulong mac)
    {
        string hex = mac.ToString("x12");
        return $"{hex[..4]}.{hex[4..8]}.{hex[8..]}";
    }
    private static string Address(ulong mac, ulong mask) => mask == 0 ? "any" :
        mask == 0xffffffffffff ? "host " + Mac(mac) : Mac(mac) + " " + Mac(0xffffffffffff ^ mask);
}

public sealed class TopologyVlanAccessSequence
{
    public string MatchType { get; set; } = "";
    public string Acl { get; set; } = "";
    public bool Forward { get; set; }
}

public sealed class TopologySwitchAclConfig
{
    public Dictionary<string, TopologySecurePort> SecurePorts { get; set; } = new();
    public bool SnoopingEnabled { get; set; }
    public HashSet<int> SnoopingVlans { get; set; } = new();
    public HashSet<string> SourceGuardPorts { get; set; } = new();
    public HashSet<int> InspectionVlans { get; set; } = new();
    public HashSet<string> DhcpTrusted { get; set; } = new();
    public HashSet<string> ArpTrusted { get; set; } = new();
    public Dictionary<string, List<TopologyMacRule>> MacLists { get; set; } = new();
    public Dictionary<string, string> MacPorts { get; set; } = new();
    public Dictionary<string, SortedDictionary<int, TopologyVlanAccessSequence>> Maps { get; set; } = new();
    public Dictionary<int, string> Vlans { get; set; } = new();
}

internal static class TopologySwitchAcl
{
    internal static bool Mac(string value, out ulong mac)
    {
        string hex = value.Replace(".", "").Replace(":", "").Replace("-", "");
        mac = 0;
        return hex.Length == 12 && ulong.TryParse(hex, NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out mac);
    }

    internal static bool Active(NetworkTopologyData topology) => topology.Devices.Any(device =>
        TopologyVlans.Switch(device) && (device.Cli.RoutingFeatures.SwitchAcl.MacPorts.Count > 0 ||
            device.Cli.RoutingFeatures.SwitchAcl.Vlans.Count > 0 ||
            device.Cli.RoutingFeatures.SwitchAcl.SecurePorts.Count > 0 ||
            device.Cli.RoutingFeatures.SwitchAcl.SourceGuardPorts.Count > 0 ||
            device.Cli.RoutingFeatures.SwitchAcl.InspectionVlans.Count > 0 ||
            device.Cli.RoutingFeatures.AccessBindings.Count > 0 ||
            device.Cli.Running.Values.Any(port => port.Ipv6InboundAcl.Length > 0)));

    internal static bool ReplacesSviAcl(List<TopologyVlans.Edge>? path, TopologyDevice device, string svi, bool ipv6)
    {
        if (!TopologyVlans.Switch(device) || !svi.StartsWith("Vlan", StringComparison.OrdinalIgnoreCase) ||
            path is not { Count: > 0 } || path[^1].To != device) return false;
        string ingress = path[^1].ToPort;
        return ipv6
            ? device.Cli.Running.GetValueOrDefault(ingress)?.Ipv6InboundAcl is { Length: > 0 }
            : device.Cli.RoutingFeatures.AccessBindings.GetValueOrDefault(ingress)?.In is { Length: > 0 };
    }

    private static bool? MatchMac(TopologySwitchAclConfig config, string name, ulong source, ulong destination, int etherType, bool count)
    {
        if (!config.MacLists.TryGetValue(name, out var list) || list.Count == 0) return null;
        var rule = list.OrderBy(rule => rule.Sequence).FirstOrDefault(rule =>
            (source & rule.SourceMask) == (rule.Source & rule.SourceMask) &&
            (destination & rule.DestinationMask) == (rule.Destination & rule.DestinationMask) &&
            (rule.EtherType < 0 || (etherType & rule.TypeMask) == (rule.EtherType & rule.TypeMask)));
        if (rule == null) return false;
        if (count) Interlocked.Increment(ref rule.Hits);
        return rule.Permit;
    }

    internal sealed record V6(string Protocol, IPAddress Source, IPAddress Destination,
        int? SourcePort, int? DestinationPort, int? IcmpType);

    internal static bool Forward(NetworkTopologyData topology, List<TopologyVlans.Edge> path, TopologyDevice source,
        string sourcePort, TopologyDevice target, string targetPort, int etherType, bool count,
        TopologyAccessLists.Packet? ipv4 = null, V6? ipv6 = null, bool broadcast = false)
    {
        if (path.Count == 0) return true;
        Mac(source.MacAddressFor(sourcePort), out ulong sourceMac);
        Mac(target.MacAddressFor(targetPort), out ulong destinationMac);
        if (broadcast) destinationMac = 0xffffffffffff;
        for (int index = 0; index < path.Count; index++)
        {
            var edge = path[index];
            var device = edge.To;
            var port = device.Cli.Running.GetValueOrDefault(edge.ToPort);
            if (!TopologyVlans.Switch(device) || port?.RoutedPort == true || edge.ToPort.StartsWith("Vlan", StringComparison.OrdinalIgnoreCase))
                continue;
            var config = device.Cli.RoutingFeatures.SwitchAcl;
            if (ipv4 is { } ip && config.SourceGuardPorts.Contains(edge.ToPort) &&
                !TopologySwitchSecurity.HasSnoopingBinding(topology, edge, source, sourcePort, TopologyStaticRouting.Format(ip.Source)))
            {
                if (count) TopologyVlans.Observe(topology, path.Take(index + 1).ToList(), "IPv4",
                    TopologyStaticRouting.Format(ip.Source), TopologyStaticRouting.Format(ip.Destination),
                    $"IP Source Guard dropped an unbound source at {device.DisplayHostname}/{edge.ToPort}");
                return false;
            }
            if (!TopologySwitchSecurity.SourceAllowed(topology, device, edge.ToPort, sourceMac, edge.Vlan, count)) return false;
            if (index + 1 < path.Count && path[index + 1] is { } outgoing && outgoing.From == device &&
                config.SecurePorts.GetValueOrDefault(outgoing.FromPort)?.Disabled == true) return false;
            if (IngressAllowed(device, edge.ToPort, edge.Vlan, sourceMac, destinationMac, etherType, ipv4, ipv6, count, out string policy))
            {
                if (count) TopologyVlans.LearnMac(device, edge.ToPort, edge.Vlan, sourceMac);
                continue;
            }
            if (count)
                TopologyVlans.Observe(topology, path.Take(index + 1).ToList(), etherType == 0x0806 ? "ARP" : ipv6 != null ? "IPv6" : "IPv4",
                    ipv6?.Source.ToString() ?? (ipv4 is { } from ? TopologyStaticRouting.Format(from.Source) : ""),
                    ipv6?.Destination.ToString() ?? (ipv4 is { } to ? TopologyStaticRouting.Format(to.Destination) : ""),
                    $"Switch ACL {policy} dropped at {device.DisplayHostname}/{edge.ToPort}");
            return false;
        }
        return true;
    }

    internal static bool IngressAllowed(TopologyDevice device, string ingress, int vlan, ulong sourceMac,
        ulong destinationMac, int etherType, TopologyAccessLists.Packet? ipv4, V6? ipv6, bool count, out string policy)
    {
        var port = device.Cli.Running.GetValueOrDefault(ingress);
        var config = device.Cli.RoutingFeatures.SwitchAcl;
        bool? permitted = null;
        policy = "";
        if (ipv4 is { } packet && device.Cli.RoutingFeatures.AccessBindings.GetValueOrDefault(ingress)?.In is { Length: > 0 } ipAcl)
        {
            policy = ipAcl;
            permitted = TopologyAccessLists.Permit(device, ingress, true, packet, count);
        }
        else if (ipv6 is { } packet6 && port?.Ipv6InboundAcl is { Length: > 0 } ip6Acl)
        {
            policy = ip6Acl;
            permitted = TopologyIpv6AccessLists.Permit(device, ingress, true, packet6.Protocol, packet6.Source,
                packet6.Destination, packet6.SourcePort, packet6.DestinationPort, packet6.IcmpType, count);
        }
        else if (etherType is not (0x0800 or 0x86dd) && config.MacPorts.TryGetValue(ingress, out var macAcl))
        {
            policy = macAcl;
            permitted = MatchMac(config, macAcl, sourceMac, destinationMac, etherType, count);
        }

        if (permitted == null && config.Vlans.TryGetValue(vlan, out var name) && config.Maps.TryGetValue(name, out var map))
        {
            policy = name;
            string type = etherType == 0x0800 ? "ip" : etherType == 0x86dd ? "ipv6" : "mac";
            permitted = !map.Values.Any(sequence => sequence.MatchType == type);
            foreach (var sequence in map.Values)
            {
                bool selected = sequence.MatchType switch
                {
                    "" => true,
                    "ip" when ipv4 is { } p => TopologyAccessLists.MatchesPolicy(device, sequence.Acl, p),
                    "ipv6" when ipv6 is { } p => TopologyIpv6AccessLists.MatchesPolicy(device, sequence.Acl, p.Protocol,
                        p.Source, p.Destination, p.SourcePort, p.DestinationPort, p.IcmpType),
                    "mac" when type == "mac" => MatchMac(config, sequence.Acl, sourceMac, destinationMac, etherType, count) == true,
                    _ => false
                };
                if (!selected) continue;
                permitted = sequence.Forward;
                break;
            }
        }
        return permitted != false;
    }

    internal static bool NeighborDiscovery(NetworkTopologyData topology, List<TopologyVlans.Edge> request,
        List<TopologyVlans.Edge> reply, TopologyDevice source, string sourcePort, IPAddress sourceAddress,
        TopologyDevice target, string targetPort, IPAddress targetAddress, bool count)
    {
        byte[] address = targetAddress.GetAddressBytes();
        var multicast = IPAddress.Parse("ff02::1:ff00:0").GetAddressBytes();
        address.AsSpan(13).CopyTo(multicast.AsSpan(13));
        return Forward(topology, request, source, sourcePort, target, targetPort, 0x86dd, count,
                   ipv6: new("icmp", sourceAddress, new IPAddress(multicast), null, null, 135)) &&
               Forward(topology, reply, target, targetPort, source, sourcePort, 0x86dd, count,
                   ipv6: new("icmp", targetAddress, sourceAddress, null, null, 136));
    }

    internal static bool Arp(NetworkTopologyData topology, List<TopologyVlans.Edge> path, TopologyDevice source,
        string sourcePort, TopologyDevice target, string targetPort, bool count)
    {
        if (!TopologySwitchSecurity.ArpAllowed(topology, path, source, sourcePort, count) ||
            !Forward(topology, path, source, sourcePort, target, targetPort, 0x0806, count, broadcast: true))
            return false;
        var reverse = TopologyVlans.Path(topology, target, targetPort, source, sourcePort);
        if (reverse == null || !TopologySwitchSecurity.ArpAllowed(topology, reverse, target, targetPort, count) || !Forward(topology, reverse, target, targetPort, source, sourcePort, 0x0806, count))
            return false;
        if (count)
        {
            TopologyVlans.Observe(topology, path, "ARP", "", "", "ARP request permitted by switch forwarding");
            TopologyVlans.Observe(topology, reverse, "ARP", "", "", "ARP reply permitted by switch forwarding");
        }
        return true;
    }

    internal static void Append(StringBuilder sb, TopologySwitchAclConfig config)
    {
        if (config.SnoopingEnabled) sb.Append("\nip dhcp snooping");
        foreach (int vlan in config.SnoopingVlans.Order()) sb.Append($"\nip dhcp snooping vlan {vlan}");
        foreach (int vlan in config.InspectionVlans.Order()) sb.Append($"\nip arp inspection vlan {vlan}");
        foreach (var (name, rules) in config.MacLists.OrderBy(item => item.Key))
        {
            sb.Append($"\nmac access-list extended {name}");
            foreach (var rule in rules.OrderBy(rule => rule.Sequence)) sb.Append("\n ").Append(rule.Text);
            sb.Append("\n!");
        }
        foreach (var (name, map) in config.Maps.OrderBy(item => item.Key))
        foreach (var (number, sequence) in map)
        {
            sb.Append($"\nvlan access-map {name} {number}");
            if (sequence.MatchType.Length != 0)
                sb.Append($"\n match {sequence.MatchType} address {sequence.Acl}");
            sb.Append(sequence.Forward ? "\n action forward" : "\n action drop");
        }
        foreach (var group in config.Vlans.OrderBy(item => item.Key).GroupBy(item => item.Value))
            sb.Append($"\nvlan filter {group.Key} vlan-list {string.Join(",", group.Select(item => item.Key))}");
    }
}

public sealed partial class TopologyCliEngine
{
    private const int MacAclMode = 80;
    private const int VlanMapMode = 81;
    private string _switchAclName = "";
    private int _vlanMapSequence;

    private IEnumerable<string[]> SwitchAclGrammar(int mode)
    {
        if (!IsSwitch || IsNxos) yield break;
        var commands = mode switch
        {
            1 => new[] { "show mac access-list", "show mac access-list <name>", "show vlan access-map", "show vlan filter" },
            2 => new[] { "mac access-list extended <name>", "no mac access-list extended <name>",
                "vlan access-map <name> <sequence>", "no vlan access-map <name> <sequence>",
                "vlan filter <name> vlan-list <value>", "no vlan filter <name> vlan-list <value>" },
            3 => new[] { "mac access-group <name> in", "no mac access-group <name> in" },
            MacAclMode => new[] { "exit", "end", "no <sequence>" },
            VlanMapMode => new[] { "exit", "end", "action forward", "action drop", "match ip address <name>",
                "match ipv6 address <name>", "match mac address <name>" },
            _ => Array.Empty<string>()
        };
        foreach (string command in commands) yield return command.Split(' ');
        if (mode != MacAclMode) yield break;
        foreach (string order in new[] { "", "<sequence> " })
        foreach (string action in new[] { "permit", "deny" })
        foreach (string source in new[] { "any", "host <value>", "<value> <value>" })
        foreach (string destination in new[] { "any", "host <value>", "<value> <value>" })
        foreach (string type in new[] { "", " <value>", " <value> <value>" })
            yield return (order + action + " " + source + " " + destination + type).Split(' ');
    }

    private bool ExecuteSwitchAcl(string[] tokens, out string response)
    {
        response = "";
        if (!IsSwitch || IsNxos || tokens.Length == 0) return false;
        var config = _state.RoutingFeatures.SwitchAcl;
        bool remove = tokens[0] == "no";
        var words = remove ? tokens[1..] : tokens;
        if (_mode == 1 && words is ["show", "mac", "access-list", ..])
        {
            response = string.Join("\n", config.MacLists.Where(item => words.Length == 3 ||
                item.Key.Equals(words[3], StringComparison.OrdinalIgnoreCase)).SelectMany(item =>
                new[] { $"MAC access list {item.Key}" }.Concat(item.Value.OrderBy(rule => rule.Sequence)
                    .Select(rule => $"  {rule.Text} ({Interlocked.Read(ref rule.Hits)} matches)")))
                .DefaultIfEmpty("No MAC access lists."));
            return true;
        }
        if (_mode == 1 && (words is ["show", "vlan", "access-map"] or ["show", "vlan", "filter"]))
        {
            var output = new StringBuilder();
            TopologySwitchAcl.Append(output, config);
            response = output.ToString().TrimStart();
            return true;
        }
        if (_mode == 2 && words is ["mac", "access-list", "extended", var name])
        {
            name = name.ToUpperInvariant();
            if (remove) config.MacLists.Remove(name);
            else { config.MacLists.TryAdd(name, new()); _switchAclName = name; _mode = MacAclMode; }
        }
        else if (_mode == 3 && words is ["mac", "access-group", var binding, "in"])
        {
            if (!_state.Running.TryGetValue(_iface, out var port) || port.RoutedPort || _iface.StartsWith("Vlan", StringComparison.OrdinalIgnoreCase))
            { response = "% Apply a MAC ACL to a Layer 2 switchport."; return true; }
            if (remove)
            {
                if (config.MacPorts.GetValueOrDefault(_iface) == binding.ToUpperInvariant()) config.MacPorts.Remove(_iface);
            }
            else config.MacPorts[_iface] = binding.ToUpperInvariant();
        }
        else if (_mode == 2 && words is ["vlan", "access-map", var mapName, var sequence] && int.TryParse(sequence, out int order) && order > 0)
        {
            mapName = mapName.ToUpperInvariant();
            if (remove)
            {
                if (config.Maps.TryGetValue(mapName, out var map) && map.Remove(order) && map.Count == 0) config.Maps.Remove(mapName);
            }
            else
            {
                if (!config.Maps.TryGetValue(mapName, out var map)) config.Maps[mapName] = map = new();
                map.TryAdd(order, new());
                _switchAclName = mapName;
                _vlanMapSequence = order;
                _mode = VlanMapMode;
            }
        }
        else if (_mode == 2 && words is ["vlan", "filter", var filter, "vlan-list", var ids])
        {
            var vlans = new List<int>();
            foreach (string range in ids.Split(','))
            {
                var limits = range.Split('-');
                if (limits.Length > 2 || !int.TryParse(limits[0], out int first) || !int.TryParse(limits[^1], out int last) ||
                    first < 1 || last > 4094 || last < first)
                { response = "% Invalid VLAN list."; return true; }
                vlans.AddRange(Enumerable.Range(first, last - first + 1));
            }
            foreach (int vlan in vlans)
            {
                if (!remove) config.Vlans[vlan] = filter.ToUpperInvariant();
                else if (config.Vlans.GetValueOrDefault(vlan) == filter.ToUpperInvariant()) config.Vlans.Remove(vlan);
            }
        }
        else if (_mode == VlanMapMode && !remove && words is ["action", var action] && action is "forward" or "drop")
            config.Maps[_switchAclName][_vlanMapSequence].Forward = action == "forward";
        else if (_mode == VlanMapMode && !remove && words is ["match", var match, "address", var list] && match is "ip" or "ipv6" or "mac")
        {
            var entry = config.Maps[_switchAclName][_vlanMapSequence];
            entry.MatchType = match;
            entry.Acl = list.ToUpperInvariant();
        }
        else if (_mode == MacAclMode && words.Length != 0 && (words[0] is "permit" or "deny" || int.TryParse(words[0], out _)))
        {
            var entries = config.MacLists[_switchAclName];
            bool numbered = int.TryParse(words[0], out int number);
            if (remove)
            {
                if (!numbered || words.Length != 1) { response = "% Specify a MAC ACL sequence number."; return true; }
                entries.RemoveAll(rule => rule.Sequence == number);
            }
            else
            {
                int at = numbered ? 1 : 0;
                if (!numbered)
                {
                    int max = entries.Select(rule => rule.Sequence).DefaultIfEmpty(0).Max();
                    if (max > int.MaxValue - 10) { response = "% Specify a MAC ACL sequence number."; return true; }
                    number = max + 10;
                }
                if (number < 1 || words.Length <= at || words[at] is not ("permit" or "deny"))
                { response = "% Invalid MAC ACL sequence or action."; return true; }
                var rule = new TopologyMacRule { Sequence = number, Permit = words[at++] == "permit" };
                if (!Operand(words, ref at, out ulong source, out ulong sourceMask) ||
                    !Operand(words, ref at, out ulong destination, out ulong destinationMask))
                { response = "% Expected MAC address operands."; return true; }
                rule.Source = source;
                rule.SourceMask = sourceMask;
                rule.Destination = destination;
                rule.DestinationMask = destinationMask;
                if (at < words.Length)
                {
                    if (!Number(words[at++], out int type)) { response = "% Invalid EtherType."; return true; }
                    rule.EtherType = type;
                }
                if (at < words.Length)
                {
                    if (!Number(words[at++], out int wildcard)) { response = "% Invalid EtherType mask."; return true; }
                    rule.TypeMask = 65535 ^ wildcard;
                }
                if (at != words.Length) { response = "% Invalid MAC ACL entry."; return true; }
                entries.RemoveAll(entry => entry.Sequence == number);
                entries.Add(rule);
            }
        }
        else return false;
        ConfigurationChanged?.Invoke();
        return true;
    }

    private static bool Operand(string[] words, ref int at, out ulong mac, out ulong mask)
    {
        mac = mask = 0;
        if (at == words.Length) return false;
        string token = words[at++];
        if (token == "any") return true;
        bool host = token == "host";
        if (host && at == words.Length) return false;
        if (!TopologySwitchAcl.Mac(host ? words[at++] : token, out mac)) return false;
        if (host) { mask = 0xffffffffffff; return true; }
        if (at == words.Length || !TopologySwitchAcl.Mac(words[at++], out ulong wildcard)) return false;
        mask = 0xffffffffffff ^ wildcard;
        return true;
    }

    private static bool Number(string text, out int result) => text.StartsWith("0x", StringComparison.OrdinalIgnoreCase)
        ? int.TryParse(text[2..], NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out result) && result is >= 0 and <= 65535
        : int.TryParse(text, out result) && result is >= 0 and <= 65535;
}
