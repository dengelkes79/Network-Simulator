using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Text;
using System.Runtime.CompilerServices;
using System.Threading;

namespace CertExamStudio_V2._0;

public sealed record TopologyIpv6AclEntry(int Sequence, bool Permit, string Protocol, string Source, string Destination,
    int? SourcePort = null, int? DestinationPort = null, int? IcmpType = null)
{
    internal string Text => $"{Sequence} {(Permit ? "permit" : "deny")} {Protocol} {Operand(Source)}{Port(SourcePort)} " +
        $"{Operand(Destination)}{Port(DestinationPort)}" + (IcmpType is int type ? $" {type}" : "");
    private static string Port(int? port) => port is int number ? $" eq {number}" : "";
    private static string Operand(string prefix) => prefix == "::/0" ? "any" : prefix;
}

internal static class TopologyIpv6AccessLists
{
    private sealed class Counter { internal long Value; }
    private static readonly ConditionalWeakTable<TopologyIpv6AclEntry, Counter> Counters = new();

    internal static long Hits(TopologyIpv6AclEntry entry) =>
        Counters.TryGetValue(entry, out var counter) ? Interlocked.Read(ref counter.Value) : 0;

    internal static bool Permit(TopologyDevice device, string port, bool ingress, string protocol, IPAddress source, IPAddress destination,
        int? sourcePort = null, int? destinationPort = null, int? icmpType = null, bool count = true)
    {
        var config = device.Cli.Running.GetValueOrDefault(port);
        string? name = ingress ? config?.Ipv6InboundAcl : config?.Ipv6OutboundAcl;
        if (string.IsNullOrEmpty(name)) return true;
        var lists = device.Cli.RoutingFeatures.Ipv6AccessLists;
        if (!lists.TryGetValue(name.ToUpperInvariant(), out var entries) || entries.Count == 0) return true;
        var match = Match(entries, protocol, source, destination, sourcePort, destinationPort, icmpType);
        if (match == null) return false;
        if (count) Interlocked.Increment(ref Counters.GetOrCreateValue(match).Value);
        return match.Permit;
    }

    internal static bool MatchesPolicy(TopologyDevice device, string name, string protocol, IPAddress source,
        IPAddress destination, int? sourcePort, int? destinationPort, int? icmpType) =>
        device.Cli.RoutingFeatures.Ipv6AccessLists.TryGetValue(name.ToUpperInvariant(), out var entries) &&
        Match(entries, protocol, source, destination, sourcePort, destinationPort, icmpType)?.Permit == true;

    private static TopologyIpv6AclEntry? Match(IEnumerable<TopologyIpv6AclEntry> entries, string protocol,
        IPAddress source, IPAddress destination, int? sourcePort, int? destinationPort, int? icmpType) =>
        entries.OrderBy(rule => rule.Sequence).FirstOrDefault(entry =>
            (entry.Protocol == "ipv6" || entry.Protocol == protocol) &&
            IPNetwork.TryParse(entry.Source, out var sourcePrefix) && sourcePrefix.Contains(source) &&
            IPNetwork.TryParse(entry.Destination, out var destinationPrefix) && destinationPrefix.Contains(destination) &&
            (entry.SourcePort == null || entry.SourcePort == sourcePort) &&
            (entry.DestinationPort == null || entry.DestinationPort == destinationPort) &&
            (entry.IcmpType == null || entry.IcmpType == icmpType));

    internal static void Append(StringBuilder output, Dictionary<string, List<TopologyIpv6AclEntry>> lists)
    {
        foreach (var (name, entries) in lists.OrderBy(list => list.Key))
        {
            output.Append($"\nipv6 access-list {name}");
            foreach (var entry in entries.OrderBy(rule => rule.Sequence)) output.Append("\n ").Append(entry.Text);
            output.Append("\n!");
        }
    }
}

public sealed partial class TopologyCliEngine
{
    private const int Ipv6AclMode = 45;
    private string _ipv6AclName = "";

    private static IEnumerable<string[]> Ipv6AclGrammar(int mode)
    {
        var forms = mode switch
        {
            1 => new[] { "show ipv6 access-list", "show ipv6 access-list <name>" },
            2 => new[] { "ipv6 access-list <name>", "no ipv6 access-list <name>" },
            3 => new[] { "ipv6 traffic-filter <name> in", "ipv6 traffic-filter <name> out",
                "no ipv6 traffic-filter <name> in", "no ipv6 traffic-filter <name> out" },
            Ipv6AclMode => new[] { "exit", "end", "no <sequence>" },
            _ => Array.Empty<string>()
        };
        foreach (string form in forms) yield return form.Split(' ');
        if (mode != Ipv6AclMode) yield break;

        foreach (string action in new[] { "permit", "deny" })
        foreach (string source in new[] { "any", "host <ipv6-address>", "<ipv6-prefix>" })
        foreach (string destination in new[] { "any", "host <ipv6-address>", "<ipv6-prefix>" })
        foreach (string sourcePort in new[] { "", " eq <port>" })
        foreach (string destinationQualifier in new[] { "", " eq <port>", " <icmp-type>" })
        {
            var rule = $"{action} <protocol> {source}{sourcePort} {destination}{destinationQualifier}".Split(' ');
            yield return rule;
            yield return rule.Prepend("<sequence>").ToArray();
        }
    }

    private bool ExecuteIpv6Acl(string[] tokens, out string response)
    {
        response = "";
        var lists = _state.RoutingFeatures.Ipv6AccessLists;
        bool remove = tokens[0] == "no";
        var words = remove ? tokens[1..] : tokens;
        if (_mode == 1 && words is ["show", "ipv6", "access-list", ..])
        {
            var lines = lists.Where(list => words.Length == 3 || list.Key.Equals(words[3], StringComparison.OrdinalIgnoreCase))
                .OrderBy(list => list.Key).SelectMany(list => new[] { $"IPv6 access list {list.Key}" }
                    .Concat(list.Value.OrderBy(entry => entry.Sequence).Select(entry => $"  {entry.Text} ({TopologyIpv6AccessLists.Hits(entry)} matches)")));
            response = string.Join("\n", lines.DefaultIfEmpty("No matching IPv6 access lists."));
            return true;
        }
        if (_mode == 2 && words is ["ipv6", "access-list", var name])
        {
            if (!ValidAclName(name)) { response = "% Specify a named IPv6 access list."; return true; }
            name = name.ToUpperInvariant();
            if (remove) lists.Remove(name);
            else { lists.TryAdd(name, new()); _ipv6AclName = name; _mode = Ipv6AclMode; }
        }
        else if (_mode == 3 && words is ["ipv6", "traffic-filter", var filter, var direction])
        {
            if (!ValidAclName(filter)) { response = "% Specify a named IPv6 access list."; return true; }
            var port = _state.Running[_iface];
            string current = direction == "in" ? port.Ipv6InboundAcl : port.Ipv6OutboundAcl;
            if (!remove || current.Equals(filter, StringComparison.OrdinalIgnoreCase))
            {
                string value = remove ? "" : filter.ToUpperInvariant();
                if (direction == "in") port.Ipv6InboundAcl = value;
                else port.Ipv6OutboundAcl = value;
            }
        }
        else if (_mode == Ipv6AclMode && (words[0] is "permit" or "deny" || int.TryParse(words[0], out _)))
        {
            var entries = lists[_ipv6AclName];
            bool explicitSequence = int.TryParse(words[0], out int sequence);
            if (remove)
            {
                if (words.Length != 1 || !explicitSequence || sequence < 1) { response = "% Specify an IPv6 ACL sequence number."; return true; }
                entries.RemoveAll(rule => rule.Sequence == sequence);
            }
            else
            {
                if (!explicitSequence)
                {
                    int last = entries.Select(rule => rule.Sequence).DefaultIfEmpty(0).Max();
                    if (last > int.MaxValue - 10) { response = "% Specify an unused sequence number."; return true; }
                    sequence = last + 10;
                }
                int index = explicitSequence ? 1 : 0;
                if (words.Length < index + 4) { response = "% Incomplete IPv6 ACL entry."; return true; }
                string action = words[index++];
                string protocol = words[index++].ToLowerInvariant();
                if (sequence < 1 || action is not ("permit" or "deny") || protocol is not ("ipv6" or "icmp" or "tcp" or "udp") ||
                    !ReadAclPrefix(words, ref index, out string source) ||
                    !ReadAclPort(words, ref index, protocol, out int? sourcePort) ||
                    !ReadAclPrefix(words, ref index, out string destination) ||
                    !ReadAclPort(words, ref index, protocol, out int? destinationPort) ||
                    !ReadIcmpType(words, ref index, protocol, out int? icmpType) || index != words.Length)
                { response = "% Specify a valid IPv6 ACL protocol, source, and destination."; return true; }
                if (entries.Any(entry => entry.Sequence == sequence))
                { response = "% IPv6 ACL sequence already exists."; return true; }
                entries.Add(new(sequence, action == "permit", protocol, source, destination, sourcePort, destinationPort, icmpType));
            }
        }
        else return false;
        ConfigurationChanged?.Invoke();
        return true;
    }

    private static bool ReadAclPort(string[] words, ref int index, string protocol, out int? port)
    {
        port = null;
        if (index >= words.Length || words[index] != "eq") return true;
        if (protocol is not ("tcp" or "udp") || index + 1 >= words.Length ||
            !int.TryParse(words[index + 1], out int value) || value is < 0 or > 65535) return false;
        index += 2;
        port = value;
        return true;
    }

    private static bool ReadIcmpType(string[] words, ref int index, string protocol, out int? type)
    {
        type = null;
        if (index == words.Length) return true;
        if (protocol != "icmp") return false;
        string token = words[index++];
        int value = token.ToLowerInvariant() switch
        {
            "echo-request" => 128, "echo-reply" => 129, "time-exceeded" => 3,
            "nd-ns" => 135, "nd-na" => 136,
            _ => int.TryParse(token, out int number) ? number : -1
        };
        if (value is < 0 or > 255) return false;
        type = value;
        return true;
    }

    private static bool ValidAclName(string name) => name.Length is > 0 and <= 64 && char.IsLetter(name[0]) &&
        name.All(ch => char.IsLetterOrDigit(ch) || ch is '-' or '_');

    private static bool ReadAclPrefix(string[] words, ref int index, out string prefix)
    {
        prefix = "";
        if (index >= words.Length) return false;
        string value = words[index++];
        if (value == "any") { prefix = "::/0"; return true; }
        if (value == "host")
        {
            if (index >= words.Length) return false;
            value = words[index++] + "/128";
        }
        if (!IPNetwork.TryParse(value, out var network) ||
            network.BaseAddress.AddressFamily != System.Net.Sockets.AddressFamily.InterNetworkV6) return false;
        prefix = network.ToString();
        return true;
    }
}
