using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Runtime.CompilerServices;
using System.Text;

namespace CertExamStudio_V2._0;

public sealed class TopologyNat64Settings
{
    public bool Enabled { get; set; }
    public Dictionary<string, uint> Static { get; set; } = new();
    public string Acl { get; set; } = "";
    public uint Start { get; set; }
    public uint End { get; set; }
    public bool Overload { get; set; }
    public int Timeout { get; set; } = 300;
}

internal static class TopologyNat64
{
    internal const string Prefix = "64:ff9b::/96";
    private static readonly IPNetwork Network = IPNetwork.Parse(Prefix);
    internal static bool Embedded(IPAddress destination) => Network.Contains(destination);

    internal sealed record Binding(string Client, uint Address, string Protocol, int LocalPort, int GlobalPort)
    {
        internal DateTime Touched { get; set; } = DateTime.UtcNow;
    }

    private static readonly ConditionalWeakTable<TopologyNat64Settings, List<Binding>> State = new();
    internal static List<Binding> Bindings(TopologyNat64Settings settings) => State.GetOrCreateValue(settings);
    internal static void Expire(TopologyNat64Settings settings, List<Binding> bindings, DateTime now) =>
        bindings.RemoveAll(binding => now - binding.Touched >= TimeSpan.FromSeconds(settings.Timeout));

    internal static Binding? Allocate(TopologyDevice translator, IPAddress client, IPAddress destination,
        string protocol, int sourcePort, int destinationPort)
    {
        var settings = translator.Cli.RoutingFeatures.Nat64;
        string address = client.ToString();
        if (settings.Static.TryGetValue(address, out uint fixedAddress))
            return new(address, fixedAddress, protocol, sourcePort, sourcePort);
        if (settings.Acl.Length == 0 || !TopologyIpv6AccessLists.MatchesPolicy(translator, settings.Acl,
            protocol, client, destination, sourcePort, destinationPort, protocol == "icmp" ? 128 : null)) return null;
        var bindings = Bindings(settings);
        lock (bindings)
        {
            DateTime now = DateTime.UtcNow;
            Expire(settings, bindings, now);
            var existing = bindings.FirstOrDefault(entry => entry.Client == address &&
                (!settings.Overload || (entry.Protocol == protocol && entry.LocalPort == sourcePort)));
            if (existing != null)
            {
                existing.Touched = now;
                return settings.Overload ? existing : existing with { Protocol = protocol, LocalPort = sourcePort, GlobalPort = sourcePort };
            }
            var reserved = settings.Static.Values.ToHashSet();
            for (ulong candidate = settings.Start; candidate <= settings.End; candidate++)
            {
                uint global = (uint)candidate;
                if (reserved.Contains(global)) continue;
                if (!settings.Overload && bindings.Any(entry => entry.Address == global)) continue;
                int port = sourcePort;
                if (settings.Overload)
                {
                    var used = bindings.Where(entry => entry.Address == global && entry.Protocol == protocol)
                        .Select(entry => entry.GlobalPort).ToHashSet();
                    if (used.Contains(port))
                    {
                        port = 1024;
                        while (port <= 65535 && used.Contains(port)) port++;
                        if (port > 65535) continue;
                    }
                }
                var binding = new Binding(address, global, protocol, sourcePort, port) { Touched = now };
                bindings.Add(binding);
                return binding;
            }
            return null;
        }
    }

    internal static void Append(StringBuilder output, TopologyNat64Settings settings)
    {
        if (settings.Enabled) output.Append("\nnat64 prefix stateful ").Append(Prefix);
        foreach (var (client, address) in settings.Static.OrderBy(entry => entry.Key))
            output.Append($"\nnat64 v6v4 static {client} {TopologyStaticRouting.Format(address)}");
        if (settings.Acl.Length != 0)
            output.Append($"\nnat64 v6v4 list {settings.Acl} pool {TopologyStaticRouting.Format(settings.Start)} " +
                TopologyStaticRouting.Format(settings.End) + (settings.Overload ? " overload" : ""));
        if (settings.Timeout != 300) output.Append($"\nnat64 translation timeout {settings.Timeout}");
    }
}

public sealed partial class TopologyCliEngine
{
    private IEnumerable<string[]> Nat64Grammar(int mode)
    {
        if (_device.Kind != "Router" || IsNxos) yield break;
        string[] forms = mode switch
        {
            1 => new[] { "show nat64 translations", "clear nat64 translations" },
            2 => new[] { "nat64 prefix stateful <ipv6-prefix>", "no nat64 prefix stateful <ipv6-prefix>",
                "nat64 v6v4 static <ipv6-address> <ipv4>", "no nat64 v6v4 static <ipv6-address> <ipv4>",
                "nat64 v6v4 list <name> pool <ipv4> <ipv4>", "nat64 v6v4 list <name> pool <ipv4> <ipv4> overload",
                "no nat64 v6v4 list <name>", "nat64 translation timeout <seconds>" },
            3 => new[] { "nat64 enable", "no nat64 enable" },
            _ => Array.Empty<string>()
        };
        foreach (string form in forms) yield return form.Split(' ');
    }

    private bool ExecuteNat64(string[] tokens, out string response)
    {
        response = "";
        if (_device.Kind != "Router" || IsNxos || !tokens.Contains("nat64")) return false;
        var settings = _state.RoutingFeatures.Nat64;
        var bindings = TopologyNat64.Bindings(settings);
        bool remove = tokens[0] == "no";
        var words = remove ? tokens[1..] : tokens;
        lock (bindings)
        {
            switch (words)
            {
                case ["show", "nat64", "translations"] when _mode == 1:
                    TopologyNat64.Expire(settings, bindings, DateTime.UtcNow);
                    response = string.Join("\n", settings.Static.Select(entry =>
                        $"static {entry.Key} -> {TopologyStaticRouting.Format(entry.Value)}").Concat(bindings.Select(entry =>
                        settings.Overload ? $"{entry.Protocol} {entry.Client} [{entry.LocalPort}] -> " +
                            $"{TopologyStaticRouting.Format(entry.Address)} [{entry.GlobalPort}]" :
                            $"dynamic {entry.Client} -> {TopologyStaticRouting.Format(entry.Address)}"))
                        .DefaultIfEmpty("No NAT64 translations."));
                    return true;
                case ["clear", "nat64", "translations"] when _mode == 1:
                    bindings.Clear();
                    return true;
                case ["nat64", "enable"] when _mode == 3:
                    _state.Running[_iface].Nat64Enabled = !remove;
                    break;
                case ["nat64", "prefix", "stateful", var prefix] when _mode == 2:
                    if (!TopologyIpv6StaticForwarding.Prefix(prefix, out var normalized) || normalized != TopologyNat64.Prefix)
                    {
                        response = "% Use the supported NAT64 prefix 64:ff9b::/96.";
                        return true;
                    }
                    settings.Enabled = !remove;
                    break;
                case ["nat64", "v6v4", "static", var client, var address] when _mode == 2:
                    if (!TopologyIpv6StaticForwarding.Unicast(client, out var ip6) ||
                        !TopologyStaticRouting.ParseIp(address, out uint global) || global == 0 ||
                        !remove && settings.Static.Any(entry => entry.Key != ip6.ToString() && entry.Value == global))
                    {
                        response = "% Invalid or duplicate static NAT64 mapping.";
                        return true;
                    }
                    if (remove && settings.Static.GetValueOrDefault(ip6.ToString()) == global) settings.Static.Remove(ip6.ToString());
                    if (!remove) settings.Static[ip6.ToString()] = global;
                    break;
                case ["nat64", "v6v4", "list", var acl, "pool", var start, var end, ..] when _mode == 2 && !remove:
                    if (!TopologyStaticRouting.ParseIp(start, out uint first) || !TopologyStaticRouting.ParseIp(end, out uint last) ||
                        first == 0 || last < first || last - first > 1023)
                    {
                        response = "% Specify an ordered NAT64 pool containing up to 1024 addresses.";
                        return true;
                    }
                    settings.Acl = acl;
                    settings.Start = first;
                    settings.End = last;
                    settings.Overload = words.Length == 8;
                    break;
                case ["nat64", "v6v4", "list", var acl] when _mode == 2 && remove:
                    if (!settings.Acl.Equals(acl, StringComparison.OrdinalIgnoreCase)) return true;
                    settings.Acl = "";
                    break;
                case ["nat64", "translation", "timeout", var timeout] when _mode == 2 && !remove:
                    if (!int.TryParse(timeout, out int seconds) || seconds < 1)
                    {
                        response = "% Specify a positive translation timeout.";
                        return true;
                    }
                    settings.Timeout = seconds;
                    ConfigurationChanged?.Invoke();
                    return true;
                default:
                    return false;
            }
            bindings.Clear();
        }
        ConfigurationChanged?.Invoke();
        return true;
    }
}
