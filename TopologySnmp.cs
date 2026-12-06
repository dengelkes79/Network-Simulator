using System;
using System.Collections.Generic;
using System.Linq;
using System.Runtime.CompilerServices;
using System.Text;

namespace CertExamStudio_V2._0;

public sealed record TopologySnmpUser(string Group, string Authentication, string Privacy);

public sealed class TopologySnmpSettings
{
    public Dictionary<string, string> Views { get; set; } = new();
    public Dictionary<string, string> Groups { get; set; } = new();
    public Dictionary<string, TopologySnmpUser> Users { get; set; } = new();
    internal bool Configured => Views.Count + Groups.Count + Users.Count > 0;

    internal void Append(StringBuilder config)
    {
        foreach (var (name, subtree) in Views.OrderBy(entry => entry.Key))
            config.Append($"\nsnmp-server view {name} {subtree} included");
        foreach (var (name, view) in Groups.OrderBy(entry => entry.Key))
            config.Append($"\nsnmp-server group {name} v3 priv read {view}");
        // USM user passphrases are never displayed in running or startup configuration.
    }
}

internal static class TopologySnmp
{
    private const string UptimeOid = "1.3.6.1.2.1.1.3.0";
    internal const string Usage = "snmpget -v3 -l authPriv -u <user> -a SHA -A <auth> -x AES -X <privacy> <agent-ip> <oid>";
    private sealed record BootClock(long Start);
    private static readonly ConditionalWeakTable<TopologyDevice, BootClock> Boots = new();
    internal static bool IsPollCommand(string command) =>
        command.Split((char[]?)null, 2, StringSplitOptions.RemoveEmptyEntries).FirstOrDefault()
            ?.Equals("snmpget", StringComparison.OrdinalIgnoreCase) == true;

    internal static void ResetClock(TopologyDevice device)
    {
        Boots.Remove(device);
        Boots.Add(device, new(Environment.TickCount64));
    }

    internal static string Poll(NetworkTopologyData topology, TopologyDevice manager, IReadOnlyList<string> args)
    {
        var options = new Dictionary<string, string>(StringComparer.Ordinal);
        int i = 0;
        while (i < args.Count && args[i].StartsWith('-'))
        {
            string option = args[i++];
            if (option == "-v3")
            {
                if (!options.TryAdd(option, "")) return Usage;
                continue;
            }
            if (option is not ("-l" or "-u" or "-a" or "-A" or "-x" or "-X" or "-t" or "-r") ||
                i >= args.Count || !options.TryAdd(option, args[i++])) return Usage;
        }
        if (args.Count - i != 2 || !options.ContainsKey("-v3") ||
            !options.TryGetValue("-u", out string? name) ||
            !options.TryGetValue("-l", out string? level) || level is not ("authPriv" or "authNoPriv") ||
            !string.Equals(options.GetValueOrDefault("-a"), "SHA", StringComparison.OrdinalIgnoreCase) ||
            !options.TryGetValue("-A", out string? auth) ||
            (level == "authPriv" && (!string.Equals(options.GetValueOrDefault("-x"), "AES", StringComparison.OrdinalIgnoreCase) ||
                !options.ContainsKey("-X")))) return Usage;

        TopologyDevice? agent = null;
        bool reachable = TopologyStaticRouting.CanFlow(manager, topology, args[i], "udp", 49152, 161,
            count: true, captureLabel: "Simulated SNMPv3", accepts: (device, _) =>
            {
                if (!TopologyDevicePower.Ready(device) || !device.Cli.RoutingFeatures.Snmp.Configured) return false;
                agent = device;
                return true;
            });
        if (!reachable || agent == null) return "SNMPv3 request timed out.";
        var snmp = agent.Cli.RoutingFeatures.Snmp;
        if (level != "authPriv" || !snmp.Users.TryGetValue(name, out var user) ||
            !TopologyCredential.Verify(auth, user.Authentication) ||
            !TopologyCredential.Verify(options["-X"], user.Privacy) ||
            !snmp.Groups.TryGetValue(user.Group, out string? view) || !snmp.Views.TryGetValue(view, out string? subtree))
            return "SNMPv3 access denied.";
        string oid = args[i + 1].TrimStart('.');
        if (oid != UptimeOid || (oid != subtree && !oid.StartsWith(subtree + ".", StringComparison.Ordinal)))
            return "SNMPv3: No Such Object in the configured read view.";
        long start = Boots.GetValue(agent, _ => new(Environment.TickCount64)).Start;
        long ticks = (Environment.TickCount64 - start) / 10;
        return $"{UptimeOid} = Timeticks: ({ticks}) (simulated SNMPv3 authPriv)";
    }
}

public sealed partial class TopologyCliEngine
{
    private IEnumerable<string[]> SnmpGrammar(int mode)
    {
        if (IsNxos || _device.Kind is not ("Router" or "Switch" or "Layer3Switch")) yield break;
        if (mode == 1)
        {
            yield return "show snmp group".Split(' ');
            yield return "show snmp user".Split(' ');
        }
        if (mode == 2)
        {
            yield return "snmp-server view <name> <subtree> included".Split(' ');
            yield return "snmp-server group <name> v3 priv read <view>".Split(' ');
            yield return "snmp-server user <name> <group> v3 auth sha <auth> priv aes 128 <privacy>".Split(' ');
            foreach (string type in new[] { "view", "group", "user" })
                yield return new[] { "no", "snmp-server", type, "<name>" };
        }
    }

    private bool TrySnmp(string[] tokens, out string result)
    {
        result = "";
        var config = _state.RoutingFeatures.Snmp;
        var words = tokens[0] == "do" ? tokens[1..] : tokens;
        if (words is ["show", "snmp", "group"])
        {
            result = config.Groups.Count == 0 ? "No SNMPv3 groups configured." :
                string.Join("\n", config.Groups.Select(x => $"Group: {x.Key}  Security: authPriv  Read view: {x.Value}"));
            return true;
        }
        if (words is ["show", "snmp", "user"])
        {
            result = config.Users.Count == 0 ? "No SNMPv3 users configured." :
                string.Join("\n", config.Users.Select(x => $"User: {x.Key}  Group: {x.Value.Group}  Auth: SHA  Privacy: AES-128"));
            return true;
        }
        if (_mode != 2 || !words.Contains("snmp-server")) return false;
        switch (words)
        {
            case ["snmp-server", "view", var name, var subtree, "included"]:
                string oid = subtree.Equals("iso", StringComparison.OrdinalIgnoreCase) ? "1" : subtree.TrimStart('.');
                if (oid.Split('.').Any(part => !uint.TryParse(part, out _)))
                    result = "% Enter iso or a numerical OID subtree.";
                else config.Views[name] = oid;
                break;
            case ["snmp-server", "group", var group, "v3", "priv", "read", var view]:
                if (!config.Views.ContainsKey(view)) result = "% Configure the read view first.";
                else config.Groups[group] = view;
                break;
            case ["snmp-server", "user", var user, var userGroup, "v3", "auth", "sha", var auth, "priv", "aes", "128", var privacy]:
                if (!config.Groups.ContainsKey(userGroup)) result = "% Configure the SNMPv3 group first.";
                else if (auth.Length is < 8 or > 128 || privacy.Length is < 8 or > 128)
                    result = "% Enter authentication and privacy passphrases of 8–128 characters.";
                else config.Users[user] = new(userGroup, TopologyCredential.Encode(auth), TopologyCredential.Encode(privacy));
                break;
            case ["no", "snmp-server", "view", var name]: config.Views.Remove(name); break;
            case ["no", "snmp-server", "group", var name]: config.Groups.Remove(name); break;
            case ["no", "snmp-server", "user", var name]: config.Users.Remove(name); break;
            default: return false;
        }
        if (result.Length == 0) ConfigurationChanged?.Invoke();
        return true;
    }
}
