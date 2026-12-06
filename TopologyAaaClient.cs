using System;
using System.Collections.Generic;
using System.Linq;
using System.Runtime.CompilerServices;
using System.Text;

namespace CertExamStudio_V2._0;

public sealed class TopologyAaaClientServer
{
    public string Protocol { get; set; } = "";
    public string Address { get; set; } = "";
    public string Key { get; set; } = "";
}

internal static class TopologyAaa
{
    internal static string? ListName(TopologyDevice device, TopologyLineSettings line)
    {
        var settings = device.Cli.Management;
        if (!settings.AaaEnabled) return null;
        return line.AaaLogin.Length != 0 ? line.AaaLogin : settings.AaaLoginLists.ContainsKey("default") ? "default" : null;
    }

    internal static bool Local(TopologyDevice device, string username, string password, out int privilege)
    {
        privilege = 1;
        if (!device.Cli.Management.Users.TryGetValue(username, out var user) ||
            !TopologyCredential.Verify(password, user.Secret)) return false;
        privilege = user.Privilege;
        return true;
    }

    internal static TopologyDevice? Server(NetworkTopologyData? topology, TopologyDevice device, TopologyAaaClientServer entry)
    {
        if (topology == null) return null;
        var hop = TopologyStaticRouting.FirstHop(device, topology, entry.Address);
        if (!hop.HasValue || !device.Cli.Running.TryGetValue(hop.Value.SourcePort, out var nic)) return null;
        bool tacacs = entry.Protocol == "tacacs+";
        TopologyDevice? server = null;
        bool reachable = TopologyStaticRouting.CanFlow(device, topology, entry.Address, tacacs ? "tcp" : "udp", 49152,
            tacacs ? 49 : 1812, captureLabel: "Simulated AAA", accepts: (candidate, _) =>
            {
                var settings = candidate.Cli.AaaServer;
                if (!TopologyAaaServer.Supported(candidate) || !TopologyDevicePower.Ready(candidate) ||
                    (tacacs ? settings.Profile != TopologyAaaServerProfile.TacacsPlus :
                        settings.Profile is not (TopologyAaaServerProfile.Radius or TopologyAaaServerProfile.MicrosoftNps)) ||
                    !settings.Clients.TryGetValue(nic.Address, out var key) || !TopologyCredential.Verify(entry.Key, key))
                    return false;
                server = candidate;
                return true;
            });
        return reachable ? server : null;
    }

    internal static bool Authenticate(NetworkTopologyData? topology, TopologyDevice device, string list,
        string username, string password, out int privilege, out string method)
    {
        privilege = 1;
        method = "";
        var config = device.Cli.Management;
        if (!config.AaaLoginLists.TryGetValue(list, out var methods)) return false;
        foreach (string attempt in methods)
        {
            if (attempt == "local")
            {
                method = "local";
                return Local(device, username, password, out privilege);
            }
            foreach (var entry in config.AaaServers.Where(x => x.Protocol == attempt))
            {
                var server = Server(topology, device, entry);
                if (server == null) continue;
                var settings = server.Cli.AaaServer;
                method = $"{attempt} {entry.Address}";
                if (!VerifyServerUser(settings, username, password, out int userPrivilege))
                    return false;
                if (config.AaaExecAuthorization == attempt) privilege = userPrivilege;
                return true;
            }
        }
        return false;
    }

    internal static bool VerifyServerUser(TopologyAaaServerSettings settings, string username, string password,
        out int privilege)
    {
        privilege = 1;
        if (!settings.Users.TryGetValue(username, out var user) || !TopologyCredential.Verify(password, user.Secret) ||
            settings.Profile == TopologyAaaServerProfile.MicrosoftNps && !settings.PolicyUsers.Contains(username))
            return false;
        privilege = user.Privilege;
        return true;
    }

    private static readonly ConditionalWeakTable<TopologyDevice, Queue<string>> Accounting = new();
    internal static string History(TopologyDevice device)
    {
        if (!Accounting.TryGetValue(device, out var rows)) return "No AAA accounting records.";
        lock (rows) return string.Join("\n", rows);
    }

    internal static Action? StartAccounting(NetworkTopologyData topology, TopologyDevice device, string user, int slot)
    {
        string protocol = device.Cli.Management.AaaExecAccounting;
        if (protocol.Length == 0) return null;
        var server = device.Cli.Management.AaaServers.Where(entry => entry.Protocol == protocol)
            .Select(entry => Server(topology, device, entry)).FirstOrDefault(candidate => candidate != null);
        if (server == null) return null;
        string session = Guid.NewGuid().ToString("N")[..8];
        void Record(string status)
        {
            string row = $"{DateTime.UtcNow:O}  {status}  {session}  {device.DisplayHostname}  vty {slot}  {user}  {server.DisplayHostname}";
            foreach (var endpoint in new[] { device, server })
            {
                var queue = Accounting.GetOrCreateValue(endpoint);
                lock (queue)
                {
                    queue.Enqueue(row);
                    if (queue.Count > 200) queue.Dequeue();
                }
            }
        }
        Record("START");
        return () => Record("STOP");
    }
}

public sealed partial class TopologyCliEngine
{
    private static IEnumerable<string[]> AaaGrammar(int mode)
    {
        if (mode == 8)
        {
            yield return "login authentication <name>".Split(' ');
            yield return "no login authentication".Split(' ');
            yield break;
        }

        yield return "aaa new-model".Split(' ');
        yield return "no aaa new-model".Split(' ');
        yield return "aaa authentication login <name> local".Split(' ');
        yield return "no aaa authentication login <name>".Split(' ');
        foreach (var (group, server) in new[] { ("tacacs+", "tacacs-server"), ("radius", "radius-server") })
        {
            yield return $"aaa authentication login <name> group {group}".Split(' ');
            yield return $"aaa authentication login <name> group {group} local".Split(' ');
            yield return $"{server} host <ipv4> key <password>".Split(' ');
            yield return $"no {server} host <ipv4>".Split(' ');
            yield return $"aaa authorization exec default group {group}".Split(' ');
            yield return $"aaa accounting exec default start-stop group {group}".Split(' ');
        }
        yield return "no aaa authorization exec default".Split(' ');
        yield return "no aaa accounting exec default".Split(' ');
    }

    private bool ExecuteAaa(string[] words, out string output)
    {
        output = "";
        var config = _state.Management;
        if (words is ["show", "aaa", ..] && (_mode == 1 || _mode == 0))
        {
            if (words.Length == 3) { output = TopologyAaa.History(_device); return true; }
            var rows = new List<string> { $"AAA new-model: {(config.AaaEnabled ? "enabled" : "disabled")}" };
            rows.AddRange(config.AaaLoginLists.OrderBy(pair => pair.Key)
                .Select(pair => $"Login list {pair.Key}: {string.Join(" -> ", pair.Value)}"));
            rows.AddRange(_state.Lines.Where(line => line.Value.AaaLogin.Length != 0).OrderBy(line => line.Key)
                .Select(line => $"{line.Key}: {line.Value.AaaLogin}"));
            rows.AddRange(config.AaaServers.Select(server => $"Server {server.Protocol}: {server.Address}"));
            if (config.AaaExecAuthorization.Length != 0) rows.Add($"EXEC authorization: {config.AaaExecAuthorization}");
            if (config.AaaExecAccounting.Length != 0) rows.Add($"EXEC accounting: {config.AaaExecAccounting}");
            output = string.Join("\n", rows);
            return true;
        }
        if (_mode != 2) return false;
        switch (words)
        {
            case ["aaa", "new-model"]: config.AaaEnabled = true; break;
            case ["no", "aaa", "new-model"]: config.AaaEnabled = false; break;
            case ["aaa", "authentication", "login", var name, "local"]:
                config.AaaLoginLists[name] = new[] { "local" }; break;
            case ["aaa", "authentication", "login", var name, "group", var group, ..]:
                config.AaaLoginLists[name] = words.Length == 7 ? new[] { group, "local" } : new[] { group }; break;
            case ["no", "aaa", "authentication", "login", var name]:
                if (_state.Lines.Values.Concat(config.VtyLines.Values).Any(line => line.AaaLogin == name))
                { output = "% Detach the login list from its lines first."; return true; }
                config.AaaLoginLists.Remove(name); break;
            case ["aaa", "authorization", "exec", "default", "group", var group]:
                config.AaaExecAuthorization = group; break;
            case ["aaa", "accounting", "exec", "default", "start-stop", "group", var group]:
                config.AaaExecAccounting = group; break;
            case ["no", "aaa", "authorization", "exec", "default"]: config.AaaExecAuthorization = ""; break;
            case ["no", "aaa", "accounting", "exec", "default"]: config.AaaExecAccounting = ""; break;
            case ["tacacs-server" or "radius-server", "host", var ip, "key", var key]:
                if (!TopologyDhcpServer.Unicast(ip, out uint address))
                { output = "% Enter a valid server IPv4 address."; return true; }
                string protocol = words[0] == "tacacs-server" ? "tacacs+" : "radius";
                ip = TopologyStaticRouting.Format(address);
                var entry = config.AaaServers.FirstOrDefault(server => server.Protocol == protocol && server.Address == ip);
                if (entry == null) config.AaaServers.Add(new() { Protocol = protocol, Address = ip, Key = key });
                else entry.Key = key;
                break;
            case ["no", "tacacs-server" or "radius-server", "host", var ip]:
                config.AaaServers.RemoveAll(entry => entry.Protocol == (words[1] == "tacacs-server" ? "tacacs+" : "radius")
                    && TopologyIpv4Canonical.Equal(entry.Address, ip)); break;
            default: return false;
        }
        ConfigurationChanged?.Invoke();
        return true;
    }

    private static void AppendAaaConfig(StringBuilder output, TopologyManagementSettings config)
    {
        if (config.AaaEnabled) output.Append("\naaa new-model");
        foreach (var (name, methods) in config.AaaLoginLists.OrderBy(pair => pair.Key))
            output.Append("\naaa authentication login ").Append(name).Append(' ')
                .Append(string.Join(" ", methods.Select(method => method == "local" ? method : "group " + method)));
        foreach (var entry in config.AaaServers)
            output.Append(entry.Protocol == "radius" ? "\nradius-server host " : "\ntacacs-server host ")
                .Append(entry.Address).Append(" key ").Append(entry.Key);
        if (config.AaaExecAuthorization.Length > 0)
            output.Append("\naaa authorization exec default group ").Append(config.AaaExecAuthorization);
        if (config.AaaExecAccounting.Length > 0)
            output.Append("\naaa accounting exec default start-stop group ").Append(config.AaaExecAccounting);
    }
}
