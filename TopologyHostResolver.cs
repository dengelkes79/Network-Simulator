using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;

namespace CertExamStudio_V2._0;

// Local host entries take priority over simulated DNS. No host computer resolver
// is used, and local mappings never turn a router into a DNS server.
internal static class TopologyHostResolver
{
    internal static bool Name(string text, out string name)
    {
        name = text.EndsWith('.') ? text[..^1] : text;
        if (name.Length is < 1 or > 253 || name.All(c => char.IsAsciiDigit(c) || c == '.')) return false;
        foreach (string label in name.Split('.'))
            if (label.Length is < 1 or > 63 || label[0] == '-' || label[^1] == '-' ||
                label.Any(c => !char.IsAsciiLetterOrDigit(c) && c is not ('-' or '_'))) return false;
        name = name.ToLowerInvariant(); return true;
    }
    internal static bool Address(string text) => TopologyStaticRouting.ParseIp(text, out uint ip) &&
        (ip >> 24) is > 0 and < 224;
    internal static bool TryResolve(TopologyDevice device, string destination, out string address, out string error, NetworkTopologyData? topology=null)
    {
        address = ""; error = "";
        if (TopologyStaticRouting.ParseIp(destination, out _)) { address = destination; return true; }
        if (!Name(destination, out string name)) { error = "% Invalid IPv4 address or host name."; return false; }
        var names = new List<string> { name };
        if (!destination.EndsWith('.') && !name.Contains('.') && Name(device.Cli.Management.DomainName, out string domain)) names.Add(name + "." + domain);
        foreach (string candidate in names)
        {
            var hosts = device.Cli.Hosts.FirstOrDefault(h => string.Equals(h.Key, candidate, StringComparison.OrdinalIgnoreCase)).Value;
            string? first = hosts?.FirstOrDefault(Address);
            if (first != null) { address = first; return true; }
        }
        if(device.Cli.DomainLookupEnabled && topology!=null && TopologyDhcpServer.Dns(device).Length>0)
        {
            foreach(string candidate in names)
                if(TopologyDnsServer.Query(topology,device,candidate,TopologyDhcpServer.Dns(device),false,out address,out error))return true;
            return false;
        }
        // Static entries remain usable when external DNS lookup is disabled.
        error = "% Unknown host '" + destination + "'. Configure a local host entry or a reachable DNS server.";
        return false;
    }
    internal static Dictionary<string, List<string>> Clone(Dictionary<string, List<string>> table) =>
        table.ToDictionary(h => h.Key, h => new List<string>(h.Value), StringComparer.OrdinalIgnoreCase);
}

public sealed partial class TopologyCliEngine
{
    internal bool ResolveDestination(string destination, out string address, out string error) =>
        TopologyHostResolver.TryResolve(_device, destination, out address, out error, _topology);
    private IEnumerable<string[]> HostGrammar(int mode)
    {
        if (mode != 2 || !TopologyRemoteAccess.Managed(_device)) return Array.Empty<string[]>();
        var rules = new List<string[]> { new[]{"ip","name-server","<ipv4>"},new[]{"no","ip","name-server"}, new[]{"no","ip","host","<name>"} };
        for (int count = 1; count <= 8; count++)
        {
            var addresses = Enumerable.Repeat("<ipv4>", count);
            rules.Add(new[]{"ip","host","<name>"}.Concat(addresses).ToArray());
            rules.Add(new[]{"no","ip","host","<name>"}.Concat(addresses).ToArray());
        }
        return rules;
    }
    private bool ExecuteHosts(string[] tokens, string command, out string response)
    {
        response = "";
        if (tokens.Length >= 2 && tokens[0] == "show" && tokens[1] == "hosts")
        {
            string? filter = null;
            if (tokens.Length == 3)
            { if (!TopologyHostResolver.Name(tokens[2], out string name)) { response = "% Invalid host name."; return true; } filter = name; }
            var rows = _state.Hosts.Where(h => filter == null || h.Key.Equals(filter, StringComparison.OrdinalIgnoreCase)).OrderBy(h => h.Key, StringComparer.OrdinalIgnoreCase).ToArray();
            response = "Default domain: " + (string.IsNullOrEmpty(_state.Management.DomainName) ? "not configured" : _state.Management.DomainName) +
                "\nDNS lookup: " + (_state.DomainLookupEnabled ? "enabled" : "disabled") + "\n" +
                (rows.Length == 0 ? "No matching static hosts." : "Host                             Flags      Type  Address(es)\n" +
                string.Join("\n", rows.Select(h => $"{h.Key,-32} (perm,OK)  IP    {string.Join(" ", h.Value)}")));
            return true;
        }
        if (_mode != 2 || !TopologyRemoteAccess.Managed(_device)) return false;
        if(tokens.Length==3 && tokens[0]=="ip" && tokens[1]=="name-server")
        {
            if(!TopologyDhcpServer.Unicast(tokens[2],out _))response="% Invalid DNS server IPv4 address.";
            else {_state.HostDnsServer=tokens[2];ConfigurationChanged?.Invoke();}
            return true;
        }
        if(command=="no ip name-server"){_state.HostDnsServer="";ConfigurationChanged?.Invoke();return true;}
        bool remove = tokens[0] == "no";
        var args = remove ? tokens.Skip(1).ToArray() : tokens;
        if (args.Length < 3 || args[0] != "ip" || args[1] != "host") return false;
        if (!TopologyHostResolver.Name(args[2], out string key)) { response = "% Invalid static host name."; return true; }
        var values = args.Skip(3).Distinct(StringComparer.Ordinal).ToList();
        if (values.Any(ip => !TopologyHostResolver.Address(ip)))
        { response = "% Static hosts require canonical unicast IPv4 addresses (loopback addresses are allowed)."; return true; }
        string? existing = _state.Hosts.Keys.FirstOrDefault(h => h.Equals(key, StringComparison.OrdinalIgnoreCase));
        if (remove)
        {
            if (existing != null)
            {
                if (values.Count == 0) _state.Hosts.Remove(existing);
                else { _state.Hosts[existing].RemoveAll(values.Contains); if (_state.Hosts[existing].Count == 0) _state.Hosts.Remove(existing); }
            }
        }
        else
        {
            if (existing != null) _state.Hosts.Remove(existing);
            _state.Hosts[key] = values;
        }
        ConfigurationChanged?.Invoke(); return true;
    }
    private static void AppendHostsConfig(StringBuilder output, Dictionary<string,List<string>> hosts)
    {
        foreach (var host in hosts.OrderBy(h => h.Key, StringComparer.OrdinalIgnoreCase))
            output.Append("\nip host ").Append(host.Key).Append(' ').Append(string.Join(" ", host.Value));
    }
}
