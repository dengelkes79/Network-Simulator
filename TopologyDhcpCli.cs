using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;

namespace CertExamStudio_V2._0;

public sealed partial class TopologyCliEngine
{
    private string _dhcpPool = "";
    private static readonly string[][] DhcpExecGrammar = {
        new[]{"show","ip","dhcp","pool"}, new[]{"show","ip","dhcp","pool","<name>"},
        new[]{"show","ip","dhcp","binding"}, new[]{"show","ip","dhcp","binding","<ipv4>"},
        new[]{"show","ip","dhcp","server","statistics"}, new[]{"clear","ip","dhcp","binding","<address-or-*>"}
    };
    private IEnumerable<string[]> DhcpGrammar(int mode)
    {
        if (!TopologyDhcpServer.Supported(_device)) return Array.Empty<string[]>();
        var list = new List<string[]>();
        if (mode == 2)
        {
            list.AddRange(new[] { new[]{"ip","dhcp","pool","<name>"}, new[]{"no","ip","dhcp","pool","<name>"},
                new[]{"ip","dhcp","excluded-address","<first>"}, new[]{"ip","dhcp","excluded-address","<first>","<last>"},
                new[]{"no","ip","dhcp","excluded-address","<first>"}, new[]{"no","ip","dhcp","excluded-address","<first>","<last>"},
                new[]{"service","dhcp"}, new[]{"no","service","dhcp"} });
        }
        if (mode == 3)
            list.AddRange(new[]{ new[]{"ip","helper-address","<ipv4>"}, new[]{"no","ip","helper-address","<ipv4>"} });
        if (mode == 11)
        {
            list.AddRange(new[]{new[]{"network","<network>","<mask>"},new[]{"network","<network>"},new[]{"no","network"},
                new[]{"domain-name","<name>"},new[]{"no","domain-name"},new[]{"no","default-router"},new[]{"no","dns-server"},
                new[]{"lease","<days>"},new[]{"lease","<days>","<hours>"},new[]{"lease","<days>","<hours>","<minutes>"},new[]{"no","lease"}});
            // 'infinite' is a parameter value so it does not conflict with <days> in the parser.
            for (int count = 1; count <= 8; count++)
                foreach (var command in new[]{"default-router","dns-server"})
                    list.Add(new[]{command}.Concat(Enumerable.Repeat("<ipv4>",count)).ToArray());
        }
        return list;
    }
    private bool ExecuteDhcp(string[] tokens, string command, out string response)
    {
        response = "";
        if (tokens.Length == 0) return false;
        if (command.StartsWith("show ip dhcp ", StringComparison.Ordinal) || command.StartsWith("clear ip dhcp binding ", StringComparison.Ordinal))
        {
            if (!TopologyDhcpServer.Supported(_device)) { response = "% DHCP server is supported on routers and Layer 3 switches."; return true; }
            if (_topology != null) TopologyDhcpServer.Tick(_topology);
            if (tokens[0] == "clear")
            {
                if (tokens[4] != "*" && !TopologyDhcpServer.Unicast(tokens[4], out _)) { response = "% Enter a binding IPv4 address or *."; return true; }
                _state.DhcpBindings.RemoveAll(b => tokens[4] == "*" || b.Address == tokens[4]);
                response = "DHCP binding(s) cleared. Clients retain their addresses until release, renewal or expiry.";
            }
            else if (tokens[3] == "binding")
            {
                if (tokens.Length == 5 && !TopologyDhcpServer.Unicast(tokens[4], out _)) { response = "% Invalid IPv4 address."; return true; }
                var bindings = _state.DhcpBindings.Where(b => tokens.Length == 4 || b.Address == tokens[4]).OrderBy(b => b.Address, StringComparer.Ordinal).ToArray();
                response = bindings.Length == 0 ? "No DHCP bindings." : "IP address       Client identifier                 Lease expiration (UTC)     Pool\n" +
                    string.Join("\n", bindings.Select(b => $"{b.Address,-16} {b.ClientId,-33} {(b.ExpiresUtc.HasValue ? b.ExpiresUtc.Value.ToString("u") : "Infinite"),-26} {b.Pool}"));
            }
            else if (tokens[3] == "pool")
            {
                var pools = _state.Dhcp.Pools.Where(p => tokens.Length == 4 || p.Key == tokens[4]).OrderBy(p => p.Key).ToArray();
                response = pools.Length == 0 ? "No matching DHCP pools." : string.Join("\n\n", pools.Select(p =>
                {
                    ulong total = 0;
                    if (TopologyStaticRouting.ParseMask(p.Value.Mask, out uint mask) && mask <= 0xfffffffc) total = (ulong)~mask - 1;
                    return $"Pool {p.Key}:\n Network: {p.Value.Network} {p.Value.Mask}\n Total usable addresses: {total}\n Leased addresses: {_state.DhcpBindings.Count(b => b.Pool == p.Key)}\n Default router(s): {string.Join(" ", p.Value.DefaultRouters)}\n DNS server(s): {string.Join(" ", p.Value.DnsServers)}\n Domain name: {p.Value.DomainName}\n Lease: {(p.Value.LeaseSeconds == 0 ? "Infinite" : p.Value.LeaseSeconds + " seconds")}\n Service: {(_state.Dhcp.Enabled ? "enabled" : "disabled")}";
                }));
            }
            else response = $"DHCP server (simulated)\nService: {(_state.Dhcp.Enabled ? "enabled" : "disabled")}\nConfigured pools: {_state.Dhcp.Pools.Count}\nActive bindings: {_state.DhcpBindings.Count}\nDiscover messages: {_state.DhcpStatistics.Discover}\nOffers: {_state.DhcpStatistics.Offer}\nRequests: {_state.DhcpStatistics.Request}\nAcknowledgements: {_state.DhcpStatistics.Ack}\nReleases: {_state.DhcpStatistics.Release}";
            return true;
        }
        if (!TopologyDhcpServer.Supported(_device)) return false;
        bool no = tokens[0] == "no";
        var args = no ? tokens.Skip(1).ToArray() : tokens;
        if (_mode == 2 && args.Length >= 2 && args[0] == "ip" && args[1] == "dhcp")
        {
            if (args[2] == "pool")
            {
                if (no) { _state.Dhcp.Pools.Remove(args[3]); if (_dhcpPool == args[3]) _mode = 2; }
                else { if (!_state.Dhcp.Pools.ContainsKey(args[3])) _state.Dhcp.Pools[args[3]] = new(); _dhcpPool = args[3]; _mode = 11; }
            }
            else
            {
                string first = args[3], last = args.Length == 5 ? args[4] : first;
                if (!TopologyDhcpServer.Unicast(first, out uint start) || !TopologyDhcpServer.Unicast(last, out uint end) || start > end)
                { response = "% Enter a valid ascending unicast IPv4 exclusion range."; return true; }
                var match = _state.Dhcp.Exclusions.FirstOrDefault(e => e.First == first && e.Last == last);
                if (no) { if (match != null) _state.Dhcp.Exclusions.Remove(match); }
                else if (match == null) _state.Dhcp.Exclusions.Add(new() { First = first, Last = last });
            }
        }
        else if (_mode == 2 && string.Join(" ", args) == "service dhcp") _state.Dhcp.Enabled = !no;
        else if (_mode == 3 && args.Length == 3 && args[0] == "ip" && args[1] == "helper-address")
        {
            if (_iface.StartsWith("Loopback", StringComparison.OrdinalIgnoreCase)) { response = "% Configure the helper on a client-facing physical interface or SVI."; return true; }
            if (!TopologyDhcpServer.Unicast(args[2], out _)) { response = "% Invalid helper IPv4 address."; return true; }
            var helpers = _state.Running[_iface].HelperAddresses;
            if (no) helpers.RemoveAll(ip => ip == args[2]); else if (!helpers.Contains(args[2])) helpers.Add(args[2]);
        }
        else if (_mode == 11 && _state.Dhcp.Pools.TryGetValue(_dhcpPool, out var pool))
        {
            if (args[0] == "network")
            {
                if (no) { pool.Network = pool.Mask = ""; }
                else
                {
                    if (!TopologyDhcpServer.Unicast(args[1], out uint network)) { response = "% Invalid DHCP network address."; return true; }
                    uint mask;
                    string maskText;
                    if (args.Length == 2) { mask = (network >> 24) < 128 ? 0xff000000u : (network >> 24) < 192 ? 0xffff0000u : 0xffffff00u; maskText = TopologyStaticRouting.Format(mask); }
                    else
                    {
                        maskText = args[2];
                        if (maskText.StartsWith('/') && int.TryParse(maskText[1..], out int prefix) && prefix >= 1 && prefix <= 30)
                            maskText = TopologyStaticRouting.Format(uint.MaxValue << (32 - prefix));
                        if (!TopologyStaticRouting.ParseMask(maskText, out mask) || mask == 0 || mask > 0xfffffffc)
                        { response = "% DHCP pool mask must be contiguous, /1 through /30."; return true; }
                    }
                    if ((network & mask) != network) { response = "% Use the subnet network address, not a host address."; return true; }
                    pool.Network = args[1]; pool.Mask = maskText;
                }
            }
            else if (args[0] == "default-router" || args[0] == "dns-server")
            {
                var values = args.Skip(1).ToList();
                if (!no && values.Any(ip => !TopologyDhcpServer.Unicast(ip, out _))) { response = "% Enter valid unicast IPv4 addresses."; return true; }
                if (args[0] == "default-router") pool.DefaultRouters = no ? new() : values.Distinct().ToList();
                else pool.DnsServers = no ? new() : values.Distinct().ToList();
            }
            else if (args[0] == "domain-name")
            { if (!no && args[1].Length > 253) { response = "% Domain name is too long."; return true; } pool.DomainName = no ? "" : args[1]; }
            else if (args[0] == "lease")
            {
                if (no) pool.LeaseSeconds = 86400;
                else if (args.Length == 2 && args[1].Equals("infinite", StringComparison.OrdinalIgnoreCase)) pool.LeaseSeconds = 0;
                else
                {
                    int days, hours = 0, minutes = 0;
                    if (!int.TryParse(args[1], out days) || days < 0 || days > 365 ||
                        args.Length >= 3 && (!int.TryParse(args[2], out hours) || hours < 0 || hours > 23) ||
                        args.Length == 4 && (!int.TryParse(args[3], out minutes) || minutes < 0 || minutes > 59) ||
                        days * 86400 + hours * 3600 + minutes * 60 == 0)
                    { response = "% Use lease <days 0-365> [hours 0-23] [minutes 0-59], at least one minute, or lease infinite."; return true; }
                    pool.LeaseSeconds = days * 86400 + hours * 3600 + minutes * 60;
                }
            }
            else return false;
        }
        else return false;
        ConfigurationChanged?.Invoke(); return true;
    }
    private static void AppendDhcpConfig(StringBuilder output, TopologyDhcpSettings settings)
    {
        if (!settings.Enabled) output.Append("\nno service dhcp");
        foreach (var excluded in settings.Exclusions)
            output.Append("\nip dhcp excluded-address ").Append(excluded.First).Append(excluded.Last == excluded.First ? "" : " " + excluded.Last);
        foreach (var entry in settings.Pools.OrderBy(p => p.Key, StringComparer.Ordinal))
        {
            var pool = entry.Value;
            output.Append("\nip dhcp pool ").Append(entry.Key);
            if (pool.Network.Length > 0) output.Append("\n network ").Append(pool.Network).Append(' ').Append(pool.Mask);
            if (pool.DefaultRouters.Count > 0) output.Append("\n default-router ").Append(string.Join(" ",pool.DefaultRouters));
            if (pool.DnsServers.Count > 0) output.Append("\n dns-server ").Append(string.Join(" ",pool.DnsServers));
            if (pool.DomainName.Length > 0) output.Append("\n domain-name ").Append(pool.DomainName);
            if (pool.LeaseSeconds == 0) output.Append("\n lease infinite");
            else if (pool.LeaseSeconds != 86400) output.Append("\n lease ").Append(pool.LeaseSeconds / 86400).Append(' ').Append(pool.LeaseSeconds / 3600 % 24).Append(' ').Append(pool.LeaseSeconds / 60 % 60);
            output.Append("\n exit\n!");
        }
    }
}

public sealed class TopologyDhcpStatistics
{
    public long Discover { get; set; }
    public long Offer { get; set; }
    public long Request { get; set; }
    public long Ack { get; set; }
    public long Release { get; set; }
}
