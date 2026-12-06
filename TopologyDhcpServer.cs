using System;
using System.Collections.Generic;
using System.Linq;
using System.Runtime.CompilerServices;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;

namespace CertExamStudio_V2._0;

public sealed class TopologyDhcpPool
{
    public bool Active { get; set; } = true;
    public string RangeStart { get; set; } = "";
    public string RangeEnd { get; set; } = "";
    public List<TopologyDhcpExclusion> Exclusions { get; set; } = new();
    public List<TopologyDhcpReservation> Reservations { get; set; } = new();
    public string Network { get; set; } = "";
    public string Mask { get; set; } = "";
    public List<string> DefaultRouters { get; set; } = new();
    public List<string> DnsServers { get; set; } = new();
    public string DomainName { get; set; } = "";
    // Zero is an infinite lease; the IOS default is one day.
    public int LeaseSeconds { get; set; } = 86400;
}
public sealed record TopologyDhcpReservation(string Name, string Address, string Mac);

public sealed class TopologyDhcpExclusion
{
    public string First { get; set; } = "";
    public string Last { get; set; } = "";
}
public sealed class TopologyDhcpSettings
{
    public bool Enabled { get; set; } = true;
    public Dictionary<string, TopologyDhcpPool> Pools { get; set; } = new(StringComparer.Ordinal);
    public List<TopologyDhcpExclusion> Exclusions { get; set; } = new();
    public TopologyDhcpSettings Clone() => JsonSerializer.Deserialize<TopologyDhcpSettings>(JsonSerializer.Serialize(this))!;
}
public sealed class TopologyDhcpBinding
{
    public string ClientId { get; set; } = "";
    public string Pool { get; set; } = "";
    public string Address { get; set; } = "";
    public DateTime ObtainedUtc { get; set; }
    public DateTime? ExpiresUtc { get; set; }
}
public sealed class TopologyDhcpClientLease
{
    public string ServerId { get; set; } = "";
    public string ServerAddress { get; set; } = "";
    public string Address { get; set; } = "";
    public string DomainName { get; set; } = "";
    public DateTime ObtainedUtc { get; set; }
    public DateTime? ExpiresUtc { get; set; }
    public DateTime RetryUtc { get; set; }
    public string Gateway { get; set; } = "";
    public string Dns { get; set; } = "";
    public bool Released { get; set; }
}

// Deterministic in-process DHCPv4. Broadcasts stay in the operational access VLAN;
// helpers require routed reachability in both directions. No host networking is used.
internal static class TopologyDhcpServer
{
    private sealed class Runtime { internal int Busy; }
    private static readonly ConditionalWeakTable<NetworkTopologyData, Runtime> Runtimes = new();
    internal static bool Supported(TopologyDevice device) => device.Kind is "Router" or "Layer3Switch";
    internal static bool Unicast(string value, out uint ip) => TopologyStaticRouting.ParseIp(value, out ip) &&
        ip != 0 && (ip >> 24) is not (0 or 127 or >= 224);
    internal static bool ClientSupported(TopologyDevice d)=>!IsDedicatedServer(d) && (TopologyEndDevice.Supported(d)||d.Kind is "Router" or "Switch" or "Layer3Switch");
    internal static IEnumerable<string> ClientPorts(TopologyDevice d)=>d.Interfaces.Concat(d.Cli.Running.Keys).Distinct(StringComparer.OrdinalIgnoreCase).Where(p=>ClientPort(d,p));
    internal static bool ClientPort(TopologyDevice d,string port)=>ClientSupported(d)&&
        (d.Kind is "Switch" or "Layer3Switch"?port.StartsWith("Vlan",StringComparison.OrdinalIgnoreCase)&&d.Cli.Running.ContainsKey(port):d.Interfaces.Contains(port)&&!port.StartsWith("Loopback",StringComparison.OrdinalIgnoreCase));
    internal static string Gateway(TopologyDevice d)=>d.Cli.DefaultGateway.Length>0?d.Cli.DefaultGateway:d.Cli.HostDhcpLeases.Values.FirstOrDefault(l=>!l.Released&&(!l.ExpiresUtc.HasValue||l.ExpiresUtc>DateTime.UtcNow)&&l.Gateway.Length>0)?.Gateway??"";
    internal static string Dns(TopologyDevice d)=>d.Cli.HostDnsServer.Length>0?d.Cli.HostDnsServer:d.Cli.HostDhcpLeases.Values.FirstOrDefault(l=>!l.Released&&(!l.ExpiresUtc.HasValue||l.ExpiresUtc>DateTime.UtcNow)&&l.Dns.Length>0)?.Dns??"";
    internal static void ConfigureClient(NetworkTopologyData data,TopologyDevice d,string port,bool enabled)
    {
        if(!ClientPort(d,port))return;
        if(d.Cli.Running[port].DhcpEnabled)Release(data,d,port);
        var nic=d.Cli.Running[port];nic.DhcpEnabled=enabled;nic.Address="unassigned";nic.Mask="";d.Cli.HostDhcpLeases.Remove(port);
        TopologyCloudPhysicalDhcp.Reconcile(data);
    }
    internal static string ClientId(TopologyDevice device, string port) => device.Id + "/" + port;
    private static void ExpireBindings(TopologyDevice device, DateTime now) =>
        device.Cli.DhcpBindings.RemoveAll(b => b.ExpiresUtc.HasValue && b.ExpiresUtc.Value <= now);
    private static void Event(NetworkTopologyData data, TopologyDevice device, string message) =>
        ProtocolEventJournal.Record(data, device, "DHCP", message + " (simulated)");

    internal static bool IsDedicatedServer(TopologyDevice device) => device.Kind == "DHCPServer";

    private static bool Serves(TopologyDevice device) =>
        (Supported(device) || IsDedicatedServer(device)) && TopologyDevicePower.Ready(device) && device.Cli.Dhcp.Enabled;

    private static bool ServerPort(TopologyDevice device, TopologyCliInterface port) =>
        port.AdminUp && (!IsDedicatedServer(device) || !port.DhcpEnabled);

    internal static string? SaveScope(TopologyDevice device, string name, TopologyDhcpPool scope)
    {
        if (!IsDedicatedServer(device)) return "Choose a DHCP Server component.";
        if (string.IsNullOrWhiteSpace(name)) return "Enter a scope name.";
        if (!PoolNetwork(scope, out uint network, out uint mask) ||
            !Unicast(scope.RangeStart, out uint first) || !Unicast(scope.RangeEnd, out uint last) ||
            first > last || first <= network || last >= (network | ~mask))
            return "Enter a subnet network and mask with an ordered start and end inside its usable address range.";

        if (scope.DefaultRouters.Any(address => !Unicast(address, out uint gateway) || gateway <= network || gateway >= (network | ~mask)))
            return "The default gateway must be a usable address in the scope subnet.";
        if (scope.DnsServers.Any(address => !Unicast(address, out _)))
            return "Enter a valid DNS server IPv4 address.";
        if (scope.LeaseSeconds <= 0) return "Enter a positive lease duration.";
        foreach (var exclusion in scope.Exclusions)
            if (!Unicast(exclusion.First, out uint start) || !Unicast(exclusion.Last, out uint end) ||
                start > end || start < first || end > last)
                return "Enter exclusions within the scope address range.";

        var settings = device.Cli.Dhcp;
        if (settings.Pools.Any(entry => !entry.Key.Equals(name, StringComparison.OrdinalIgnoreCase) &&
            PoolNetwork(entry.Value, out uint otherNetwork, out uint otherMask) &&
            (network & otherMask & mask) == (otherNetwork & otherMask & mask)))
            return "This subnet overlaps another scope.";
        if (settings.Pools.Keys.Any(key => key != name && key.Equals(name, StringComparison.OrdinalIgnoreCase)))
            return "Select the existing scope to edit it.";

        if (settings.Pools.TryGetValue(name, out var previous))
            scope.Reservations = previous.Reservations.ToList();
        if (scope.Reservations.Any(r => !ReservationAddressValid(scope, r.Address)))
            return "The scope change would put a reservation outside the range or inside an exclusion.";

        settings.Pools[name] = scope;
        device.Cli.StartupDhcp = settings.Clone();
        return null;
    }

    private static bool ReservationAddressValid(TopologyDhcpPool scope, string address) =>
        Unicast(address, out uint ip) && Unicast(scope.RangeStart, out uint first) &&
        Unicast(scope.RangeEnd, out uint last) && ip >= first && ip <= last &&
        !scope.DefaultRouters.Contains(address) &&
        !scope.Exclusions.Any(e => Unicast(e.First, out uint start) && Unicast(e.Last, out uint end) && ip >= start && ip <= end);

    internal static string? SaveReservation(TopologyDevice device, string scopeName, TopologyDhcpReservation reservation,
        TopologyDhcpReservation? original = null)
    {
        if (!IsDedicatedServer(device) || !device.Cli.Dhcp.Pools.TryGetValue(scopeName, out var scope))
            return "Select a saved scope.";
        if (string.IsNullOrWhiteSpace(reservation.Name)) return "Enter a reservation name.";
        string mac;
        try { mac = Convert.ToHexString(TopologyCloudDhcpWire.Mac(reservation.Mac)); }
        catch (FormatException) { return "Enter a valid unicast MAC address."; }
        if (!ReservationAddressValid(scope, reservation.Address) ||
            device.Cli.Running.Values.Any(nic => nic.Address == reservation.Address))
            return "Choose an address inside the scope range and outside exclusions, gateway and server addresses.";
        if (scope.Reservations.Any(r => r != original && (r.Address == reservation.Address || r.Mac == mac)))
            return "Another reservation in this scope already uses that address or MAC.";
        if (original != null) scope.Reservations.Remove(original);
        scope.Reservations.Add(reservation with { Mac = mac });
        device.Cli.StartupDhcp = device.Cli.Dhcp.Clone();
        return null;
    }

    internal static void DeleteReservation(TopologyDevice device, string scopeName, TopologyDhcpReservation reservation)
    {
        if (device.Cli.Dhcp.Pools.TryGetValue(scopeName, out var scope) && scope.Reservations.Remove(reservation))
            device.Cli.StartupDhcp = device.Cli.Dhcp.Clone();
    }

    internal static void SetDedicatedService(TopologyDevice device, bool enabled)
    {
        device.Cli.Dhcp.Enabled = enabled;
        device.Cli.StartupDhcp = device.Cli.Dhcp.Clone();
    }

    internal static void RemoveScope(TopologyDevice device, string name)
    {
        device.Cli.Dhcp.Pools.Remove(name);
        // Bindings remain reserved until release or expiry, even after a scope is deleted.
        device.Cli.StartupDhcp = device.Cli.Dhcp.Clone();
    }

    private sealed record Candidate(TopologyDevice Server, string ServerAddress, string Network, string Mask);
    private static IEnumerable<Candidate> Servers(NetworkTopologyData data, TopologyDevice client, string port)
    {
        foreach (var ingress in data.Devices.Where(Serves))
        {
            if (ingress.Id == client.Id) continue;
            foreach (var local in ingress.Cli.Running)
            {
                if (!ServerPort(ingress, local.Value) || local.Key.StartsWith("Loopback", StringComparison.OrdinalIgnoreCase) ||
                    !Unicast(local.Value.Address, out uint localIp) || !TopologyStaticRouting.ParseMask(local.Value.Mask, out uint mask) || mask == 0 ||
                    !TopologyPingSimulator.CanReachLayer2(data, client, port, ingress, local.Key)) continue;
                uint clientIp=0;TopologyStaticRouting.ParseIp(client.Cli.Running[port].Address,out clientIp);
                if(!TopologyAccessLists.Permit(ingress,local.Key,true,new(clientIp,uint.MaxValue,"udp",68,67,"")))continue;
                string network = TopologyStaticRouting.Format(localIp & mask);
                if (TopologySwitchSecurity.DhcpReply(data, ingress, local.Key, client, port))
                    yield return new(ingress, local.Value.Address, network, local.Value.Mask);
                if (!Supported(ingress) || ingress.Kind == "Layer3Switch" && !ingress.Cli.IpRouting) continue;
                foreach (string helper in local.Value.HelperAddresses)
                {
                    var targets = data.Devices.Where(Serves).Where(d =>
                        d.Cli.Running.Any(i => ServerPort(d, i.Value) && i.Value.Address == helper)).ToArray();
                    if (targets.Length != 1 || targets[0].Id == ingress.Id) continue;
                    var server = targets[0];
                    // Check relay transport and the server's route back to giaddr.
                    if (!TopologyStaticRouting.CanFlow(ingress, data, helper,"udp",67,67) ||
                        !TopologyStaticRouting.CanFlow(server, data, local.Value.Address,"udp",67,67)) continue;
                    if (TopologySwitchSecurity.DhcpReply(data, ingress, local.Key, client, port))
                        yield return new(server, helper, network, local.Value.Mask);
                }
            }
        }
    }
    private static bool PoolNetwork(TopologyDhcpPool pool, out uint network, out uint mask)
    {
        network = mask = 0;
        return Unicast(pool.Network, out network) && TopologyStaticRouting.ParseMask(pool.Mask, out mask) &&
            mask != 0 && mask <= 0xfffffffc && (network & mask) == network;
    }
    private static bool Available(NetworkTopologyData data, TopologyDevice server,
        uint address, string clientId, uint first, uint last, TopologyDevice client, string port)
    {
        if (address < first || address > last) return false;
        if (server.Cli.DhcpBindings.Any(b => b.ClientId != clientId && TopologyStaticRouting.ParseIp(b.Address, out uint ip) && ip == address)) return false;
        // Interface addresses on the DHCP server are automatically excluded by IOS.
        if (server.Cli.Running.Values.Any(i => TopologyStaticRouting.ParseIp(i.Address, out uint ip) && ip == address)) return false;
        // Model the conflict check against live hosts on this broadcast domain.
        foreach (var other in data.Devices)
            foreach (var nic in other.Cli.Running)
                if (ClientId(other, nic.Key) != clientId && nic.Value.AdminUp &&
                    TopologyStaticRouting.ParseIp(nic.Value.Address, out uint ip) && ip == address &&
                    TopologyPingSimulator.CanReachLayer2(data, client, port, other, nic.Key)) return false;
        return true;
    }
    internal static string? Request(NetworkTopologyData data, TopologyDevice client, string port, DateTime? time = null)
    {
        var runtime = Runtimes.GetOrCreateValue(data); runtime.Busy++;
        try { return RequestCore(data, client, port, time ?? DateTime.UtcNow); }
        finally { runtime.Busy--; }
    }
    private static string? RequestCore(NetworkTopologyData data, TopologyDevice client, string port, DateTime now)
    {
        if (!data.Devices.Contains(client) || !ClientPort(client,port) ||
            !client.Cli.Running.TryGetValue(port, out var nic) || !nic.DhcpEnabled) return "Select DHCP on an available host interface first.";
        if(TopologyCloudPhysicalDhcp.Handles(data,client,port))return "Physical DHCP: connect the Cloud adapter, then run ipconfig /renew in the PC command prompt.";
        var state = client.Cli.HostDhcpLeases.GetValueOrDefault(port) ?? new TopologyDhcpClientLease();
        state.Released = false; state.RetryUtc = now.AddSeconds(10); client.Cli.HostDhcpLeases[port] = state;
        foreach (var device in data.Devices) ExpireBindings(device, now);
        if (state.ExpiresUtc.HasValue && state.ExpiresUtc <= now) ClearAddress(data,client, port,true);
        if (!nic.AdminUp) return "DHCP request failed: the host interface is disabled.";
        // Lease allocation remains logical. Send a diagnostic Discover through the
        // bounded Ethernet plane so SPAN can show the client broadcast on each link.
        var mac = TopologyCloudDhcpWire.Mac(client.MacAddressFor(port));
        uint xid = (uint)Random.Shared.NextInt64(0, 1L << 32);
        var discover = TopologyCloudDhcpWire.Request(1, xid, mac, client.DisplayHostname);
        TopologyEthernetFrames.Transmit(data, client, port, discover, _ => { },
            label: "Simulated DHCPDISCOVER");
        string id = ClientId(client, port);
        string clientMac = Convert.ToHexString(mac);
        string? unavailable = null;
        foreach (var candidate in Servers(data, client, port).OrderByDescending(c => c.Server.Id == state.ServerId))
        {
            var server = candidate.Server;
            server.Cli.DhcpStatistics.Discover++; server.Cli.DhcpStatistics.Request++;
            foreach (var entry in server.Cli.Dhcp.Pools.OrderBy(p => p.Key, StringComparer.Ordinal))
            {
                var pool = entry.Value;
                if (!pool.Active || !PoolNetwork(pool, out uint network, out uint mask) ||
                    pool.Network != candidate.Network || pool.Mask != candidate.Mask) continue;
                uint first = network + 1;
                uint last = Math.Min((network | ~mask) - 1, 0xdfffffffu);
                if (Unicast(pool.RangeStart, out uint start)) first = Math.Max(first, start);
                if (Unicast(pool.RangeEnd, out uint end)) last = Math.Min(last, end);
                var exclusions = server.Cli.Dhcp.Exclusions.Concat(pool.Exclusions)
                    .Select(e => (First: ParseAddress(e.First), Last: ParseAddress(e.Last)))
                    .Where(e => e.First != 0 && e.Last >= e.First).ToArray();
                static uint ParseAddress(string text) => TopologyStaticRouting.ParseIp(text, out uint ip) ? ip : 0;
                var reservation = pool.Reservations.FirstOrDefault(r => r.Mac == clientMac);
                bool Excluded(uint address) => exclusions.Any(e => address >= e.First && address <= e.Last);
                bool CanLease(uint address) => !Excluded(address) &&
                    Available(data, server, address, id, first, last, client, port);
                uint chosen = 0;
                if (reservation != null)
                {
                    uint reserved = ParseAddress(reservation.Address);
                    if (CanLease(reserved)) chosen = reserved;
                }
                else
                {
                    var reserved = pool.Reservations.Select(r => ParseAddress(r.Address)).ToHashSet();
                    var old = server.Cli.DhcpBindings.FirstOrDefault(b => b.ClientId == id && b.Pool == entry.Key);
                    uint previous = old == null ? 0 : ParseAddress(old.Address);
                    if (previous != 0 && !reserved.Contains(previous) && CanLease(previous)) chosen = previous;

                    for (ulong next = first; chosen == 0 && next <= last;)
                    {
                        var exclusion = exclusions.FirstOrDefault(e => next >= e.First && next <= e.Last);
                        if (exclusion.Last != 0) { next = (ulong)exclusion.Last + 1; continue; }
                        uint nextAddress = (uint)next++;
                        if (!reserved.Contains(nextAddress) && CanLease(nextAddress)) chosen = nextAddress;
                    }
                }
                if (chosen == 0)
                {
                    if (IsDedicatedServer(server))
                    {
                        string reason = reservation == null ? "scope exhausted" : "reserved address unavailable";
                        unavailable = $"DHCP request failed: {reason} in scope {entry.Key} on {server.DisplayHostname}.";
                        Event(data, server, $"{reason}: scope {entry.Key}, client {client.DisplayHostname} {port}");
                    }
                    continue;
                }
                DateTime? expiry = pool.LeaseSeconds == 0 ? null : now.AddSeconds(pool.LeaseSeconds);
                // A client can hold one binding per NIC, including across different servers.
                foreach (var device in data.Devices) device.Cli.DhcpBindings.RemoveAll(b => b.ClientId == id);
                string address = TopologyStaticRouting.Format(chosen);
                server.Cli.DhcpBindings.Add(new() { ClientId = id, Pool = entry.Key, Address = address, ObtainedUtc = now, ExpiresUtc = expiry });
                TopologyDhcpClientEvents.Transition(data,client,port,nic.DhcpEnabled&&client.Cli.HostDhcpLeases.GetValueOrDefault(port)?.Address==nic.Address?nic.Address:"unassigned",nic.Mask,address,pool.Mask);
                nic.Address = address; nic.Mask = pool.Mask;
                if(TopologyEndDevice.Supported(client)){client.Cli.DefaultGateway = pool.DefaultRouters.FirstOrDefault() ?? "";
                client.Cli.HostDnsServer = pool.DnsServers.FirstOrDefault() ?? "";}
                client.Cli.HostDhcpLeases[port] = new() { ServerId = server.Id, ServerAddress = candidate.ServerAddress, Address = address,
                    Gateway=pool.DefaultRouters.FirstOrDefault()??"",Dns=pool.DnsServers.FirstOrDefault()??"",DomainName = pool.DomainName, ObtainedUtc = now, ExpiresUtc = expiry, RetryUtc = now.AddSeconds(10) };
                server.Cli.DhcpStatistics.Offer++; server.Cli.DhcpStatistics.Ack++;
                Event(data, server, $"DHCPDISCOVER / DHCPOFFER / DHCPREQUEST / DHCPACK: {client.DisplayHostname} {port} leased {address} from pool {entry.Key}");
                return null;
            }
        }
        if (state.ExpiresUtc.HasValue && state.ExpiresUtc <= now) ClearAddress(data,client, port,true);
        return unavailable ?? "DHCP request failed: no reachable server has an available pool for this VLAN/subnet. Check pools, exclusions, links, VLANs and relay/return routes.";
    }
    private static void ClearAddress(NetworkTopologyData data,TopologyDevice client, string port,bool expired=false)
    {
        if (client.Cli.Running.TryGetValue(port, out var nic)) { if(expired)TopologyDhcpClientEvents.Expired(data,client,port,nic.Address);TopologyDhcpClientEvents.Transition(data,client,port,nic.Address,nic.Mask,"unassigned","");nic.Address = "unassigned"; nic.Mask = ""; }
        if(TopologyEndDevice.Supported(client)){client.Cli.DefaultGateway = ""; client.Cli.HostDnsServer = "";}
    }
    internal static void Release(NetworkTopologyData data, TopologyDevice client, string port, bool suspend = true)
    {
        if (!data.Devices.Contains(client) || client.Cli.Running.GetValueOrDefault(port)?.DhcpEnabled != true) return;
        var runtime = Runtimes.GetOrCreateValue(data); runtime.Busy++;
        try
        {
            string id = ClientId(client, port);
            foreach (var server in data.Devices)
            {
                // An unplugged release cannot reach its server; that binding ages out normally.
                if (server.Cli.DhcpBindings.Any(b => b.ClientId == id) && Servers(data, client, port).Any(c => c.Server.Id == server.Id))
                { server.Cli.DhcpBindings.RemoveAll(b => b.ClientId == id); server.Cli.DhcpStatistics.Release++; Event(data, server, $"DHCPRELEASE: {client.DisplayHostname} {port}"); }
            }
            ClearAddress(data,client, port);
            client.Cli.HostDhcpLeases[port] = new() { Released = suspend };
        }
        finally { runtime.Busy--; }
    }
    internal static string? EnableClient(NetworkTopologyData data, TopologyDevice client, string port, bool enabled)
    {
        if (!data.Devices.Contains(client) || !TopologyEndDevice.Supported(client) || !ClientPort(client, port)) return "Choose an available host interface.";
        if (client.Cli.Running.GetValueOrDefault(port)?.DhcpEnabled == true) Release(data, client, port, false);
        var previousRunning = client.Cli.Running.GetValueOrDefault(port);
        client.Cli.Running[port] = new() { AdminUp = enabled, DhcpEnabled = true,
            Ipv6Address = previousRunning?.Ipv6Address ?? "",
            Ipv6HostGateway = previousRunning?.Ipv6HostGateway ?? "",
            Ipv6Autoconfig = previousRunning?.Ipv6Autoconfig ?? false
        };
        // Save the chosen addressing mode, not a dynamically assigned address, to startup state.
        var previousStartup = client.Cli.Startup.GetValueOrDefault(port);
        client.Cli.Startup[port] = new() { AdminUp = enabled, DhcpEnabled = true,
            Ipv6Address = previousStartup?.Ipv6Address ?? "",
            Ipv6HostGateway = previousStartup?.Ipv6HostGateway ?? "",
            Ipv6Autoconfig = previousStartup?.Ipv6Autoconfig ?? false
        };
        client.Cli.StartupDefaultGateway = ""; client.Cli.StartupHostDnsServer = "";
        client.Cli.HostDhcpLeases[port] = new(); ClearAddress(data,client, port);
        return Request(data, client, port);
    }
    internal static void Tick(NetworkTopologyData data, DateTime? time = null, TimeSpan? requestBudget = null)
    {
        var runtime = Runtimes.GetOrCreateValue(data);
        if (runtime.Busy > 0) return;
        runtime.Busy++;
        try
        {
            DateTime now = time ?? DateTime.UtcNow;
            TopologyCloudPhysicalDhcp.Tick(data,now);
            foreach (var device in data.Devices) ExpireBindings(device, now);
            var clients = data.Devices.Where(ClientSupported).SelectMany(client =>
                ClientPorts(client).Select(port => (Client: client, Port: port)));
            if (requestBudget.HasValue)
                clients = clients.OrderBy(entry => entry.Client.Cli.HostDhcpLeases.GetValueOrDefault(entry.Port)?.RetryUtc ?? DateTime.MinValue);

            long started = System.Diagnostics.Stopwatch.GetTimestamp();
            bool budgetUsed = false;
            foreach (var (client, port) in clients)
            {
                if (client.Cli.Running.GetValueOrDefault(port)?.DhcpEnabled != true || TopologyCloudPhysicalDhcp.Handles(data, client, port)) continue;
                var lease = client.Cli.HostDhcpLeases.GetValueOrDefault(port);
                if (lease?.Released == true) continue;
                if (lease?.ExpiresUtc.HasValue == true && lease.ExpiresUtc <= now) ClearAddress(data, client, port, true);
                bool assigned = lease != null && lease.Address == client.Cli.Running[port].Address && lease.Address.Length > 0;
                bool renewal = lease?.ExpiresUtc.HasValue == true && now >= lease.ObtainedUtc + (lease.ExpiresUtc.Value - lease.ObtainedUtc) / 2;
                if (budgetUsed || (assigned && !renewal) || (lease != null && lease.RetryUtc > now)) continue;
                RequestCore(data, client, port, now);
                budgetUsed = requestBudget is { } budget && System.Diagnostics.Stopwatch.GetElapsedTime(started) >= budget;
            }
        }
        finally { runtime.Busy--; }
    }
    internal static async Task<string?> ClientActionAsync(NetworkTopologyData data,TopologyDevice client,string port,bool renew,CancellationToken token)
    {
        if(token.IsCancellationRequested)return "DHCP operation cancelled.";
        if(TopologyCloudPhysicalDhcp.Handles(data,client,port))return await TopologyCloudPhysicalDhcp.Request(data,client,port,!renew,token);
        if(renew)return Request(data,client,port);
        Release(data,client,port);return null;
    }
    internal static string IpConfig(NetworkTopologyData data, TopologyDevice client, string option = "")
    {
        if (option is not ("" or "/all" or "/renew" or "/release")) return "Use ipconfig [/all | /renew | /release].";
        Tick(data);
        var output = new List<string>();
        if (option is "/renew" or "/release")
        {
            var ports = client.Interfaces.Where(p => client.Cli.Running.GetValueOrDefault(p)?.DhcpEnabled == true).ToArray();
            if (ports.Length == 0) return "No DHCP-enabled host interfaces. Select DHCP in IP Configuration first.";
            foreach (string port in ports)
                if (option == "/release") Release(data, client, port);
                else { var error = Request(data, client, port); if (error != null) output.Add(port + ": " + error); }
        }
        foreach (string port in client.Interfaces)
        {
            var nic = client.Cli.Running.GetValueOrDefault(port);
            output.Add($"\n{port}\n  IPv4 Address: {nic?.Address ?? "unassigned"}\n  Subnet Mask: {nic?.Mask}\n  Default Gateway: {client.Cli.DefaultGateway}\n  DNS Server: {client.Cli.HostDnsServer}\n  MAC Address: {client.MacAddressFor(port)}\n  Link: {(TopologyLinkRuntime.IsOperational(data, client, port) ? "up" : "down")}\n" + DescribeClient(client, port));
        }
        return string.Join("\n", output);
    }
    internal static string DescribeClient(TopologyDevice client, string port)
    {
        bool enabled = client.Cli.Running.GetValueOrDefault(port)?.DhcpEnabled == true;
        var lease = client.Cli.HostDhcpLeases.GetValueOrDefault(port);
        if (!enabled) return "  DHCP Enabled: No";
        string result = "  DHCP Enabled: Yes";
        if (lease == null || client.Cli.Running[port].Address == "unassigned") return result + "\n  Lease: " + (lease?.Released == true ? "Released" : "Waiting for DHCP");
        return result + $"\n  DHCP Server: {lease.ServerAddress}\n  DNS Suffix: {lease.DomainName}\n  Lease Obtained (UTC): {lease.ObtainedUtc:u}\n  Lease Expires (UTC): {(lease.ExpiresUtc.HasValue ? lease.ExpiresUtc.Value.ToString("u") : "Infinite")}";
    }
}

