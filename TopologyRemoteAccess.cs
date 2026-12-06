using System;
using System.Collections.Generic;
using System.Linq;
using System.Runtime.CompilerServices;

namespace CertExamStudio_V2._0;

internal static class TopologyRemoteAccess
{
    private static readonly ConditionalWeakTable<NetworkTopologyData, List<TopologyRemoteSession>> Sessions = new();
    internal static bool Managed(TopologyDevice device) => device.Kind is "Router" or "Switch" or "Layer3Switch";
    internal static TopologyLineSettings Line(TopologyDevice target, int slot)
    {
        if (target.Cli.Management.VtyLines.TryGetValue(slot, out var configured)) return configured;
        return target.Cli.Lines.Where(pair => pair.Key.StartsWith("vty ", StringComparison.OrdinalIgnoreCase))
            .Select(pair => (Parts: pair.Key.Split(' '), Settings: pair.Value))
            .Where(pair => pair.Parts.Length == 3 && int.TryParse(pair.Parts[1], out int first) &&
                int.TryParse(pair.Parts[2], out int last) && slot >= first && slot <= last)
            .OrderBy(pair => int.Parse(pair.Parts[2]) - int.Parse(pair.Parts[1]))
            .Select(pair => pair.Settings).FirstOrDefault() ?? new TopologyLineSettings { LoginRequired = true };
    }
    internal static bool Allows(TopologyLineSettings line, string protocol) =>
        line.TransportInput.Split(' ', StringSplitOptions.RemoveEmptyEntries)
            .Any(p => p.Equals("all", StringComparison.OrdinalIgnoreCase) || p.Equals(protocol, StringComparison.OrdinalIgnoreCase));

    internal static bool SlotBusy(NetworkTopologyData topology,TopologyDevice target,int slot)=>
        TopologyWireTerminal.Busy(topology,target,slot)||Sessions.TryGetValue(topology,out var sessions)&&sessions.Any(s=>!s.Closed&&s.Target==target&&s.Slot==slot);
    internal static bool TryPrepare(NetworkTopologyData topology, TopologyDevice source, string address, string protocol,
        out TopologyLineSettings? line, out string error, int destinationPort=0) =>
        TryOpenCore(topology, source, address, protocol, "", "", out _, out error, true, true, out line, destinationPort);

    internal static bool TryOpen(NetworkTopologyData topology, TopologyDevice source, string address, string protocol,
        string username, string password, out TopologyRemoteSession? session, out string error, bool countTraffic = true, int destinationPort=0) =>
        TryOpenCore(topology, source, address, protocol, username, password, out session, out error, false, countTraffic, out _,destinationPort);

    private static bool TryOpenCore(NetworkTopologyData topology, TopologyDevice source, string address, string protocol,
        string username, string password, out TopologyRemoteSession? session, out string error, bool prepareOnly,
        bool countTraffic, out TopologyLineSettings? preparedLine,int destinationPort)
    {
        preparedLine = null;
        session = null; error = ""; protocol = protocol.ToLowerInvariant();
        if (protocol is not ("ssh" or "telnet")) { error = "Choose SSH or Telnet."; return false; }
        if (!TopologyHostResolver.TryResolve(source, address, out address, out error, topology)) return false;
        destinationPort=destinationPort==0?(protocol=="ssh"?22:23):destinationPort;
        if(destinationPort<1||destinationPort>65535){error="Invalid destination port.";return false;}
        int servicePort = protocol=="ssh"?22:23;
        if (destinationPort != servicePort &&
            !TopologyAsaNat.Published(topology,address,destinationPort).Any(p=>p.Port==servicePort) &&
            !topology.Devices.SelectMany(d=>d.Cli.RoutingFeatures.Nat.Statics).Any(s=>
                s.Protocol=="tcp" && s.GlobalPort==destinationPort && s.LocalPort==servicePort &&
                TopologyIpv4Canonical.Equal(s.Global,address)))
        { error = "No published remote service owns that port."; return false; }
        TopologyDevice? target = null;
        if (!topology.Devices.Contains(source) || !TopologyStaticRouting.CanFlow(source, topology, address,
            "tcp", 49152, destinationPort, countTraffic, captureLabel: "Remote " + protocol.ToUpperInvariant(),
            accepts: (device, port) =>
            {
                if (port != servicePort || !Managed(device)) return false;
                target = device;
                return true;
            }) || target == null)
        { error = "Destination unreachable. Check the address, port, gateway, VLAN, links and return route."; return false; }
        TopologyHostDiagnostics.ObserveArp(topology, source, address);
        if (protocol == "ssh" && (target.Cli.Management.RsaKeyBits == 0 || target.Cli.Management.SshVersion != 2 ||
            string.IsNullOrEmpty(target.Cli.Management.DomainName)))
        { error = "SSH is not ready. Configure the hostname, domain name, RSA keys and SSH version 2."; return false; }
        var sessions = Sessions.GetValue(topology, _ => new());
        foreach (var old in sessions.ToArray()) old.IsConnected(out _);
        int slots = target.Kind == "Router" ? 5 : 16;
        if (target.Cli.Lines.ContainsKey("vty 0 15") || target.Cli.Management.VtyLines.Keys.Any(i => i >= 5)) slots = 16;
        for (int slot = 0; slot < slots; slot++)
        {
            if (SlotBusy(topology,target,slot)) continue;
            var line = Line(target, slot);
            if (!Allows(line, protocol)) continue;
            string? aaaList = TopologyAaa.ListName(target, line);
            if (prepareOnly)
            {
                preparedLine = aaaList == null ? line : new TopologyLineSettings { LoginLocal = true };
                return true;
            }
            int privilege = 1;
            if (aaaList != null)
            {
                if (!TopologyAaa.Authenticate(topology, target, aaaList, username, password, out privilege, out _))
                { error = "Authentication failed."; return false; }
            }
            else if (line.LoginLocal)
            {
                if (!target.Cli.Management.Users.TryGetValue(username, out var user) || !TopologyCredential.Verify(password, user.Secret))
                { error = "Authentication failed."; return false; }
                privilege = user.Privilege;
            }
            else if (protocol == "ssh") { error = "SSH requires login local and a configured local user."; return false; }
            else if (line.LoginRequired && !TopologyCredential.Verify(password, line.PasswordSecret))
            { error = "Authentication failed. Check the VTY line password."; return false; }
            int clientPort = Enumerable.Range(49152, 16384).FirstOrDefault(p => !sessions.Any(s => !s.Closed && s.Source.Id == source.Id && s.ClientPort == p));
            if (clientPort == 0) { error = "No simulated client port is available."; return false; }
            session = new TopologyRemoteSession(topology, source, target, address, protocol, username, slot, privilege,destinationPort) { ClientPort = clientPort };
            sessions.Add(session);
            if (aaaList != null) session.StopAccounting = TopologyAaa.StartAccounting(topology, target, username, slot);
            return true;
        }
        error = "Connection refused: no available VTY line permits this protocol."; return false;
    }
    internal static List<TopologyRemoteSession> Connections(NetworkTopologyData topology, TopologyDevice source)
    {
        var sessions = Sessions.GetValue(topology, _ => new());
        foreach (var session in sessions.ToArray()) session.IsConnected(out _);
        return sessions.Where(s => !s.Closed && ReferenceEquals(s.Source, source)).ToList();
    }
    internal static void Release(TopologyRemoteSession session)
    { if (Sessions.TryGetValue(session.Topology, out var sessions)) sessions.Remove(session); }
    internal static string ShowSessions(NetworkTopologyData topology, TopologyDevice target, bool sshOnly)
    {
        var sessions=Sessions.GetValue(topology,_=>new());
        var active = sessions.ToArray().Where(s => s.IsConnected(out _) && s.Target.Id == target.Id && (!sshOnly || s.Protocol == "ssh")).ToArray();
        string rows=string.Join("\n",active.Select(s=>$"vty {s.Slot}   {s.Protocol.ToUpperInvariant()}   {s.Username}   {s.Source.DisplayHostname}"));
        string wire=TopologyWireTerminal.SessionRows(topology,target,sshOnly);
        if(wire.Length>0)rows+=(rows.Length>0?"\n":"")+wire;
        return rows.Length==0?"No remote sessions.":"Line   Protocol   User   Source\n"+rows;
    }
}

public sealed class TopologyRemoteSession : IDisposable
{
    internal NetworkTopologyData Topology { get; }
    internal TopologyDevice Source { get; }
    internal TopologyDevice Target { get; }
    internal string Address { get; }
    internal int ClientPort { get; set; }
    internal string SourceAddress { get; }
    internal string Protocol { get; }
    internal string Username { get; }
    internal int Slot { get; }
    internal int Privilege { get; }
    internal Action? StopAccounting { get; set; }
    internal bool Closed { get; private set; }
    internal DateTime LastActivity { get; private set; } = DateTime.UtcNow;
    private readonly TopologyManagementSettings _settings;
    private readonly string _sourceAddresses;
    private readonly Func<string?> _natFailure;
    private readonly Func<string?> _asaNatFailure;
    private readonly int _destinationPort;
    private string _closeReason = "Connection closed.";
    internal TopologyRemoteSession(NetworkTopologyData topology, TopologyDevice source, TopologyDevice target,
        string address, string protocol, string username, int slot, int privilege,int destinationPort)
    {
        Topology = topology; Source = source; Target = target; Address = address;
        _destinationPort=destinationPort;
        Protocol = protocol; Username = username; Slot = slot; Privilege = privilege;
        var hop = TopologyStaticRouting.FirstHop(source, topology, address);
        SourceAddress = hop.HasValue ? source.Cli.Running.GetValueOrDefault(hop.Value.SourcePort)?.Address ?? "unassigned" : "unassigned";
        _settings = target.Cli.Management; _sourceAddresses = SourceAddresses();
        _natFailure = TopologyNat.PinSession(topology, SourceAddress, address,destinationPort);
        _asaNatFailure=TopologyAsaNat.PinSession(topology,SourceAddress,address,destinationPort);
    }
    private string SourceAddresses() => string.Join("|", Source.Cli.Running.OrderBy(p => p.Key).Select(p => p.Key + ":" + p.Value.Address));
    internal void Touch() => LastActivity = DateTime.UtcNow;
    internal bool IsConnected(out string reason)
    {
        reason = _closeReason;
        if (Closed) return false;
        var line = TopologyRemoteAccess.Line(Target, Slot);
        double timeout = line.ExecTimeoutMinutes * 60d + line.ExecTimeoutSeconds;
        if (timeout > 0 && (DateTime.UtcNow - LastActivity).TotalSeconds >= timeout) reason = "VTY idle timeout.";
        else if (!Topology.Devices.Contains(Source) || !Topology.Devices.Contains(Target) || Target.Cli.IsBooting ||
            !ReferenceEquals(_settings, Target.Cli.Management) || SourceAddresses() != _sourceAddresses)
            reason = "Device state changed; connection closed.";
        else if (!TopologyRemoteAccess.Allows(line, Protocol) || Protocol == "ssh" && Target.Cli.Management.RsaKeyBits == 0)
            reason = "Remote access was disabled.";
        else if (_natFailure() is string natReason) reason = natReason;
        else if (_asaNatFailure() is string asaReason) reason=asaReason;
        else if (!TopologyStaticRouting.CanFlow(Source, Topology, Address,"tcp",49152,_destinationPort,
            accepts: (device, port) => device == Target && port == (Protocol=="ssh"?22:23))) reason = "Network path lost; connection closed.";
        else { reason = ""; return true; }
        _closeReason=reason; Dispose(); return false;
    }
    public void Dispose() { if (Closed) return; Closed = true; TopologyRemoteAccess.Release(this); StopAccounting?.Invoke(); }
}

internal static class TopologyEndDevice
{
    internal static bool Supported(TopologyDevice device) => device.Kind is "PC" or "Server" or "Laptop" or "Workstation" or "ThinClient" or "Printer" or "DNSServer" or "DHCPServer" or "SyslogCollector" or "WebServer" or "MailServer" || TopologyVoice.Supported(device);
    internal static string? Configure(TopologyDevice device, string port, string address, string mask, string gateway, string dns, bool enabled, NetworkTopologyData? topology = null)
    {
        if (!Supported(device) || !device.Interfaces.Contains(port)) return "Choose an available host interface.";
        bool Host(string text, out uint ip) => TopologyStaticRouting.ParseIp(text, out ip) && ip != 0 && (ip >> 24) is not (0 or 127 or >= 224);
        if (!Host(address, out uint host) || !TopologyStaticRouting.ParseMask(mask, out uint subnet) || subnet == 0)
            return "Enter a valid unicast IPv4 address and subnet mask.";
        if (subnet < 0xfffffffe && ((host & ~subnet) == 0 || (host & ~subnet) == ~subnet))
            return "The address is the subnet's network or broadcast address.";
        if (gateway.Length > 0 && (!Host(gateway, out uint next) || next == host || (next & subnet) != (host & subnet)))
            return "The default gateway must be another unicast address in the same subnet.";
        if (dns.Length > 0 && !Host(dns, out _)) return "Enter a valid IPv4 DNS server address.";
        if (topology != null && device.Cli.Running.GetValueOrDefault(port)?.DhcpEnabled == true) TopologyDhcpServer.Release(topology, device, port);
        device.Cli.HostDhcpLeases.Remove(port);
        var previousRunning = device.Cli.Running.GetValueOrDefault(port);
        device.Cli.Running[port] = new TopologyCliInterface { Address = address, Mask = mask, AdminUp = enabled,
            Ipv6Address = previousRunning?.Ipv6Address ?? "",
            Ipv6HostGateway = previousRunning?.Ipv6HostGateway ?? "",
            Ipv6Autoconfig = previousRunning?.Ipv6Autoconfig ?? false
        };
        device.Cli.DefaultGateway = gateway; device.Cli.HostDnsServer = dns;
        var previousStartup = device.Cli.Startup.GetValueOrDefault(port);
        device.Cli.Startup[port] = new TopologyCliInterface { Address = address, Mask = mask, AdminUp = enabled,
            Ipv6Address = previousStartup?.Ipv6Address ?? "",
            Ipv6HostGateway = previousStartup?.Ipv6HostGateway ?? "",
            Ipv6Autoconfig = previousStartup?.Ipv6Autoconfig ?? false
        };
        device.Cli.StartupDefaultGateway = gateway; device.Cli.StartupHostDnsServer = dns;
        return null;
    }
}


