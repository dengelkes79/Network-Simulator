using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Runtime.CompilerServices;
using System.Text;
using System.Threading;

namespace CertExamStudio_V2._0;

public enum NativeTunnelMode { None, Ipv6OverIpv4, IpOverIpv6, SixToFour }

internal static class TopologyGre
{
    internal sealed record Transport(IPAddress Source, IPAddress Destination, string SourcePort,
        string EgressPort, IPAddress NextHop, string Vrf = "");
    internal sealed record Peer(TopologyDevice Device, string Port, Transport Outer, int Protocol);

    private sealed class Counters
    {
        internal long Ipv4In, Ipv4Out, Ipv6In, Ipv6Out;
    }

    private static readonly ConditionalWeakTable<NetworkTopologyData,
        ConcurrentDictionary<(TopologyDevice Device, string Port), Counters>> Accounting = new();

    // Resolve outer IP packets in the physical underlay. A tunnel route
    // cannot be used to bootstrap or recursively transport another tunnel.
    [ThreadStatic]
    private static bool _resolvingUnderlay;
    internal static bool ResolvingUnderlay => _resolvingUnderlay;

    internal static bool IsTunnel(string port) =>
        port.StartsWith("Tunnel", StringComparison.OrdinalIgnoreCase) &&
        int.TryParse(port.AsSpan(6), System.Globalization.NumberStyles.None,
            System.Globalization.CultureInfo.InvariantCulture, out _);

    internal static bool Address(string text, out uint ip) =>
        TopologyStaticRouting.ParseIp(text, out ip) &&
        ip != 0 && (ip >> 24) is > 0 and < 224 and not 127;

    internal static AddressFamily TransportFamily(TopologyCliInterface config) =>
        config.GreIpv6 || config.IpsecMode == "ipv6" || config.NativeTunnel == NativeTunnelMode.IpOverIpv6
            ? AddressFamily.InterNetworkV6 : AddressFamily.InterNetwork;

    internal static bool Native(TopologyCliInterface config) => config.IpInIp || config.NativeTunnel != NativeTunnelMode.None;

    internal static bool CarriesIpv4(TopologyCliInterface config) =>
        config.NativeTunnel is not (NativeTunnelMode.Ipv6OverIpv4 or NativeTunnelMode.SixToFour);

    internal static int Protocol(TopologyCliInterface config, bool ipv6) =>
        Native(config) ? (ipv6 ? 41 : 4) : 47;

    private static string ProtocolName(int protocol) => protocol switch { 4 => "ipip", 41 => "ipv6", _ => "gre" };

    internal static string Mode(TopologyCliInterface config) => config.NativeTunnel switch
    {
        NativeTunnelMode.Ipv6OverIpv4 => "IPv6/IP",
        NativeTunnelMode.IpOverIpv6 => "IP/IPv6",
        NativeTunnelMode.SixToFour => "IPv6/IP 6to4",
        _ => config.GreMultipoint ? "mGRE/IP" : config.IpInIp ? "IP/IP" : config.GreIpv6 ? "GRE/IPv6" : "GRE/IP"
    };

    internal static int Ipv4PayloadOverhead(TopologyCliInterface config) =>
        (TransportFamily(config) == AddressFamily.InterNetworkV6 ? 40 : 20) + (Native(config) ? 0 : 4);

    internal static IPAddress? SixToFourDestination(IPAddress address)
    {
        if (address.AddressFamily != AddressFamily.InterNetworkV6) return null;
        var bytes = address.GetAddressBytes();
        if (bytes[0] != 0x20 || bytes[1] != 0x02) return null;
        var endpoint = new IPAddress(bytes.AsSpan(2, 4));
        return Address(endpoint.ToString(), out _) && !endpoint.Equals(IPAddress.Broadcast) ? endpoint : null;
    }

    internal static (string Port, IPAddress Ip)? PhysicalSource(
        NetworkTopologyData topology, TopologyDevice device, string configured, AddressFamily family, string vrf = "")
    {
        if (configured.Length == 0) return null;
        bool literal = TopologyIpsec.Endpoint(configured, out var requested);
        foreach (var (port, config) in device.Cli.Running)
        {
            if (IsTunnel(port) || !config.Vrf.Equals(vrf, StringComparison.OrdinalIgnoreCase) ||
                (!literal && !port.Equals(configured, StringComparison.OrdinalIgnoreCase))) continue;
            var address = family == AddressFamily.InterNetwork ? config.Address : config.Ipv6Address.Split('/')[0];
            if (TopologyIpsec.Endpoint(address, out var ip) && ip.AddressFamily == family &&
                (!literal || requested.Equals(ip)) && TopologyStaticRouting.Up(device, port, topology))
                return (port, ip);
        }
        return null;
    }

    internal static bool VrfAware(TopologyCliInterface config) =>
        !Native(config) && !TopologyIpsec.Protected(config) &&
        TransportFamily(config) == AddressFamily.InterNetwork;

    internal static Transport? Underlay(NetworkTopologyData topology, TopologyDevice device, string port, bool inspectProtected = false, IPAddress? automaticDestination = null)
    {
        if (_resolvingUnderlay || TopologyIpsec.ResolvingUnderlay || !TopologyDevicePower.Ready(device) ||
            !device.Cli.Running.TryGetValue(port, out var config) || !config.AdminUp ||
            TopologyIpsec.Vti(config) || !inspectProtected && TopologyIpsec.ProtectedGre(config) ||
            (config.Vrf.Length != 0 || config.GreTransportVrf.Length != 0) && !VrfAware(config))
            return null;
        var family = TransportFamily(config);
        if (PhysicalSource(topology, device, config.GreSource, family, config.GreTransportVrf) is not { } source) return null;

        IPAddress? destination;
        if (config.GreMultipoint || config.NativeTunnel == NativeTunnelMode.SixToFour)
            destination = automaticDestination;
        else
            destination = TopologyIpsec.Endpoint(config.GreDestination, out var configured) ? configured : null;

        if (destination == null || destination.AddressFamily != family || source.Ip.Equals(destination)) return null;

        _resolvingUnderlay = true;
        try
        {
            if (family == AddressFamily.InterNetworkV6)
            {
                if (TopologyIpv6StaticForwarding.Interfaces(topology, device).Any(nic => nic.Address.Equals(destination)))
                    return null;
                var path = TopologyIpv6StaticForwarding.ResolveBgpHop(topology, device, destination, includeBgp: true);
                return path is { } link && !IsTunnel(link.Egress.Port)
                    ? new(source.Ip, destination, source.Port, link.Egress.Port, link.Gateway) : null;
            }
            TopologyStaticRouting.ParseIp(destination.ToString(), out uint target);
            var route = TopologyStaticRouting.Best(device, topology, target, config.GreTransportVrf);
            return route != null && route.Code != 'L' && route.Port != "Null0" && !IsTunnel(route.Port) &&
                (config.GreTransportVrf.Length == 0 || route.NextHopVrf.Length == 0)
                ? new(source.Ip, destination, source.Port, route.Port,
                    route.NextHop == 0 ? destination : IPAddress.Parse(TopologyStaticRouting.Format(route.NextHop)),
                    config.GreTransportVrf) : null;
        }
        finally { _resolvingUnderlay = false; }
    }

    internal static bool SixToFourUp(NetworkTopologyData topology, TopologyDevice device, TopologyCliInterface config) =>
        !_resolvingUnderlay && !TopologyIpsec.ResolvingUnderlay && TopologyDevicePower.Ready(device) &&
        config.AdminUp && config.Vrf.Length == 0 &&
        PhysicalSource(topology, device, config.GreSource, AddressFamily.InterNetwork) != null;

    internal static Peer? Resolve(NetworkTopologyData t, TopologyDevice device, string port,
        Func<string, TopologyCliInterface, bool> acceptsNextHop, string? capture = null, bool ipv6 = false,
        IPAddress? automaticDestination = null)
    {
        if (device.Cli.Running.GetValueOrDefault(port)?.GreMultipoint == true)
            return ipv6 ? null : TopologyDmvpn.Resolve(t, device, port, acceptsNextHop, capture);
        if (!device.Cli.Running.TryGetValue(port, out var local) ||
            (ipv6 ? local.IpInIp || local.Vrf.Length != 0 : !CarriesIpv4(local)) ||
            Underlay(t, device, port, automaticDestination: automaticDestination) is not { } outer)
            return null;

        int protocol = Protocol(local, ipv6);
        if (!Forward(t, device, outer, protocol, capture, out var endpoint) || endpoint == null || endpoint == device ||
            !TopologyDevicePower.Ready(endpoint)) return null;
        Peer? match = null;
        bool automatic = local.NativeTunnel == NativeTunnelMode.SixToFour;
        foreach (var (remotePort, config) in endpoint.Cli.Running)
        {
            if (!IsTunnel(remotePort) || !config.AdminUp ||
                !config.Vrf.Equals(local.Vrf, StringComparison.OrdinalIgnoreCase) ||
                !config.GreTransportVrf.Equals(outer.Vrf, StringComparison.OrdinalIgnoreCase) ||
                TopologyIpsec.Vti(config) || config.IpsecProfile.Length != 0 ||
                config.IpInIp != local.IpInIp || config.NativeTunnel != local.NativeTunnel ||
                TransportFamily(config) != outer.Source.AddressFamily ||
                (!automatic && (!TopologyIpsec.Endpoint(config.GreDestination, out var remoteDestination) ||
                    !remoteDestination.Equals(outer.Source))) ||
                PhysicalSource(t, endpoint, config.GreSource, outer.Source.AddressFamily, outer.Vrf) is not { } remote ||
                !remote.Ip.Equals(outer.Destination)) continue;
            if (match != null) return null;
            match = new(endpoint, remotePort, outer, protocol);
        }
        return match != null && acceptsNextHop(match.Port, endpoint.Cli.Running[match.Port]) ? match : null;
    }

    internal static bool Forward(NetworkTopologyData t, TopologyDevice device, Transport outer, int protocol,
        string? capture, out TopologyDevice? endpoint)
    {
        _resolvingUnderlay = true;
        try
        {
            string name = ProtocolName(protocol);
            if (outer.Source.AddressFamily == AddressFamily.InterNetworkV6)
                return TopologyIpv6StaticForwarding.ForwardTunnelOuter(t, device, outer.Source, outer.Destination,
                    name.ToUpperInvariant(), capture, out endpoint);
            TopologyStaticRouting.ParseIp(outer.Source.ToString(), out uint source);
            TopologyStaticRouting.ParseIp(outer.Destination.ToString(), out uint destination);
            return TopologyStaticRouting.ForwardTunnelOuter(device, t, source, destination, name, capture, out endpoint, outer.Vrf);
        }
        finally { _resolvingUnderlay = false; }
    }

    internal static void Observe(NetworkTopologyData t, TopologyDevice device, Peer peer, string description) =>
        Forward(t, device, peer.Outer, peer.Protocol, description, out _);

    private static Counters For(NetworkTopologyData t, TopologyDevice d, string port) =>
        Accounting.GetOrCreateValue(t).GetOrAdd((d, port), _ => new());

    internal static void Record(NetworkTopologyData t, TopologyDevice device, string port, Peer peer, bool ipv6) =>
        Record(t, device, port, peer.Device, peer.Port, ipv6);

    internal static void Record(NetworkTopologyData t, TopologyDevice device, string port,
        TopologyDevice receiver, string receiverPort, bool ipv6)
    {
        var sent = For(t, device, port);
        var received = For(t, receiver, receiverPort);
        if (ipv6)
        {
            Interlocked.Increment(ref sent.Ipv6Out);
            Interlocked.Increment(ref received.Ipv6In);
        }
        else
        {
            Interlocked.Increment(ref sent.Ipv4Out);
            Interlocked.Increment(ref received.Ipv4In);
        }
    }

    internal static void Reset(NetworkTopologyData t, TopologyDevice device, string? port = null)
    {
        if (!Accounting.TryGetValue(t, out var counters)) return;
        foreach (var key in counters.Keys.Where(k => k.Device == device && (port == null || k.Port == port)))
            counters.TryRemove(key, out _);
    }

    internal static void Append(StringBuilder sb, TopologyCliInterface config)
    {
        if (config.GreSource.Length > 0) sb.Append("\n tunnel source ").Append(config.GreSource);
        TopologyDmvpn.Append(sb, config);
        if (config.GreTransportVrf.Length > 0) sb.Append("\n tunnel vrf ").Append(config.GreTransportVrf);
        if (config.GreDestination.Length > 0) sb.Append("\n tunnel destination ").Append(config.GreDestination);
        if (TopologyIpsec.Vti(config)) sb.Append("\n tunnel mode ipsec ").Append(config.IpsecMode);
        else if (Native(config))
            sb.Append("\n tunnel mode ").Append(config.NativeTunnel switch
            {
                NativeTunnelMode.Ipv6OverIpv4 => "ipv6ip",
                NativeTunnelMode.IpOverIpv6 => "ipv6",
                NativeTunnelMode.SixToFour => "ipv6ip 6to4",
                _ => "ipip"
            });
        else if (config.GreModeExplicit || config.GreIpv6)
            sb.Append("\n tunnel mode gre ").Append(config.GreIpv6 ? "ipv6" : "ip");
        if (config.IpsecProfile.Length > 0) sb.Append("\n tunnel protection ipsec profile ").Append(config.IpsecProfile);
    }

    internal static string Show(NetworkTopologyData? t, TopologyDevice d, string port, bool accounting, bool transport)
    {
        var names = d.Cli.Running.Keys.Where(IsTunnel).OrderBy(name => name, StringComparer.Ordinal).ToArray();
        if (port.Length != 0)
        {
            names = names.Where(name => TopologyCliEngine.InterfaceNameMatches(name, port)).ToArray();
            if (names.Length == 0) return "% Unknown tunnel interface.";
        }
        if (names.Length == 0) return "No tunnel interfaces configured.";
        var result = new List<string>();
        foreach (var name in names)
        {
            var config = d.Cli.Running[name];
            bool vti = TopologyIpsec.Vti(config);
            var outer = t == null || vti ? null : Underlay(t, d, name, inspectProtected: true);
            bool protectedTunnel = TopologyIpsec.Protected(config);
            bool automatic = config.NativeTunnel == NativeTunnelMode.SixToFour;
            bool up = config.GreMultipoint ? t != null && TopologyDmvpn.Up(t, d, name) :
                protectedTunnel ? t != null && TopologyIpsec.Up(t, d, name) :
                automatic ? t != null && SixToFourUp(t, d, config) : outer != null;
            string status = !config.AdminUp ? "administratively down" : up ? "up" : "down";
            string protocol = up ? "up" : "down";
            string source = config.GreSource.Length == 0 ? "unconfigured" : config.GreSource;
            string destination = config.GreMultipoint ? "resolved by NHRP" : automatic ? "derived from 6to4 IPv6 address" :
                config.GreDestination.Length == 0 ? "unconfigured" : config.GreDestination;
            if (outer != null) source = $"{outer.Source} ({outer.SourcePort})";
            result.Add($"{name} is {status}, line protocol is {protocol}");
            result.Add("  Hardware is Tunnel");
            if (config.Address != "unassigned") result.Add($"  Internet address is {config.Address} mask {config.Mask}");
            if (config.Ipv6Address.Length > 0) result.Add("  IPv6 address is " + config.Ipv6Address);
            result.Add($"  Tunnel source {source}, destination {destination}");
            if (config.Vrf.Length > 0 || config.GreTransportVrf.Length > 0)
                result.Add($"  Tunnel VRFs: payload {(config.Vrf.Length == 0 ? "global" : config.Vrf)}, transport {(config.GreTransportVrf.Length == 0 ? "global" : config.GreTransportVrf)}");
            if (vti)
            {
                result.Add($"  Tunnel protocol/transport IPsec/{config.IpsecMode.ToUpperInvariant()}");
                result.Add("  Tunnel protection IPsec profile " + config.IpsecProfile);
                continue;
            }
            string encapsulation = config.NativeTunnel switch
            {
                NativeTunnelMode.Ipv6OverIpv4 or NativeTunnelMode.SixToFour => "IPv4 protocol 41",
                NativeTunnelMode.IpOverIpv6 => "IPv6 Next Header 4 (IPv4) or 41 (IPv6)",
                _ => "IPv4 protocol 4"
            };
            result.Add(Native(config) ? $"  Tunnel protocol/transport {Mode(config)}, {encapsulation}" :
                $"  Tunnel protocol/transport {Mode(config)}, key disabled, sequencing disabled");
            if (protectedTunnel) result.Add("  Tunnel protection IPsec profile " + config.IpsecProfile);
            result.Add("  Keepalive not set");
            if (transport)
            {
                string family = TransportFamily(config) == AddressFamily.InterNetworkV6 ? "IPv6" : "IP";
                result.Add((automatic || config.GreMultipoint) && up ? "  IP transport: destination resolved per packet" : outer == null ? $"  {family} transport: unresolved" :
                    $"  {family} transport: output interface {outer.EgressPort}, next hop {outer.NextHop}");
            }
            if (accounting && t != null)
            {
                var packets = For(t, d, name);
                result.Add("  Protocol  Packets In  Packets Out");
                result.Add($"  IPv4      {Interlocked.Read(ref packets.Ipv4In),10}  {Interlocked.Read(ref packets.Ipv4Out),11}");
                result.Add($"  IPv6      {Interlocked.Read(ref packets.Ipv6In),10}  {Interlocked.Read(ref packets.Ipv6Out),11}");
            }
        }
        return string.Join("\n", result);
    }
}

public sealed partial class TopologyCliEngine
{
    private IEnumerable<string[]> GreGrammar(int mode)
    {
        if (_device.Kind != "Router" || IsNxos) yield break;
        string[] rules = mode switch
        {
            1 => new[] { "show interfaces tunnel", "show interfaces tunnel <number>",
                "show interfaces tunnel <number> accounting", "show interfaces <tunnel>",
                "show interfaces <tunnel> accounting", "show tunnel interface", "show tunnel interface tunnel <number>" },
            3 when TopologyGre.IsTunnel(_iface) => new[] { "tunnel source <source>", "tunnel source <type> <number>",
                "tunnel destination <address>", "tunnel vrf <name>", "no tunnel vrf", "tunnel mode gre ip", "tunnel mode gre ipv6", "no tunnel source",
                "no tunnel destination", "no tunnel mode", "no tunnel mode gre ip", "no tunnel mode gre ipv6",
                "tunnel mode ipip", "no tunnel mode ipip", "tunnel mode ipv6ip", "no tunnel mode ipv6ip",
                "tunnel mode ipv6", "no tunnel mode ipv6", "tunnel mode ipv6ip 6to4", "no tunnel mode ipv6ip 6to4" },
            _ => Array.Empty<string>()
        };
        foreach (var rule in rules) yield return rule.Split(' ');
    }

    private bool TryGre(string[] tokens, out string result)
    {
        result = "";
        var words = tokens[0] == "do" ? tokens[1..] : tokens;
        if (words.Length >= 3 && words[0] == "show")
        {
            if (words[1] == "tunnel" && words[2] == "interface")
                result = TopologyGre.Show(_topology, _device, words.Length == 5 ? "Tunnel" + words[4] : "", false, true);
            else if (words[1] == "interfaces" &&
                (words[2].Equals("tunnel", StringComparison.OrdinalIgnoreCase) ||
                 _state.Running.Keys.Any(p => TopologyGre.IsTunnel(p) && InterfaceNameMatches(p, words[2])) ||
                 TopologyGre.IsTunnel(words[2])))
            {
                bool accounting = words[^1] == "accounting";
                string port = words[2].Equals("tunnel", StringComparison.OrdinalIgnoreCase)
                    ? words.Length > 3 ? "Tunnel" + words[3] : "" : words[2];
                if (port.Length > 0 && !_state.Running.Keys.Any(p => TopologyGre.IsTunnel(p) && InterfaceNameMatches(p, port)))
                    result = "% Unknown tunnel interface.";
                else result = TopologyGre.Show(_topology, _device, port, accounting, false);
            }
            else return false;
            return true;
        }
        bool no = words[0] == "no";
        if (no) words = words[1..];
        if (_mode == 2 && no && words.Length == 2 && words[0] == "interface")
        {
            string? port = _state.Running.Keys.FirstOrDefault(p => TopologyGre.IsTunnel(p) && InterfaceNameMatches(p, words[1]));
            if (port == null) result = "% Unknown tunnel interface.";
            else
            {
                _state.Running.Remove(port);
                if (_topology != null)
                {
                    TopologyGre.Reset(_topology, _device, port);
                    TopologyIpsec.Reset(_topology, _device, port);
                }
                ConfigurationChanged?.Invoke();
            }
            return true;
        }
        if (_mode != 3 || words.Length < 2 || words[0] != "tunnel" || !TopologyGre.IsTunnel(_iface) ||
            !_state.Running.TryGetValue(_iface, out var config)) return false;
        switch (words[1])
        {
            case "vrf":
                if (no) config.GreTransportVrf = "";
                else if (words.Length != 3 || words[2].Length > 64 ||
                    words[2].Any(ch => !char.IsLetterOrDigit(ch) && ch is not ('-' or '_')))
                    result = "% Invalid tunnel transport VRF.";
                else if (!TopologyGre.VrfAware(config))
                    result = "% Tunnel transport VRF requires unprotected GRE over IPv4.";
                else config.GreTransportVrf = words[2];
                break;
            case "source":
                if (no) config.GreSource = "";
                else
                {
                    string source = string.Concat(words.Skip(2));
                    var selected = InterfaceOptions(source).Where(p => !TopologyGre.IsTunnel(p)).ToArray();
                    if (TopologyIpsec.Endpoint(source, out var ip)) config.GreSource = ip.ToString();
                    else if (selected.Length == 1) config.GreSource = selected[0];
                    else result = "% Use an IP address or an underlay interface for the tunnel source.";
                }
                break;
            case "destination":
                if (no) config.GreDestination = "";
                else if (config.GreMultipoint)
                    result = "% Multipoint GRE uses NHRP to resolve tunnel destinations.";
                else if (config.NativeTunnel == NativeTunnelMode.SixToFour)
                    result = "% 6to4 derives the tunnel destination from the IPv6 next hop.";
                else if (words.Length == 3 && TopologyIpsec.Endpoint(words[2], out var destination))
                    config.GreDestination = destination.ToString();
                else result = "% Use a unicast IP tunnel destination.";
                break;
            case "mode":
                bool ipInIp = words.Length == 3 && words[2] == "ipip";
                var native = words.ElementAtOrDefault(2) switch
                {
                    "ipv6ip" when words.Length == 4 => NativeTunnelMode.SixToFour,
                    "ipv6ip" => NativeTunnelMode.Ipv6OverIpv4,
                    "ipv6" => NativeTunnelMode.IpOverIpv6,
                    _ => NativeTunnelMode.None
                };
                bool gre = words.Length == 4 && words[2] == "gre";
                if (no && words.Length > 2 &&
                    (ipInIp && !config.IpInIp || native != NativeTunnelMode.None && config.NativeTunnel != native ||
                     gre && (TopologyGre.Native(config) || TopologyIpsec.Vti(config) || config.GreIpv6 != (words[3] == "ipv6"))))
                    break;
                if (!no && (config.GreTransportVrf.Length != 0 || config.Vrf.Length != 0) &&
                    (ipInIp || native != NativeTunnelMode.None || gre && words[3] == "ipv6"))
                {
                    result = "% Tunnel VRFs require unprotected GRE over IPv4.";
                    break;
                }
                if (!no && (ipInIp || native != NativeTunnelMode.None) && config.IpsecProfile.Length != 0)
                {
                    result = "% Remove the tunnel IPsec profile before enabling IP-in-IP.";
                    break;
                }
                if (!no && native == NativeTunnelMode.SixToFour && config.GreDestination.Length != 0)
                {
                    result = "% Remove the configured tunnel destination before enabling 6to4.";
                    break;
                }
                config.GreMultipoint = false;
                config.IpsecMode = "";
                config.IpInIp = !no && ipInIp;
                config.NativeTunnel = no ? NativeTunnelMode.None : native;
                config.GreModeExplicit = !no && gre;
                config.GreIpv6 = !no && gre && words[3] == "ipv6";
                break;
            default:
                return false;
        }
        if (result.Length == 0) ConfigurationChanged?.Invoke();
        return true;
    }
}
