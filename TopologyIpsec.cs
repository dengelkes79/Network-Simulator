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

public sealed class TopologyIpsecSettings
{
    public Dictionary<string, TopologyIkeKeyring> Keyrings { get; set; } = new();
    public Dictionary<string, TopologyIkeProfile> IkeProfiles { get; set; } = new();
    public Dictionary<string, int> Transforms { get; set; } = new();
    public HashSet<string> TransportTransforms { get; set; } = new();
    public Dictionary<string, TopologyIpsecProfile> Profiles { get; set; } = new();
}

public sealed class TopologyIkeKeyring
{
    public Dictionary<string, TopologyIkePeer> Peers { get; set; } = new();
}

public sealed class TopologyIkePeer
{
    public string Address { get; set; } = "";
    public string LocalKey { get; set; } = "";
    public string RemoteKey { get; set; } = "";
}

public sealed class TopologyIkeProfile
{
    public string RemoteAddress { get; set; } = "";
    public bool LocalPsk { get; set; }
    public bool RemotePsk { get; set; }
    public string Keyring { get; set; } = "";
}

public sealed class TopologyIpsecProfile
{
    public string IkeProfile { get; set; } = "";
    public string TransformSet { get; set; } = "";
}

// Models IKEv2 authentication, ESP security associations and packet forwarding.
// The simulator does not perform encryption or send real network packets.
internal static class TopologyIpsec
{
    [ThreadStatic] internal static bool ResolvingUnderlay;

    internal sealed record PayloadPeer(TopologyDevice Device, string Port, IPAddress Source, IPAddress Destination);
    private sealed record Profile(string LocalKey, string RemoteKey, int AesBits, bool Transport);
    private sealed record Result(PayloadPeer? Peer, string Reason, bool IkeReady = false,
        Profile? Local = null, Profile? Remote = null, int PeerBoot = 0, int LocalBoot = 0)
    {
        internal bool Established => Peer != null && IkeReady && Reason.Length == 0;
    }
    private sealed class Session
    {
        internal Result Last = new(null, "No session");
        internal long Encrypted, Decrypted;
    }

    private static readonly ConditionalWeakTable<NetworkTopologyData,
        ConcurrentDictionary<(TopologyDevice Device, string Port), Session>> Sessions = new();

    internal static bool Vti(TopologyCliInterface? config) => config?.IpsecMode is "ipv4" or "ipv6";

    internal static bool ProtectedGre(TopologyCliInterface? config) =>
        config != null && !TopologyGre.Native(config) && !Vti(config) && config.IpsecProfile.Length != 0;

    internal static bool Protected(TopologyCliInterface? config) => Vti(config) || ProtectedGre(config);

    internal static bool Endpoint(string text, out IPAddress ip)
    {
        if (TopologyGre.Address(text, out uint ipv4))
        {
            ip = IPAddress.Parse(TopologyStaticRouting.Format(ipv4));
            return true;
        }
        if (TopologyIpv6StaticForwarding.Unicast(text, out var ipv6) && !ipv6.IsIPv6LinkLocal &&
            !ipv6.IsIPv6Multicast && !ipv6.IsIPv4MappedToIPv6 && !IPAddress.IsLoopback(ipv6) && !ipv6.Equals(IPAddress.IPv6Any))
        {
            ip = ipv6;
            return true;
        }
        ip = IPAddress.None;
        return false;
    }

    internal static bool ExactPeer(string ip, string? mask, out string canonical)
    {
        canonical = "";
        if (mask == null && ip.EndsWith("/128", StringComparison.Ordinal))
        {
            ip = ip[..^4];
            if (!ip.Contains(':')) return false;
            mask = "128";
        }
        if (!Endpoint(ip, out var address)) return false;
        if (mask != null && mask != (address.AddressFamily == AddressFamily.InterNetwork ? "255.255.255.255" : "128"))
            return false;
        canonical = address.ToString();
        return true;
    }

    internal static string PeerMask(string address) =>
        address.Contains(':') ? "128" : "255.255.255.255";

    private static bool Outer(NetworkTopologyData t, TopologyDevice source, IPAddress from, IPAddress to,
        string? description, out TopologyDevice? endpoint)
    {
        bool previous = ResolvingUnderlay;
        ResolvingUnderlay = true;
        try
        {
            if (from.AddressFamily == AddressFamily.InterNetwork)
            {
                TopologyStaticRouting.ParseIp(from.ToString(), out uint outerSource);
                TopologyStaticRouting.ParseIp(to.ToString(), out uint outerDestination);
                return TopologyStaticRouting.ForwardTunnelOuter(source, t, outerSource, outerDestination,
                    "esp", description, out endpoint);
            }
            return TopologyIpv6StaticForwarding.ForwardTunnelOuter(t, source, from, to, "ESP", description, out endpoint);
        }
        finally { ResolvingUnderlay = previous; }
    }

    private static Profile? FindProfile(TopologyDevice device, TopologyCliInterface cfg, IPAddress remote)
    {
        var config = device.Cli.RoutingFeatures.Ipsec;
        if (!config.Profiles.TryGetValue(cfg.IpsecProfile, out var protection) ||
            !config.IkeProfiles.TryGetValue(protection.IkeProfile, out var ike) ||
            !ike.LocalPsk || !ike.RemotePsk || ike.RemoteAddress != remote.ToString() ||
            !config.Keyrings.TryGetValue(ike.Keyring, out var keyring)) return null;
        var peers = keyring.Peers.Values.Where(peer => peer.Address == remote.ToString()).ToArray();
        if (peers.Length != 1 || peers[0].LocalKey.Length == 0 || peers[0].RemoteKey.Length == 0) return null;
        return new(peers[0].LocalKey, peers[0].RemoteKey, config.Transforms.GetValueOrDefault(protection.TransformSet),
            config.TransportTransforms.Contains(protection.TransformSet));
    }

    private static Result Negotiate(NetworkTopologyData t, TopologyDevice d, string port)
    {
        if (!TopologyDevicePower.Ready(d) || !d.Cli.Running.TryGetValue(port, out var cfg) ||
            !cfg.AdminUp || !Protected(cfg) || cfg.Vrf.Length != 0)
            return new(null, "Interface unavailable");
        var family = TopologyGre.TransportFamily(cfg);
        if (!Endpoint(cfg.GreDestination, out var to) || to.AddressFamily != family ||
            TopologyGre.PhysicalSource(t, d, cfg.GreSource, family) is not { } source || source.Ip.Equals(to))
            return new(null, "Missing or invalid tunnel endpoints");
        var from = source.Ip;
        if (!Outer(t, d, from, to, null, out var remote) || remote == null || remote == d ||
            !TopologyDevicePower.Ready(remote) ||
            !Outer(t, remote, to, from, null, out var returnEndpoint) || returnEndpoint != d)
            return new(null, "Underlay unreachable");
        var partners = remote.Cli.Running.Where(item => TopologyGre.IsTunnel(item.Key) &&
            item.Value.AdminUp && item.Value.Vrf.Length == 0 && Protected(item.Value) &&
            item.Value.IpsecMode == cfg.IpsecMode && TopologyGre.TransportFamily(item.Value) == family &&
            Endpoint(item.Value.GreDestination, out var destination) && destination.Equals(from) &&
            TopologyGre.PhysicalSource(t, remote, item.Value.GreSource, family)?.Ip.Equals(to) == true).ToArray();
        if (partners.Length != 1) return new(null, "Reciprocal IPsec tunnel unavailable");
        var peer = new PayloadPeer(remote, partners[0].Key, from, to);
        var localProfile = FindProfile(d, cfg, to);
        var remoteProfile = FindProfile(remote, partners[0].Value, from);
        if (localProfile == null || remoteProfile == null)
            return new(peer, "IKEv2 profile, peer identity or keyring is incomplete");
        if (localProfile.LocalKey != remoteProfile.RemoteKey || localProfile.RemoteKey != remoteProfile.LocalKey)
            return new(peer, "IKEv2 authentication failed");
        string reason = localProfile.AesBits == 0 || localProfile.AesBits != remoteProfile.AesBits ||
            localProfile.Transport != remoteProfile.Transport
            ? "ESP transform mismatch or missing transform-set"
            : Vti(cfg) && localProfile.Transport ? "IPsec VTI requires a tunnel-mode transform" : "";
        return new(peer, reason, true, localProfile, remoteProfile, remote.PowerGeneration, d.PowerGeneration);
    }

    private static Session Refresh(NetworkTopologyData t, TopologyDevice d, string port)
    {
        var result = Negotiate(t, d, port);
        var session = Sessions.GetOrCreateValue(t).GetOrAdd((d, port), _ => new());
        lock (session)
        {
            if (session.Last != result)
            {
                if (session.Last.Established || result.Established || session.Last.Reason != result.Reason)
                    ProtocolEventJournal.Record(t, d, "IPsec", port + (result.Established
                        ? " IKEv2 and ESP security associations established" : " " + result.Reason));
                Interlocked.Exchange(ref session.Encrypted, 0);
                Interlocked.Exchange(ref session.Decrypted, 0);
                session.Last = result;
            }
        }
        return session;
    }

    internal static bool Up(NetworkTopologyData t, TopologyDevice d, string port) =>
        !ResolvingUnderlay && !TopologyGre.ResolvingUnderlay && Refresh(t, d, port).Last.Established;

    internal static PayloadPeer? Resolve(NetworkTopologyData t, TopologyDevice d, string port, bool ipv6,
        Func<TopologyCliInterface, bool> matchesNextHop)
    {
        var session = Refresh(t, d, port);
        var sa = session.Last;
        bool protectedGre = ProtectedGre(d.Cli.Running.GetValueOrDefault(port));
        return sa.Established && sa.Peer is { } peer &&
            (protectedGre || (peer.Source.AddressFamily == AddressFamily.InterNetworkV6) == ipv6) &&
            peer.Device.Cli.Running.TryGetValue(peer.Port, out var cfg) && matchesNextHop(cfg)
                ? peer : null;
    }

    internal static bool Transfer(NetworkTopologyData t, TopologyDevice d, string port, PayloadPeer peer,
        bool count, bool capture, bool ipv6 = false)
    {
        if (!Outer(t, d, peer.Source, peer.Destination,
            capture ? PayloadDescription(d, port, ipv6) : null,
            out var receiver) || receiver != peer.Device) return false;
        if (count)
        {
            var sent = Refresh(t, d, port);
            var incoming = Refresh(t, peer.Device, peer.Port);
            if (!sent.Last.Established || !incoming.Last.Established) return false;
            Interlocked.Increment(ref sent.Encrypted);
            Interlocked.Increment(ref incoming.Decrypted);
        }
        return true;
    }

    private static string PayloadDescription(TopologyDevice device, string port, bool ipv6)
    {
        string gre = ProtectedGre(device.Cli.Running.GetValueOrDefault(port)) ? "GRE protocol 47 with " : "";
        return $"IPsec ESP protocol 50, protected {gre}{(ipv6 ? "IPv6" : "IPv4")} payload (simulated)";
    }

    internal static void ObserveIpv6(NetworkTopologyData t, TopologyDevice d, string port, PayloadPeer peer) =>
        Outer(t, d, peer.Source, peer.Destination, PayloadDescription(d, port, ipv6: true), out _);

    internal static void Reset(NetworkTopologyData t, TopologyDevice d, string? port = null)
    {
        if (!Sessions.TryGetValue(t, out var table)) return;
        foreach (var key in table.Keys.Where(key => key.Device == d && (port == null || key.Port == port)))
            table.TryRemove(key, out _);
    }

    internal static void ObserveSessions(NetworkTopologyData t)
    {
        foreach (var d in t.Devices)
            foreach (var (port, _) in d.Cli.Running.Where(pair => TopologyGre.IsTunnel(pair.Key) && Protected(pair.Value)))
                Refresh(t, d, port);
    }

    internal static string Show(NetworkTopologyData? t, TopologyDevice d, string[] args)
    {
        if (t == null) return "% Topology unavailable.";
        string selector = "";
        int tunnel = Array.IndexOf(args, "tunnel");
        int iface = Array.IndexOf(args, "interface");
        if (tunnel >= 0) selector = "Tunnel" + args[tunnel + 1];
        else if (iface >= 0) selector = args[iface + 1];
        if (iface >= 0 && !TopologyGre.IsTunnel(selector)) return "% Expected a tunnel interface.";
        bool isIke = args[2] == "ikev2", isIpsec = args[2] == "ipsec";
        string? addressFilter = args.ElementAtOrDefault(4);
        bool localFilter = isIke && addressFilter == "local";
        bool remoteFilter = isIke && addressFilter == "remote";
        IPAddress? selectedAddress = null;
        if (localFilter || remoteFilter)
        {
            if (!Endpoint(args[5], out var filter)) return "% Specify a unicast IPv4 or IPv6 address.";
            selectedAddress = filter;
        }
        IPAddress? ipsecPeer = null;
        if (isIpsec && addressFilter == "peer")
        {
            if (!Endpoint(args[5], out var peer)) return "% Specify a unicast IPv4 or IPv6 address.";
            ipsecPeer = peer;
        }
        var rows = d.Cli.Running.Where(pair => TopologyGre.IsTunnel(pair.Key) && Protected(pair.Value) &&
            (selector.Length == 0 || pair.Key.Equals(selector, StringComparison.OrdinalIgnoreCase)) &&
            (ipsecPeer == null || IPAddress.TryParse(pair.Value.GreDestination, out var remote) && ipsecPeer.Equals(remote)) &&
            (!args.Contains("ipv6") || TopologyGre.TransportFamily(pair.Value) == AddressFamily.InterNetworkV6)).OrderBy(pair => pair.Key).ToArray();
        if (rows.Length == 0) return "No matching IPsec tunnel interfaces.";
        var lines = new List<string> { isIke ? "IKEv2 security associations (simulated)" :
            isIpsec ? "IPsec ESP security associations (simulated)" : "Crypto sessions (simulated)" };
        foreach (var (port, cfg) in rows)
        {
            var session = Refresh(t, d, port);
            var status = session.Last;
            bool gre = ProtectedGre(cfg);
            string transport = gre ? TopologyGre.Mode(cfg) : cfg.IpsecMode.ToUpperInvariant();
            string local = status.Peer?.Source.ToString() ??
                TopologyGre.PhysicalSource(t, d, cfg.GreSource, TopologyGre.TransportFamily(cfg))?.Ip.ToString() ?? cfg.GreSource;
            if (selectedAddress != null && selectedAddress.ToString() != (localFilter ? local : cfg.GreDestination)) continue;
            lines.Add($"{port} {transport} local {local} remote {cfg.GreDestination}");
            if (gre && !isIke) lines.Add($"  IPSEC FLOW: permit 47 host {local} host {cfg.GreDestination}");
            if (!isIpsec) lines.Add("  IKEv2 SA: " + (status.IkeReady ? "READY" : "DOWN"));
            if (!isIke) lines.Add("  IPsec SA: " + (status.Established ? "ACTIVE" : "DOWN"));
            if (!isIke && !isIpsec)
                lines.Add("  Session status: " + (status.Established ? "UP-ACTIVE" : "DOWN"));
            if (status.Established && (args.Contains("detail") || args.Contains("detailed")))
                lines.Add($"  Authentication: pre-shared key, ESP AES-{status.Local!.AesBits} SHA-256 HMAC, " +
                    (status.Local.Transport ? "transport mode" : "tunnel mode"));
            if (status.Reason.Length > 0) lines.Add("  " + status.Reason);
            if (!isIke)
            {
                long encrypted = Interlocked.Read(ref session.Encrypted);
                long decrypted = Interlocked.Read(ref session.Decrypted);
                lines.Add($"  #pkts encaps: {encrypted}, #pkts encrypt: {encrypted}");
                lines.Add($"  #pkts decaps: {decrypted}, #pkts decrypt: {decrypted}");
            }
        }
        return lines.Count == 1 ? "No matching IKEv2 security associations." : string.Join("\n", lines);
    }

    internal static void Append(StringBuilder sb, TopologyIpsecSettings config)
    {
        foreach (var (name, ring) in config.Keyrings.OrderBy(p => p.Key))
        {
            sb.Append($"\ncrypto ikev2 keyring {name}");
            foreach (var (peerName, peer) in ring.Peers.OrderBy(p => p.Key))
            {
                sb.Append($"\n peer {peerName}");
                if (peer.Address.Length > 0) sb.Append($"\n  address {peer.Address} {PeerMask(peer.Address)}");
                if (peer.LocalKey.Length > 0) sb.Append($"\n  pre-shared-key local {peer.LocalKey}");
                if (peer.RemoteKey.Length > 0) sb.Append($"\n  pre-shared-key remote {peer.RemoteKey}");
                sb.Append("\n !");
            }
            sb.Append("\n!");
        }
        foreach (var (name, profile) in config.IkeProfiles.OrderBy(p => p.Key))
        {
            sb.Append($"\ncrypto ikev2 profile {name}");
            if (profile.RemoteAddress.Length > 0)
                sb.Append($"\n match identity remote address {profile.RemoteAddress}{(profile.RemoteAddress.Contains(':') ? "/128" : " 255.255.255.255")}");
            if (profile.LocalPsk) sb.Append("\n authentication local pre-share");
            if (profile.RemotePsk) sb.Append("\n authentication remote pre-share");
            if (profile.Keyring.Length > 0) sb.Append("\n keyring local ").Append(profile.Keyring);
            sb.Append("\n!");
        }
        foreach (var (name, bits) in config.Transforms.OrderBy(p => p.Key))
            sb.Append($"\ncrypto ipsec transform-set {name} esp-aes {bits} esp-sha256-hmac\n mode " +
                (config.TransportTransforms.Contains(name) ? "transport" : "tunnel") + "\n!");
        foreach (var (name, profile) in config.Profiles.OrderBy(p => p.Key))
        {
            sb.Append($"\ncrypto ipsec profile {name}");
            if (profile.TransformSet.Length > 0) sb.Append("\n set transform-set ").Append(profile.TransformSet);
            if (profile.IkeProfile.Length > 0) sb.Append("\n set ikev2-profile ").Append(profile.IkeProfile);
            sb.Append("\n!");
        }
    }
}

public sealed partial class TopologyCliEngine
{
    private const int IkeKeyringMode = 50, IkePeerMode = 51, IkeProfileMode = 52,
        IpsecTransformMode = 53, IpsecProfileMode = 54;
    private string _cryptoName = "", _cryptoPeer = "";

    private IEnumerable<string[]> IpsecGrammar(int mode)
    {
        if (_device.Kind != "Router" || IsNxos) yield break;
        string[] commands = mode switch
        {
            1 => new[] { "show crypto ikev2 sa", "show crypto ikev2 sa detail", "show crypto ikev2 sa detailed",
                "show crypto ikev2 session", "show crypto ikev2 session detail",
                "show crypto session", "show crypto session detail",
                "show crypto ikev2 profile", "show crypto ikev2 profile <name>",
                "show crypto ipsec profile", "show crypto ipsec profile <name>",
                "show crypto ipsec transform-set", "show crypto ipsec transform-set <name>" },
            2 => new[] { "crypto ikev2 keyring <name>", "no crypto ikev2 keyring <name>",
                "crypto ikev2 profile <name>", "no crypto ikev2 profile <name>",
                "crypto ipsec transform-set <name> esp-aes <bits> esp-sha256-hmac",
                "no crypto ipsec transform-set <name>", "crypto ipsec profile <name>", "no crypto ipsec profile <name>" },
            3 when TopologyGre.IsTunnel(_iface) => new[] { "tunnel mode ipsec ipv4", "tunnel mode ipsec ipv6",
                "no tunnel mode ipsec ipv4", "no tunnel mode ipsec ipv6",
                "tunnel protection ipsec profile <name>", "no tunnel protection ipsec profile",
                "no tunnel protection ipsec profile <name>" },
            IkeKeyringMode => new[] { "peer <name>", "no peer <name>", "exit", "end" },
            IkePeerMode => new[] { "address <address>", "address <address> <mask>", "no address",
                "pre-shared-key local <key>", "pre-shared-key remote <key>",
                "no pre-shared-key local", "no pre-shared-key remote", "exit", "end" },
            IkeProfileMode => new[] { "match identity remote address <address>", "match identity remote address <address> <mask>",
                "no match identity remote address", "authentication local pre-share", "authentication remote pre-share",
                "no authentication local pre-share", "no authentication remote pre-share",
                "keyring local <name>", "no keyring local", "exit", "end" },
            IpsecTransformMode => new[] { "mode tunnel", "mode transport", "exit", "end" },
            IpsecProfileMode => new[] { "set transform-set <name>", "set ikev2-profile <name>",
                "no set transform-set", "no set ikev2-profile", "exit", "end" },
            _ => Array.Empty<string>()
        };
        foreach (string command in commands) yield return command.Split(' ');
        if (mode != 1) yield break;
        foreach (string selector in new[] { "local", "remote" })
        {
            yield return ("show crypto ikev2 sa " + selector + " <address>").Split(' ');
            yield return ("show crypto ikev2 sa " + selector + " <address> detailed").Split(' ');
        }
        yield return "show crypto ipsec sa peer <address>".Split(' ');
        yield return "show crypto ipsec sa peer <address> detail".Split(' ');
        foreach (string family in new[] { "", " ipv6" })
        foreach (string tunnel in new[] { "", " tunnel <number>", " interface tunnel <number>", " interface <ifname>" })
        foreach (string detail in new[] { "", " detail", " detailed" })
            yield return ("show crypto ipsec sa" + family + tunnel + detail).Split(' ');
        foreach (string tunnel in new[] { "tunnel <number>", "<ifname>" })
        foreach (string detail in new[] { "", " detail" })
            yield return ("show crypto session interface " + tunnel + detail).Split(' ');
    }

    private bool TryIpsec(string[] tokens, out string result)
    {
        result = "";
        var args = tokens[0] == "do" ? tokens[1..] : tokens;
        if (args.Length >= 3 && args[0] == "show" && args[1] == "crypto")
        {
            result = args.Length >= 4 && args[3] is "profile" or "transform-set"
                ? ShowIpsecConfiguration(args) : TopologyIpsec.Show(_topology, _device, args);
            return true;
        }

        bool no = args[0] == "no";
        if (no) args = args[1..];
        var configs = _state.RoutingFeatures.Ipsec;
        if (_mode == 3 && args.Length >= 3 && args[0] == "tunnel" &&
            TopologyGre.IsTunnel(_iface) && _state.Running.TryGetValue(_iface, out var tunnel))
        {
            if (!no && (tunnel.Vrf.Length != 0 || tunnel.GreTransportVrf.Length != 0) &&
                (args[1] == "protection" || args[1] == "mode" && args[2] == "ipsec"))
            {
                result = "% Tunnel VRFs require unprotected GRE over IPv4.";
                return true;
            }
            if (args[1] == "mode" && args[2] == "ipsec")
            {
                if (!no)
                {
                    tunnel.IpsecMode = args[3];
                    tunnel.IpInIp = false;
                    tunnel.NativeTunnel = NativeTunnelMode.None;
                    tunnel.GreModeExplicit = false;
                    tunnel.GreIpv6 = false;
                }
                else if (tunnel.IpsecMode == args[3]) tunnel.IpsecMode = "";
            }
            else if (args[1] == "protection")
            {
                if (no)
                {
                    if (args.Length == 4 || tunnel.IpsecProfile == args[4]) tunnel.IpsecProfile = "";
                }
                else
                {
                    if (TopologyGre.Native(tunnel))
                    {
                        result = "% Tunnel IPsec protection is unavailable in IP-in-IP mode.";
                        return true;
                    }
                    tunnel.IpsecProfile = args[4];
                }
            }
            else return false;
        }
        else if (_mode == 2 && args.Length >= 4 && args[0] == "crypto")
        {
            string name = args[3];
            switch ((args[1], args[2]))
            {
                case ("ikev2", "keyring"):
                    if (no) configs.Keyrings.Remove(name);
                    else { configs.Keyrings.TryAdd(name, new()); _mode = IkeKeyringMode; }
                    break;
                case ("ikev2", "profile"):
                    if (no) configs.IkeProfiles.Remove(name);
                    else { configs.IkeProfiles.TryAdd(name, new()); _mode = IkeProfileMode; }
                    break;
                case ("ipsec", "transform-set"):
                    if (no) { configs.Transforms.Remove(name); configs.TransportTransforms.Remove(name); }
                    else if (!int.TryParse(args[5], out int bits) || bits is not (128 or 192 or 256))
                        result = "% ESP AES key size must be 128, 192 or 256.";
                    else { configs.Transforms[name] = bits; _mode = IpsecTransformMode; }
                    break;
                case ("ipsec", "profile"):
                    if (no) configs.Profiles.Remove(name);
                    else { configs.Profiles.TryAdd(name, new()); _mode = IpsecProfileMode; }
                    break;
                default:
                    return false;
            }
            if (!no && result.Length == 0) _cryptoName = name;
        }
        else if (_mode is >= IkeKeyringMode and <= IpsecProfileMode)
        {
            if (args[0] == "end") return false;
            if (args[0] == "exit")
            {
                _mode = _mode == IkePeerMode ? IkeKeyringMode : 2;
                return true;
            }
            switch (_mode)
            {
                case IkeKeyringMode when args[0] == "peer":
                    if (!configs.Keyrings.TryGetValue(_cryptoName, out var ring))
                    { result = "% IKEv2 keyring no longer exists."; break; }
                    if (no) ring.Peers.Remove(args[1]);
                    else
                    {
                        _cryptoPeer = args[1];
                        ring.Peers.TryAdd(_cryptoPeer, new());
                        _mode = IkePeerMode;
                    }
                    break;
                case IkePeerMode when args[0] is "address" or "pre-shared-key":
                    if (!configs.Keyrings.TryGetValue(_cryptoName, out var parentRing) ||
                        !parentRing.Peers.TryGetValue(_cryptoPeer, out var peer))
                    { result = "% IKEv2 peer no longer exists."; break; }
                    if (args[0] == "address")
                    {
                        if (no) peer.Address = "";
                        else if (TopologyIpsec.ExactPeer(args[1], args.ElementAtOrDefault(2), out string address)) peer.Address = address;
                        else result = "% Specify an exact IPv4 or IPv6 peer address.";
                    }
                    else
                    {
                        string key = no ? "" : args[2];
                        if (args[1] == "local") peer.LocalKey = key;
                        else peer.RemoteKey = key;
                    }
                    break;
                case IkeProfileMode when args[0] is "match" or "authentication" or "keyring":
                    if (!configs.IkeProfiles.TryGetValue(_cryptoName, out var ike))
                    { result = "% IKEv2 profile no longer exists."; break; }
                    if (args[0] == "match")
                    {
                        if (no) ike.RemoteAddress = "";
                        else if (TopologyIpsec.ExactPeer(args[4], args.ElementAtOrDefault(5), out string address)) ike.RemoteAddress = address;
                        else result = "% Specify an exact IPv4 or IPv6 identity address.";
                    }
                    else if (args[0] == "keyring") ike.Keyring = no ? "" : args[2];
                    else if (args[1] == "local") ike.LocalPsk = !no;
                    else ike.RemotePsk = !no;
                    break;
                case IpsecProfileMode when args[0] == "set":
                    if (!configs.Profiles.TryGetValue(_cryptoName, out var profile))
                    { result = "% IPsec profile no longer exists."; break; }
                    if (args[1] == "transform-set") profile.TransformSet = no ? "" : args[2];
                    else profile.IkeProfile = no ? "" : args[2];
                    break;
                case IpsecTransformMode when args[0] == "mode":
                    if (args[1] == "transport") configs.TransportTransforms.Add(_cryptoName);
                    else configs.TransportTransforms.Remove(_cryptoName);
                    break;
                default:
                    return false;
            }
        }
        else return false;

        if (result.Length == 0) ConfigurationChanged?.Invoke();
        return true;
    }

    private string ShowIpsecConfiguration(string[] args)
    {
        var settings = _state.RoutingFeatures.Ipsec;
        string? selector = args.ElementAtOrDefault(4);
        bool Matches(string name) => selector == null || selector.Equals(name, StringComparison.OrdinalIgnoreCase);
        IEnumerable<string> lines = (args[2], args[3]) switch
        {
            ("ikev2", "profile") => settings.IkeProfiles.Where(pair => Matches(pair.Key)).Select(pair =>
                $"IKEv2 profile {pair.Key}, remote identity {pair.Value.RemoteAddress}, keyring {pair.Value.Keyring}"),
            ("ipsec", "profile") => settings.Profiles.Where(pair => Matches(pair.Key)).Select(pair =>
                $"IPsec profile {pair.Key}, transform-set {pair.Value.TransformSet}, IKEv2 profile {pair.Value.IkeProfile}"),
            _ => settings.Transforms.Where(pair => Matches(pair.Key)).Select(pair =>
                $"Transform set {pair.Key}: esp-aes {pair.Value} esp-sha256-hmac, " +
                (settings.TransportTransforms.Contains(pair.Key) ? "Transport" : "Tunnel"))
        };
        return string.Join("\n", lines.DefaultIfEmpty("No matching crypto configuration."));
    }
}
