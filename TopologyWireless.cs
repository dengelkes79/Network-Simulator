using System;
using System.Collections.Generic;
using System.Linq;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using System.Text;

namespace CertExamStudio_V2._0;

public sealed class TopologyWirelessSettings
{
    public bool Enabled { get; set; }
    public string Ssid { get; set; } = "";
    public TopologyAaaClientServer? Radius { get; set; }
    public string PskVerifier { get; set; } = "";
}

internal static class TopologyWireless
{
    internal const string Radio = "Radio0";
    internal const string Wifi = "WiFi0";
    internal const string Uplink = "Ethernet0";

    private sealed record Association(TopologyDevice AccessPoint, TopologyWirelessSettings Settings, TopologyDevice? Controller);
    private static readonly ConditionalWeakTable<NetworkTopologyData, Dictionary<TopologyDevice, Association>> Sessions = new();

    internal static bool AccessPoint(TopologyDevice device) => device.Kind == "WirelessAP";
    internal static bool Client(TopologyDevice device) => device.Kind == "Laptop" && device.Interfaces.Contains(Wifi);
    internal static bool WirelessPort(string port) => port.Equals(Radio, StringComparison.OrdinalIgnoreCase) ||
        port.Equals(Wifi, StringComparison.OrdinalIgnoreCase);

    internal static string? Configure(NetworkTopologyData topology, TopologyDevice ap, bool enabled, string ssid, string passphrase)
    {
        if (!AccessPoint(ap) || !topology.Devices.Contains(ap)) return "The access point is unavailable.";
        if (ap.Cli.WirelessControllerAddress.Length > 0) return "Configure this WLAN on the controller.";
        string? error = BuildSettings(ap.Cli.Wireless, enabled, ssid, passphrase, out var settings);
        if (error != null || ReferenceEquals(ap.Cli.Wireless, settings)) return error;

        DisconnectClients(topology, ap);
        ap.Cli.Wireless = settings;
        return null;
    }

    internal static string? BuildSettings(TopologyWirelessSettings previous, bool enabled, string ssid, string passphrase,
        out TopologyWirelessSettings settings, TopologyAaaClientServer? radius = null)
    {
        settings = previous;
        int bytes = Encoding.UTF8.GetByteCount(ssid);
        if (bytes is < 1 or > 32 || string.IsNullOrWhiteSpace(ssid) || ssid.Any(char.IsControl))
            return "Enter an SSID between 1 and 32 UTF-8 bytes.";
        if (radius != null)
        {
            if (previous.Enabled != enabled || previous.Ssid != ssid ||
                previous.Radius?.Address != radius.Address || previous.Radius?.Key != radius.Key)
                settings = new() { Enabled = enabled, Ssid = ssid, Radius = radius };
            return null;
        }
        string verifier = previous.Ssid == ssid ? previous.PskVerifier : "";
        if (passphrase.Length > 0)
        {
            if (passphrase.Length is < 8 or > 63 || passphrase.Any(c => c < ' ' || c > '~'))
                return "Enter a WPA2 passphrase of 8–63 printable ASCII characters.";
            verifier = Derive(ssid, passphrase);
        }
        if (enabled && verifier.Length == 0) return "Set a WPA2 passphrase before enabling the WLAN.";
        if (previous.Enabled != enabled || previous.Ssid != ssid || previous.PskVerifier != verifier || previous.Radius != null)
            settings = new() { Enabled = enabled, Ssid = ssid, PskVerifier = verifier };
        return null;
    }

    internal static void DisconnectClients(NetworkTopologyData topology, TopologyDevice ap)
    {
        if (Sessions.TryGetValue(topology, out var sessions))
            foreach (var client in sessions.Where(pair => pair.Value.AccessPoint == ap).Select(pair => pair.Key).ToArray())
                Disconnect(topology, client);
    }

    private static string Derive(string ssid, string passphrase) => Convert.ToHexString(Rfc2898DeriveBytes.Pbkdf2(
        Encoding.UTF8.GetBytes(passphrase), Encoding.UTF8.GetBytes(ssid), 4096, HashAlgorithmName.SHA1, 32));

    private static (TopologyWirelessSettings? Wlan, TopologyDevice? Controller) Available(
        NetworkTopologyData topology, TopologyDevice ap)
    {
        if (!AccessPoint(ap) || !TopologyDevicePower.Ready(ap) || !TopologyLinkRuntime.AdministrativeUp(ap, Radio))
            return (null, null);
        var controller = TopologyWirelessController.JoinedController(topology, ap);
        var wlan = ap.Cli.WirelessControllerAddress.Length == 0 ? ap.Cli.Wireless : controller?.Cli.WirelessController.Wlan;
        return (wlan?.Enabled == true && (wlan.PskVerifier.Length == 64 || controller != null && wlan.Radius != null) ? wlan : null, controller);
    }

    internal static string Ssid(NetworkTopologyData topology, TopologyDevice ap) => Available(topology, ap).Wlan?.Ssid ?? "";

    internal static bool Enterprise(NetworkTopologyData topology, TopologyDevice ap) =>
        Available(topology, ap).Wlan?.Radius != null;

    internal static TopologyDevice[] Scan(NetworkTopologyData topology) => topology.Devices
        .Select(ap => (AccessPoint: ap, Ssid: Ssid(topology, ap))).Where(choice => choice.Ssid.Length > 0)
        .OrderBy(choice => choice.Ssid, StringComparer.Ordinal).ThenBy(choice => choice.AccessPoint.DisplayHostname)
        .Select(choice => choice.AccessPoint).ToArray();

    internal static string? Join(NetworkTopologyData topology, TopologyDevice client, TopologyDevice ap, string passphrase, string username = "")
    {
        if (!Client(client) || !topology.Devices.Contains(client) || !TopologyDevicePower.Ready(client) ||
            !TopologyLinkRuntime.AdministrativeUp(client, Wifi))
            return "Enable the laptop WiFi0 interface before joining.";
        var (settings, controller) = Available(topology, ap);
        if (!topology.Devices.Contains(ap) || settings == null) return "The selected wireless network is unavailable.";
        string security = settings.Radius != null ? "WPA2-Enterprise" : "WPA2-PSK";
        if (settings.Radius is { } radius)
        {
            if (string.IsNullOrWhiteSpace(username) || passphrase.Length == 0)
                return "Enter the wireless username and password.";
            Observe(topology, client, ap, "802.1X authentication requested");
            var server = TopologyAaa.Server(topology, controller!, radius);
            if (server == null)
            {
                Observe(topology, client, ap, "802.1X RADIUS server unavailable");
                return "RADIUS authentication is unavailable. Check routing and the shared secret.";
            }
            if (!TopologyAaa.VerifyServerUser(server.Cli.AaaServer, username, passphrase, out _))
            {
                Observe(topology, client, ap, "802.1X authentication rejected");
                return "WPA2-Enterprise authentication was rejected.";
            }
            Observe(topology, client, ap, "802.1X authentication accepted");
        }
        else if (passphrase.Length is < 8 or > 63 || passphrase.Any(c => c < ' ' || c > '~') ||
            !CryptographicOperations.FixedTimeEquals(Encoding.ASCII.GetBytes(settings.PskVerifier),
                Encoding.ASCII.GetBytes(Derive(settings.Ssid, passphrase))))
        {
            Observe(topology, client, ap, "WPA2-PSK authentication rejected");
            return "WPA2-PSK authentication failed. Check the passphrase.";
        }

        if (ConnectedAccessPoint(topology, client) == ap) return null;
        Disconnect(topology, client);
        Sessions.GetOrCreateValue(topology)[client] = new(ap, settings, controller);
        Observe(topology, client, ap, $"{security} association established");
        if (client.Cli.Running.GetValueOrDefault(Wifi)?.DhcpEnabled == true)
            TopologyDhcpServer.Request(topology, client, Wifi);
        return null;
    }

    internal static void Disconnect(NetworkTopologyData topology, TopologyDevice client)
    {
        if (!Sessions.TryGetValue(topology, out var sessions) || !sessions.TryGetValue(client, out var session)) return;
        TopologyDhcpServer.Release(topology, client, Wifi, suspend: false);
        sessions.Remove(client);
        if (topology.Devices.Contains(client) && topology.Devices.Contains(session.AccessPoint))
            Observe(topology, client, session.AccessPoint, "Wireless station disconnected");
    }

    private static void Observe(NetworkTopologyData topology, TopologyDevice client, TopologyDevice ap, string description) =>
        SimulatedSpanJournal.Observe(topology, client, Wifi, ap, Radio, "802.11", "", "", description + " (simulated)");

    internal static TopologyDevice? ConnectedAccessPoint(NetworkTopologyData topology, TopologyDevice client)
    {
        if (!Sessions.TryGetValue(topology, out var sessions) || !sessions.TryGetValue(client, out var session) ||
            !topology.Devices.Contains(client) || !topology.Devices.Contains(session.AccessPoint) ||
            !TopologyDevicePower.Ready(client) || !TopologyLinkRuntime.AdministrativeUp(client, Wifi)) return null;
        var (settings, controller) = Available(topology, session.AccessPoint);
        return ReferenceEquals(session.Settings, settings) && session.Controller == controller ? session.AccessPoint : null;
    }

    internal static void Prune(NetworkTopologyData topology)
    {
        if (!Sessions.TryGetValue(topology, out var sessions)) return;
        foreach (var client in sessions.Keys.Where(client => ConnectedAccessPoint(topology, client) == null).ToArray())
            Disconnect(topology, client);
    }

    internal static IEnumerable<(TopologyDevice Device, string Port)> Peers(NetworkTopologyData topology, TopologyDevice device, string port)
    {
        if (port.Equals(Wifi, StringComparison.OrdinalIgnoreCase) && ConnectedAccessPoint(topology, device) is { } ap)
            yield return (ap, Radio);
        else if (AccessPoint(device) && port.Equals(Radio, StringComparison.OrdinalIgnoreCase) &&
            Sessions.TryGetValue(topology, out var sessions))
        {
            foreach (var (client, association) in sessions)
                if (association.AccessPoint == device && ConnectedAccessPoint(topology, client) == device)
                    yield return (client, Wifi);
        }
    }
}
