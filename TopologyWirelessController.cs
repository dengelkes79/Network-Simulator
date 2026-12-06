using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using System.Text;

namespace CertExamStudio_V2._0;

public sealed class TopologyWirelessControllerSettings
{
    public int ClientVlan { get; set; }
    public TopologyWirelessSettings Wlan { get; set; } = new();
    public TopologyWirelessAdministrator? WebAdministrator { get; set; }
}

public sealed class TopologyWirelessAdministrator
{
    public string Username { get; set; } = "";
    public string Salt { get; set; } = "";
    public string Verifier { get; set; } = "";
}

internal static class TopologyWirelessController
{
    internal const string Tunnel = "CAPWAP";

    internal static bool Supported(TopologyDevice device) => device.Kind == "WirelessLANController";

    internal static string? Configure(NetworkTopologyData topology, TopologyDevice controller, string address,
        string mask, int vlan, bool enabled, string ssid, string passphrase, string? gateway = null, bool? enterprise = null,
        string radiusAddress = "", string radiusKey = "")
    {
        gateway ??= controller.Cli.DefaultGateway;
        string? error = ValidateControllerManagement(topology, controller, address, mask, gateway);
        if (error != null) return error;
        if (vlan is < 1 or > 4094)
            return "Enter a tagged client VLAN between 1 and 4094.";

        var current = controller.Cli.WirelessController;
        var radius = current.Wlan.Radius;
        if (enterprise == false) radius = null;
        if (enterprise == true)
        {
            if (!TopologyDhcpServer.Unicast(radiusAddress, out uint radiusIp))
                return "Enter a unicast RADIUS server IPv4 address.";
            radiusAddress = TopologyStaticRouting.Format(radiusIp);
            if (radiusKey.Length == 0 && radius?.Address == radiusAddress) radiusKey = radius.Key;
            if (string.IsNullOrWhiteSpace(radiusKey) || radiusKey.Length > 128)
                return "Enter a RADIUS shared secret of 1–128 characters.";
            radius = new() { Protocol = "radius", Address = radiusAddress, Key = radiusKey };
        }
        error = TopologyWireless.BuildSettings(current.Wlan, enabled, ssid, passphrase, out var wlan, radius);
        if (error != null) return error;
        var port = controller.Cli.Running.GetValueOrDefault(TopologyWireless.Uplink);
        if (ReferenceEquals(current.Wlan, wlan) && current.ClientVlan == vlan &&
            port?.Address == address && port.Mask == mask && controller.Cli.DefaultGateway == gateway) return null;

        DisconnectControllerClients(topology, controller);
        SetControllerManagement(controller, address, mask, gateway);
        controller.Cli.WirelessController = new() { ClientVlan = vlan, Wlan = wlan, WebAdministrator = current.WebAdministrator };
        return null;
    }

    internal static string? ValidateAdministrator(string username, string password)
    {
        if (username.Length is < 1 or > 32 || username.Any(c => !char.IsAsciiLetterOrDigit(c) && c is not ('-' or '_' or '.')))
            return "Use 1–32 letters, numbers, dots, hyphens, or underscores for the administrator name.";
        if (password.Length is < 8 or > 128 || string.IsNullOrWhiteSpace(password))
            return "Use an administrator password of 8–128 characters.";
        return null;
    }

    internal static string? CompleteWebSetup(NetworkTopologyData topology, TopologyDevice controller,
        string username, string password, string address, string mask, string gateway,
        int vlan, bool enabled, string ssid, string passphrase)
    {
        if (controller.Cli.WirelessController.WebAdministrator != null)
            return "An administrator is already configured. Return to sign in.";
        string? error = ValidateAdministrator(username, password);
        if (error != null) return error;
        byte[] salt = RandomNumberGenerator.GetBytes(16);
        var administrator = new TopologyWirelessAdministrator
        {
            Username = username, Salt = Convert.ToHexString(salt),
            Verifier = Convert.ToHexString(DeriveAdministratorKey(password, salt))
        };
        error = Configure(topology, controller, address, mask, vlan, enabled, ssid, passphrase, gateway);
        if (error != null) return error;
        controller.Cli.WirelessController.WebAdministrator = administrator;
        return null;
    }

    internal static bool VerifyAdministrator(TopologyWirelessAdministrator? administrator, string username, string password)
    {
        if (administrator == null || password.Length is < 8 or > 128 ||
            !string.Equals(administrator.Username, username, StringComparison.OrdinalIgnoreCase) ||
            administrator.Salt.Length != 32 || administrator.Verifier.Length != 64)
            return false;
        try
        {
            byte[] salt = Convert.FromHexString(administrator.Salt);
            byte[] stored = Convert.FromHexString(administrator.Verifier);
            return CryptographicOperations.FixedTimeEquals(stored, DeriveAdministratorKey(password, salt));
        }
        catch (FormatException)
        {
            return false;
        }
    }

    private static byte[] DeriveAdministratorKey(string password, byte[] salt) => Rfc2898DeriveBytes.Pbkdf2(
        Encoding.UTF8.GetBytes(password), salt, 210_000, HashAlgorithmName.SHA256, 32);

    internal static string? ValidateControllerManagement(NetworkTopologyData topology, TopologyDevice controller,
        string address, string mask, string gateway)
    {
        if (!Supported(controller) || !topology.Devices.Contains(controller))
            return "The wireless controller is unavailable.";
        if (!ValidManagement(address, mask))
            return "Enter a usable IPv4 management address and subnet mask.";
        if (gateway.Length > 0)
        {
            TopologyStaticRouting.ParseIp(address, out uint ip);
            TopologyStaticRouting.ParseMask(mask, out uint subnet);
            if (!ValidManagement(gateway, mask) || !TopologyStaticRouting.ParseIp(gateway, out uint nextHop) ||
                nextHop == ip || (nextHop & subnet) != (ip & subnet))
                return "Enter a distinct default gateway on the management subnet, or leave it blank.";
        }
        return topology.Devices.Any(d => d != controller && Supported(d) &&
            d.Cli.Running.GetValueOrDefault(TopologyWireless.Uplink)?.Address == address)
            ? "Another controller already uses this management address." : null;
    }

    private static void DisconnectControllerClients(NetworkTopologyData topology, TopologyDevice controller)
    {
        foreach (var ap in topology.Devices.Where(ap => JoinedController(topology, ap) == controller))
            TopologyWireless.DisconnectClients(topology, ap);
    }

    private static void SetControllerManagement(TopologyDevice controller, string address, string mask, string gateway)
    {
        SetManagement(controller, address, mask);
        controller.Cli.DefaultGateway = gateway;
        controller.Cli.StartupDefaultGateway = gateway;
    }

    internal static string ConsoleCommand(NetworkTopologyData topology, TopologyDevice controller,
        string command, string passphrase = "")
    {
        if (!Supported(controller) || !topology.Devices.Contains(controller))
            return "The wireless controller is unavailable.";
        var args = command.Split((char[]?)null, 3, StringSplitOptions.RemoveEmptyEntries);
        string verb = string.Join(" ", args.Take(2)).ToLowerInvariant();
        string input = args.Length == 3 ? args[2].Trim() : "";
        var settings = controller.Cli.WirelessController;
        var port = controller.Cli.Running.GetValueOrDefault(TopologyWireless.Uplink);
        switch (verb)
        {
            case "help":
            case "?":
                return "show interface\nshow wlan\nshow ap summary\nshow client summary\n" +
                    "set management <IPv4> <mask> [gateway]\nset wlan <VLAN> <SSID>\n" +
                    "wlan enable\nwlan disable\nEnter a new WLAN key in the WPA2-PSK box before running set wlan.";
            case "show interface" when input.Length == 0:
                return $"Ethernet0: {port?.Address ?? "unassigned"} {port?.Mask}\n" +
                    $"Default gateway: {controller.Cli.DefaultGateway}";
            case "show wlan" when input.Length == 0:
                return $"SSID: {settings.Wlan.Ssid}\nClient VLAN: {settings.ClientVlan}\n" +
                    $"WLAN: {(settings.Wlan.Enabled ? "enabled" : "disabled")}\n" +
                    $"Security: {(settings.Wlan.Radius == null ? "WPA2-PSK" : $"WPA2-Enterprise, RADIUS {settings.Wlan.Radius.Address}")}";
            case "show ap" when input.Equals("summary", StringComparison.OrdinalIgnoreCase):
                var aps = topology.Devices.Where(ap => JoinedController(topology, ap) == controller).ToArray();
                return aps.Length == 0 ? "No APs joined." : string.Join("\n", aps.Select(ap =>
                    $"{ap.DisplayHostname}  {ap.Cli.Running[TopologyWireless.Uplink].Address}"));
            case "show client" when input.Equals("summary", StringComparison.OrdinalIgnoreCase):
                var clients = topology.Devices.Where(TopologyWireless.Client)
                    .Select(client => (Client: client, Ap: TopologyWireless.ConnectedAccessPoint(topology, client)))
                    .Where(entry => entry.Ap != null && JoinedController(topology, entry.Ap) == controller)
                    .Select(entry => $"{entry.Client.DisplayHostname}  {entry.Ap!.DisplayHostname}  " +
                        $"{entry.Client.Cli.Running.GetValueOrDefault(TopologyWireless.Wifi)?.Address ?? "unassigned"}")
                    .ToArray();
                return clients.Length == 0 ? "No associated clients." : string.Join("\n", clients);
            case "set management":
                var addressFields = input.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
                if (addressFields.Length is < 2 or > 3)
                    return "Usage: set management <IPv4> <mask> [gateway]";
                string gateway = addressFields.Length == 3 ? addressFields[2] : "";
                string? error = ValidateControllerManagement(topology, controller, addressFields[0], addressFields[1], gateway);
                if (error != null) return error;
                if (port?.Address != addressFields[0] || port.Mask != addressFields[1])
                    DisconnectControllerClients(topology, controller);
                SetControllerManagement(controller, addressFields[0], addressFields[1], gateway);
                return "Management settings saved.";
            case "set wlan":
                var wlanFields = input.Split((char[]?)null, 2, StringSplitOptions.RemoveEmptyEntries);
                if (wlanFields.Length != 2 || !int.TryParse(wlanFields[0], out int vlan))
                    return "Usage: set wlan <VLAN> <SSID>";
                return Configure(topology, controller, port?.Address ?? "", port?.Mask ?? "",
                    vlan, settings.Wlan.Enabled, wlanFields[1], passphrase) ?? "WLAN settings saved.";
            case "wlan enable" or "wlan disable" when input.Length == 0:
                return Configure(topology, controller, port?.Address ?? "", port?.Mask ?? "", settings.ClientVlan,
                    verb == "wlan enable", settings.Wlan.Ssid, "") ?? "WLAN settings saved.";
            default:
                return "Unrecognized command. Enter help for available commands.";
        }
    }

    internal static string? SetAccessPointMode(NetworkTopologyData topology, TopologyDevice ap, string controllerAddress,
        string address, string mask)
    {
        if (!TopologyWireless.AccessPoint(ap) || !topology.Devices.Contains(ap))
            return "The access point is unavailable.";
        if (controllerAddress.Length > 0 &&
            (!ValidManagement(address, mask) || !ValidManagement(controllerAddress, mask) || controllerAddress == address))
            return "Enter distinct, usable IPv4 addresses for the AP and controller, and the management subnet mask.";
        var port = ap.Cli.Running.GetValueOrDefault(TopologyWireless.Uplink);
        if (ap.Cli.WirelessControllerAddress == controllerAddress &&
            (controllerAddress.Length == 0 || port?.Address == address && port.Mask == mask)) return null;

        TopologyWireless.DisconnectClients(topology, ap);
        ap.Cli.WirelessControllerAddress = controllerAddress;
        if (controllerAddress.Length > 0) SetManagement(ap, address, mask);
        return null;
    }

    private static bool ValidManagement(string address, string mask)
    {
        if (!TopologyStaticRouting.ParseIp(address, out uint ip) || (ip >> 24) is 0 or 127 or >= 224 ||
            !TopologyStaticRouting.ParseMask(mask, out uint subnet) || subnet == 0) return false;
        uint host = ip & ~subnet;
        return host != 0 && host != ~subnet;
    }

    private static void SetManagement(TopologyDevice device, string address, string mask)
    {
        const string port = TopologyWireless.Uplink;
        bool adminUp = device.Cli.Running.GetValueOrDefault(port)?.AdminUp ?? true;
        device.Cli.Running[port] = new() { Address = address, Mask = mask, AdminUp = adminUp };
        device.Cli.Startup[port] = new() { Address = address, Mask = mask, AdminUp = adminUp };
    }

    internal static TopologyDevice? JoinedController(NetworkTopologyData topology, TopologyDevice ap)
    {
        const string port = TopologyWireless.Uplink;
        if (!TopologyWireless.AccessPoint(ap) || !TopologyDevicePower.Ready(ap) ||
            !TopologyStaticRouting.ParseIp(ap.Cli.WirelessControllerAddress, out uint target) ||
            !ap.Cli.Running.TryGetValue(port, out var nic) ||
            !TopologyStaticRouting.ParseIp(nic.Address, out uint local) || local == target ||
            !TopologyStaticRouting.ParseMask(nic.Mask, out uint localMask) ||
            (local & localMask) != (target & localMask)) return null;

        var controllers = topology.Devices.Where(d => Supported(d) && TopologyDevicePower.Ready(d) &&
            d.Cli.Running.TryGetValue(port, out var management) &&
            management.Address == ap.Cli.WirelessControllerAddress &&
            TopologyStaticRouting.ParseMask(management.Mask, out uint mask) &&
            (local & mask) == (target & mask)).Take(2).ToArray();
        if (controllers.Length != 1 || TopologyVlans.Path(topology, ap, port, controllers[0], port, wiredOnly: true) == null)
            return null;
        return controllers[0];
    }
}
