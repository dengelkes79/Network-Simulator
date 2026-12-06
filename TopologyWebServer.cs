using System;

namespace CertExamStudio_V2._0;

public sealed class TopologyWebSettings
{
    public bool Enabled { get; set; }
    public string Page { get; set; } = "CertExam Studio Web Server";
}

internal static class TopologyWebServer
{
    internal const int Port = 80;
    internal const int MaximumPageLength = 4096;
    internal const string Usage = "httpget <IPv4 address | host name | http://host/>";

    internal static bool Supported(TopologyDevice device) => device.Kind == "WebServer";

    internal static string? Configure(NetworkTopologyData topology, TopologyDevice device, bool enabled, string page)
    {
        if (!Supported(device) || !topology.Devices.Contains(device)) return "The web server is unavailable.";
        if (string.IsNullOrWhiteSpace(page) || page.Length > MaximumPageLength)
            return $"Enter a test page with 1–{MaximumPageLength} characters.";
        device.Cli.WebServer = new() { Enabled = enabled, Page = page };
        return null;
    }

    internal sealed record Response(string Status, string? Page = null, TopologyDevice? Controller = null);

    internal static string Get(NetworkTopologyData topology, TopologyDevice client, string target)
    {
        var response = Request(topology, client, target);
        return response.Page == null ? response.Status :
            response.Status + "\nContent-Type: text/plain; charset=utf-8\n\n" + response.Page;
    }

    internal static Response Request(NetworkTopologyData topology, TopologyDevice client, string target,
        bool controllerManagement = false)
    {
        if (!TopologyEndDevice.Supported(client) || !topology.Devices.Contains(client) || !TopologyDevicePower.Ready(client))
            return new("HTTP client is unavailable.");

        target = target.Trim();
        string url = target.Contains("://", StringComparison.Ordinal) ? target : "http://" + target;
        if (url.Length > 2048 || !Uri.TryCreate(url, UriKind.Absolute, out var uri) ||
            uri.UserInfo.Length != 0 || uri.Fragment.Length != 0 ||
            uri.HostNameType is not (UriHostNameType.IPv4 or UriHostNameType.Dns))
            return new("Enter an IPv4 or DNS HTTP URL on TCP port 80.");

        bool https = controllerManagement && uri.Scheme == Uri.UriSchemeHttps && uri.Port == 443;
        if (!https && (uri.Scheme != Uri.UriSchemeHttp || uri.Port != Port))
            return new(controllerManagement ? "Use HTTP port 80 or wireless controller HTTPS port 443." :
                "Enter an IPv4 or DNS HTTP URL on TCP port 80.");

        string host = uri.Host;
        if (!TopologyHostResolver.TryResolve(client, host, out string address, out string error, topology))
            return new($"{(https ? "HTTPS" : "HTTP")} name resolution failed: {error}");

        if (https)
        {
            if (!TopologyStaticRouting.ServiceFlow(client, topology, address, "tcp", 49153, 443,
                device => TopologyWirelessController.Supported(device) && TopologyDevicePower.Ready(device),
                out var controller, "WLC HTTPS management (simulated)") || controller == null)
                return new($"HTTPS connection to {host} ({address}):443 failed. Check the management address, VLAN, gateway and network policy.");
            if (uri.AbsolutePath != "/") return new("HTTP/1.1 404 Not Found");
            return new($"Connected to {controller.DisplayHostname} wireless controller", Controller: controller);
        }

        const string observation = "HTTP GET (simulated)";
        if (!TopologyStaticRouting.ServiceFlow(client, topology, address, "tcp", 49153, Port,
            device => Supported(device) && TopologyDevicePower.Ready(device) && device.Cli.WebServer.Enabled,
            out var server, observation) || server == null)
            return new($"HTTP connection to {host} ({address}):80 failed. Check the service and network policy.");

        if (uri.AbsolutePath != "/") return new("HTTP/1.1 404 Not Found");
        return new("HTTP/1.1 200 OK", server.Cli.WebServer.Page);
    }
}
