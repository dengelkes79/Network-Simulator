using System;
using System.Collections.Generic;

namespace CertExamStudio_V2._0;

public enum TopologyAaaServerProfile
{
    None,
    TacacsPlus,
    Radius,
    MicrosoftNps
}

public sealed class TopologyAaaServerSettings
{
    public TopologyAaaServerProfile Profile { get; set; }
    public Dictionary<string, string> Clients { get; set; } = new(StringComparer.Ordinal);
    public HashSet<string> PolicyUsers { get; set; } = new(StringComparer.Ordinal);
    public Dictionary<string, TopologyLocalUser> Users { get; set; } = new(StringComparer.Ordinal);
}

internal static class TopologyAaaServer
{
    internal static bool Supported(TopologyDevice device) => device.Kind == "Server";

    internal static string? SetClient(TopologyAaaServerSettings settings, string address, string secret)
    {
        if (!TopologyDhcpServer.Unicast(address, out uint ip))
            return "Enter a valid unicast IPv4 client address.";
        if (string.IsNullOrWhiteSpace(secret))
            return "Enter a shared secret.";
        settings.Clients[TopologyStaticRouting.Format(ip)] = TopologyCredential.Encode(secret);
        return null;
    }

    internal static string? SetUser(TopologyAaaServerSettings settings, string name, string password, int privilege)
    {
        if (name.Length is < 1 or > 64 || Array.Exists(name.ToCharArray(), ch => char.IsWhiteSpace(ch) || char.IsControl(ch)))
            return "Enter a username of 1 to 64 characters without spaces.";
        if (string.IsNullOrWhiteSpace(password))
            return "Enter a password.";
        if (privilege is < 0 or > 15)
            return "Enter an EXEC privilege from 0 to 15.";
        settings.Users[name] = new() { Secret = TopologyCredential.Encode(password), Privilege = privilege };
        return null;
    }
}
