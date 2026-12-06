using System.Text;
using System.Text.Json;
using System.Xml.Linq;

namespace CertExamStudio_V2._0;

public sealed class TopologyYangManagementSettings
{
    public bool Netconf { get; set; }
    public bool Restconf { get; set; }
    internal bool Configured => Netconf || Restconf;

    internal void Append(StringBuilder config)
    {
        if (Netconf) config.Append("\nnetconf-yang");
        if (Restconf) config.Append("\nrestconf");
    }
}

internal static class TopologyYangManagement
{
    private const string Resource = "/restconf/data/Cisco-IOS-XE-native:native/hostname";
    private static readonly XNamespace Rpc = "urn:ietf:params:xml:ns:netconf:base:1.0";
    private static readonly XNamespace Native = "http://cisco.com/ns/yang/Cisco-IOS-XE-native";
    internal const string NetconfUsage = "netconf <host> <user> <password> hello|get-config|edit-config [hostname]";
    internal const string RestconfUsage = "restconf <host> <user> <password> GET|PUT /restconf/data/Cisco-IOS-XE-native:native/hostname [hostname]";

    internal static bool IsRequest(string input) =>
        input.Split((char[]?)null, 2, StringSplitOptions.RemoveEmptyEntries).FirstOrDefault()?.ToLowerInvariant()
            is "netconf" or "restconf";

    internal static string Request(NetworkTopologyData topology, TopologyDevice client, IReadOnlyList<string> args, bool rest, out bool changed)
    {
        changed = false;
        string usage = rest ? RestconfUsage : NetconfUsage;
        if (args.Count < 4) return usage;
        string operation = args[3].ToLowerInvariant();
        bool write = operation is "put" or "edit-config";
        bool hello = !rest && operation == "hello";
        if (rest ? operation is not ("get" or "put") || args.Count != (write ? 6 : 5) || args[4] != Resource
                 : operation is not ("hello" or "get-config" or "edit-config") || args.Count != (write ? 5 : 4))
            return usage;

        TopologyDevice? target = null;
        int port = rest ? 443 : 830;
        bool reachable = TopologyStaticRouting.CanFlow(client, topology, args[0], "tcp", 49152, port,
            count: true, captureLabel: rest ? "Simulated RESTCONF" : "Simulated NETCONF", accepts: (device, _) =>
            {
                var config = device.Cli.RoutingFeatures.YangManagement;
                if (!TopologyDevicePower.Ready(device) || !(rest ? config.Restconf : config.Netconf)) return false;
                target = device;
                return true;
            });
        if (!reachable || target == null) return $"Connection to {args[0]}:{port} failed.";
        if (!target.Cli.Management.Users.TryGetValue(args[1], out var user) ||
            !TopologyCredential.Verify(args[2], user.Secret))
            return rest ? "HTTP 401 Unauthorized" : "NETCONF SSH authentication failed.";
        if (write && user.Privilege != 15)
            return rest ? "HTTP 403 Forbidden" : Error("access-denied");
        if (hello)
            return new XElement(Rpc + "hello", new XElement(Rpc + "capabilities",
                new XElement(Rpc + "capability", Rpc.NamespaceName),
                new XElement(Rpc + "capability", "urn:ietf:params:netconf:capability:writable-running:1.0"),
                new XElement(Rpc + "capability", Native.NamespaceName + "?module=Cisco-IOS-XE-native")),
                new XElement(Rpc + "session-id", 1)).ToString();
        if (write)
        {
            string name = args[^1];
            if (name.Length is < 1 or > 63 || !char.IsAsciiLetter(name[0]) ||
                !char.IsAsciiLetterOrDigit(name[^1]) || name.Any(c => !char.IsAsciiLetterOrDigit(c) && c != '-'))
                return rest ? "HTTP 400 Bad Request" : Error("invalid-value");
            changed = target.Cli.Hostname != name;
            target.Cli.Hostname = name;
            return rest ? "HTTP 204 No Content" : Reply(new XElement(Rpc + "ok"));
        }
        return rest
            ? "HTTP 200 OK\nContent-Type: application/yang-data+json\n\n" +
                JsonSerializer.Serialize(new Dictionary<string, string> { ["Cisco-IOS-XE-native:hostname"] = target.DisplayHostname })
            : Reply(new XElement(Rpc + "data", new XElement(Native + "native",
                new XElement(Native + "hostname", target.DisplayHostname))));
    }

    private static string Reply(XElement payload) =>
        new XElement(Rpc + "rpc-reply", new XAttribute("message-id", "1"), payload).ToString();

    private static string Error(string tag) => Reply(new XElement(Rpc + "rpc-error",
        new XElement(Rpc + "error-type", "application"), new XElement(Rpc + "error-tag", tag),
        new XElement(Rpc + "error-severity", "error")));
}

public sealed partial class TopologyCliEngine
{
    private IEnumerable<string[]> YangManagementGrammar(int mode)
    {
        if (IsNxos || _device.Kind is not ("Router" or "Switch" or "Layer3Switch")) yield break;
        if (mode == 1) yield return ["show", "yang-management"];
        if (mode != 2) yield break;
        foreach (string service in new[] { "netconf-yang", "restconf" })
        {
            yield return [service];
            yield return ["no", service];
        }
    }

    private bool TryYangManagement(string[] tokens, out string result)
    {
        result = "";
        var config = _state.RoutingFeatures.YangManagement;
        var words = tokens[0] == "do" ? tokens[1..] : tokens;
        if (words is ["show", "yang-management"])
        {
            result = $"NETCONF (TCP 830): {(config.Netconf ? "enabled" : "disabled")}\n" +
                     $"RESTCONF (TCP 443): {(config.Restconf ? "enabled" : "disabled")}";
            return true;
        }
        if (_mode != 2 || words.Length is < 1 or > 2 || words[^1] is not ("netconf-yang" or "restconf") ||
            (words.Length == 2 && words[0] != "no")) return false;
        if (words[^1] == "netconf-yang") config.Netconf = words.Length == 1;
        else config.Restconf = words.Length == 1;
        ConfigurationChanged?.Invoke();
        return true;
    }
}

