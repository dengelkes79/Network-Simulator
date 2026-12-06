using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;

namespace CertExamStudio_V2._0;

public sealed partial class TopologyCliEngine
{
    private const int NxosEigrpMode = 35;
    private const int NxosEigrpIpv6Mode = 36;

    private static IEnumerable<string[]> NxosEigrpIpv6Grammar(int mode)
    {
        string[] forms = mode switch
        {
            1 => new[] { "show ipv6 eigrp", "show ipv6 eigrp <tag>", "show ipv6 eigrp <tag> neighbors",
                "show ipv6 eigrp interfaces", "show ipv6 eigrp <tag> interfaces",
                "show ipv6 eigrp topology", "show ipv6 eigrp <tag> topology",
                "show ipv6 eigrp route", "show ipv6 eigrp <tag> route" },
            3 => new[] { "ipv6 router eigrp <tag>", "no ipv6 router eigrp <tag>",
                "ipv6 passive-interface eigrp <tag>", "no ipv6 passive-interface eigrp <tag>" },
            NxosEigrpMode => new[] { "address-family ipv6 unicast", "no address-family ipv6 unicast",
                "router-id <ipv4>", "no router-id", "autonomous-system <as>", "no autonomous-system",
                "shutdown", "no shutdown", "exit", "end" },
            NxosEigrpIpv6Mode => new[] { "router-id <ipv4>", "no router-id", "autonomous-system <as>", "no autonomous-system",
                "exit", "end" },
            _ => Array.Empty<string>()
        };
        foreach (string form in forms) yield return form.Split(' ');
    }

    private bool ExecuteNxosEigrpIpv6(string[] tokens, out string response)
    {
        response = "";
        bool remove = tokens[0] == "no";
        var words = remove ? tokens[1..] : tokens;
        var settings = _state.RoutingFeatures.EigrpIpv6;
        bool feature = _state.RoutingFeatures.NxosFeatures.Contains("eigrp");

        if (_mode == 1 && words is ["show", "ipv6", "eigrp", ..])
        {
            if (_topology == null) response = "% Topology unavailable.";
            else if (!feature) response = "EIGRP feature is not enabled.";
            else
            {
                string subject = words[^1] is "neighbors" or "interfaces" or "topology" or "route" ? words[^1] : "";
                int tagEnd = subject.Length == 0 ? words.Length : words.Length - 1;
                string? tag = tagEnd == 4 ? words[3] : null;
                response = TopologyEigrpIpv6.Show(_topology, _device, subject, tag);
            }
            return true;
        }

        if (_mode == 2 && words is ["router", "eigrp", var instance])
        {
            if (!feature) response = "% Enable feature eigrp before configuring it.";
            else if (instance.Length is < 1 or > 20 || !instance.All(char.IsAsciiLetterOrDigit))
                response = "% EIGRP instance tag must be 1–20 alphanumeric characters.";
            else if (settings.NxosInstance.Length != 0 && settings.NxosInstance != instance)
                response = "% Specify the configured case-sensitive EIGRP instance. This stage supports one instance.";
            else if (remove)
                ClearNxosEigrpIpv6();
            else
            {
                settings.NxosInstance = instance;
                _mode = NxosEigrpMode;
            }
        }
        else if (_mode == 3 && words is ["ipv6", "router" or "passive-interface", "eigrp", var tag])
        {
            var port = _state.Running[_iface];
            if (!feature) response = "% Enable feature eigrp before configuring it.";
            else if (settings.NxosInstance != tag || !settings.NxosIpv6Family)
                response = "% Configure the matching case-sensitive EIGRP instance and its IPv6 address family first.";
            else if (!remove && !TopologyEigrpIpv6.NxosRoutedPort(_iface, port))
                response = "% IPv6 EIGRP requires a routed interface.";
            else if (words[1] == "router")
            {
                if (remove) ClearNxosEigrpPort(_iface, port);
                else port.NxosEigrpIpv6Instance = tag;
            }
            else if (port.NxosEigrpIpv6Instance != tag)
                response = "% Bind this interface to the IPv6 EIGRP instance first.";
            else if (remove) settings.Passive.Remove(_iface);
            else settings.Passive[_iface] = true;
        }
        else if (_mode is NxosEigrpMode or NxosEigrpIpv6Mode)
        {
            switch (words)
            {
                case ["exit"]:
                    _mode = _mode == NxosEigrpIpv6Mode ? NxosEigrpMode : 2;
                    return true;
                case ["address-family", "ipv6", "unicast"]:
                    if (remove) ClearNxosEigrpIpv6(keepInstance: true);
                    else
                    {
                        settings.NxosIpv6Family = true;
                        _mode = NxosEigrpIpv6Mode;
                    }
                    break;
                case ["autonomous-system", ..]:
                    if (remove) settings.Asn = 0;
                    else if (int.TryParse(words[1], out int asn) && asn is >= 1 and <= 65535) settings.Asn = asn;
                    else response = "% Invalid EIGRP AS. Enter 1–65535.";
                    break;
                case ["router-id", ..]:
                    if (remove) settings.RouterId = "";
                    else if (TopologyStaticRouting.ParseIp(words[1], out uint id) && id != 0)
                        settings.RouterId = TopologyStaticRouting.Format(id);
                    else response = "% Configure a nonzero IPv4-format router ID.";
                    break;
                case ["shutdown"]:
                    settings.Shutdown = !remove;
                    break;
                default:
                    return false;
            }
        }
        else return false;

        if (response.Length == 0) ConfigurationChanged?.Invoke();
        return true;
    }

    private void ClearNxosEigrpPort(string name, TopologyCliInterface port)
    {
        port.NxosEigrpIpv6Instance = "";
        _state.RoutingFeatures.EigrpIpv6.Passive.Remove(name);
    }

    private void ClearNxosEigrpIpv6(bool keepInstance = false)
    {
        var settings = _state.RoutingFeatures.EigrpIpv6;
        foreach (var (name, port) in _state.Running)
            ClearNxosEigrpPort(name, port);
        _state.RoutingFeatures.EigrpIpv6 = new()
        {
            NxosInstance = keepInstance ? settings.NxosInstance : "",
            Shutdown = keepInstance && settings.Shutdown
        };
    }

    private static void AppendNxosEigrpIpv6(StringBuilder output, TopologyEigrpIpv6Settings settings)
    {
        if (settings.NxosInstance.Length == 0) return;
        output.Append("\nrouter eigrp ").Append(settings.NxosInstance);
        if (settings.Shutdown) output.Append("\n shutdown");
        if (settings.NxosIpv6Family) output.Append("\n address-family ipv6 unicast");
        string indent = settings.NxosIpv6Family ? "  " : " ";
        if (settings.Asn > 0) output.Append('\n').Append(indent).Append("autonomous-system ").Append(settings.Asn);
        if (settings.RouterId.Length > 0) output.Append('\n').Append(indent).Append("router-id ").Append(settings.RouterId);
        output.Append("\n!");
    }

    private static void AppendNxosEigrpIpv6Port(StringBuilder output, string name, TopologyCliInterface port,
        TopologyEigrpIpv6Settings settings)
    {
        if (port.NxosEigrpIpv6Instance.Length == 0) return;
        output.Append("\n ipv6 router eigrp ").Append(port.NxosEigrpIpv6Instance);
        if (settings.Passive.GetValueOrDefault(name))
            output.Append("\n ipv6 passive-interface eigrp ").Append(port.NxosEigrpIpv6Instance);
    }
}
