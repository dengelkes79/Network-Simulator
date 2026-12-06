using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;

namespace CertExamStudio_V2._0;

public sealed class TopologyMulticastSettings
{
    public bool Enabled { get; set; }
    public bool Ssm { get; set; }
    public string Rp { get; set; } = "";
    internal bool Configured => Enabled || Ssm || Rp.Length > 0;
}

public sealed record TopologyMulticastJoin(string Group, string Source = "");

public sealed partial class TopologyCliEngine
{
    private IEnumerable<string[]> MulticastGrammar(int mode)
    {
        if (IsNxos || _device.Kind is not ("Router" or "Layer3Switch")) yield break;
        string[] commands = mode switch
        {
            1 => new[] { "show ip igmp groups", "show ip pim neighbor", "show ip pim rp mapping",
                "show ip mroute", "show ip mroute <group>", "show ip rpf <ipv4>",
                "test multicast <source> <group>", "test multicast <source> <group> ingress <interface>",
                "test igmp report <interface> <group>", "test igmp report <interface> <group> source <source>",
                "test igmp leave <interface> <group>", "test igmp leave <interface> <group> source <source>" },
            2 => new[] { "ip multicast-routing", "ip pim rp-address <ipv4>", "ip pim ssm default" },
            3 => new[] { "ip pim sparse-mode", "ip igmp version <version>", "ip igmp join-group <group>",
                "ip igmp join-group <group> source <source>" },
            _ => Array.Empty<string>()
        };
        foreach (string command in commands)
        {
            yield return command.Split(' ');
            if (mode is 2 or 3) yield return ("no " + command).Split(' ');
        }
        if (mode == 3) yield return new[] { "no", "ip", "igmp", "version" };
    }

    private bool ExecuteMulticast(string[] tokens, out string response)
    {
        response = "";
        if (_mode == 1)
        {
            if (tokens is not (["show", "ip", "igmp" or "pim" or "mroute" or "rpf", ..] or
                ["test", "multicast" or "igmp", ..])) return false;
            int interfaceIndex = tokens[0] == "test" && tokens[1] == "igmp" ? 3 :
                tokens is ["test", "multicast", _, _, "ingress", _] ? 5 : -1;
            var wordsForExec = tokens;
            if (interfaceIndex >= 0)
            {
                var ports = InterfaceOptions(tokens[interfaceIndex]);
                if (ports.Length != 1)
                {
                    response = "% Specify an unambiguous interface.";
                    return true;
                }
                wordsForExec = tokens.ToArray();
                wordsForExec[interfaceIndex] = ports[0];
            }
            response = _topology == null ? "% No simulated topology." : TopologyMulticast.Execute(_topology, _device, wordsForExec);
            return true;
        }

        bool remove = tokens[0] == "no";
        var words = remove ? tokens.Skip(1).ToArray() : tokens;
        if (words.Length < 2 || words[0] != "ip") return false;
        var settings = _state.RoutingFeatures.Multicast;
        if (_mode == 2 && words[1] == "multicast-routing")
            settings.Enabled = !remove;
        else if (_mode == 2 && words is ["ip", "pim", "ssm", "default"])
            settings.Ssm = !remove;
        else if (_mode == 2 && words is ["ip", "pim", "rp-address", var rp])
        {
            if (!TopologyMulticast.Unicast(rp, out _)) response = "% Invalid IPv4 RP address.";
            else if (!remove || settings.Rp == rp) settings.Rp = remove ? "" : rp;
        }
        else if (_mode == 3 && (words is ["ip", "pim", "sparse-mode"] || words[1] == "igmp"))
        {
            var port = _state.Running[_iface];
            if (words[1] == "pim") port.PimSparseMode = !remove;
            else if (words[2] == "version")
            {
                if (remove) port.IgmpVersion = 2;
                else if (words[3] is "2" or "3") port.IgmpVersion = int.Parse(words[3]);
                else response = "% Use IGMP version 2 or 3.";
            }
            else
            {
                var join = new TopologyMulticastJoin(words[3], words.Length == 6 ? words[5] : "");
                if (!TopologyMulticast.ValidJoin(join)) response = "% Invalid multicast group or source address.";
                else if (remove) port.MulticastJoins.Remove(join);
                else if (!port.MulticastJoins.Contains(join)) port.MulticastJoins.Add(join);
            }
        }
        else return false;

        if (response.Length == 0)
        {
            ConfigurationChanged?.Invoke();
            if (_topology != null) TopologyMulticast.Tick(_topology);
        }
        return true;
    }

    private static void AppendMulticast(StringBuilder text, TopologyMulticastSettings settings)
    {
        if (settings.Enabled) text.Append("\nip multicast-routing");
        if (settings.Rp.Length > 0) text.Append("\nip pim rp-address ").Append(settings.Rp);
        if (settings.Ssm) text.Append("\nip pim ssm default");
    }

    private static void AppendMulticastInterface(StringBuilder text, TopologyCliInterface port)
    {
        if (port.PimSparseMode) text.Append("\n ip pim sparse-mode");
        if (port.IgmpVersion == 3) text.Append("\n ip igmp version 3");
        foreach (var join in port.MulticastJoins)
        {
            text.Append("\n ip igmp join-group ").Append(join.Group);
            if (join.Source.Length > 0) text.Append(" source ").Append(join.Source);
        }
    }
}
