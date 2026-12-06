using System;
using System.Collections.Generic;
using System.Linq;

namespace CertExamStudio_V2._0;

public sealed partial class TopologyCliEngine
{
    private IEnumerable<string[]> GatewayGrammar(int mode)
    {
        foreach (string protocol in new[] { "standby", "vrrp", "glbp" })
        {
            if (mode == 1)
            {
                yield return new[] { "show", protocol };
                yield return new[] { "show", protocol, "brief" };
            }
            if (mode != 3) continue;
            string prefix = protocol + " <group> ";
            yield return (prefix + "ip <ipv4>").Split(' ');
            yield return ("no " + prefix + "ip").Split(' ');
            yield return ("no " + prefix + "ip <ipv4>").Split(' ');
            yield return (prefix + "priority <priority>").Split(' ');
            yield return ("no " + prefix + "priority").Split(' ');
            yield return (prefix + "preempt").Split(' ');
            yield return ("no " + prefix + "preempt").Split(' ');
            string track = prefix + (protocol == "glbp" ? "weighting track " : "track ");
            yield return (track + "<id>").Split(' ');
            yield return (track + "<id> decrement <decrement>").Split(' ');
            yield return ("no " + track + "<id>").Split(' ');
            if (protocol != "glbp") continue;
            yield return (prefix + "weighting <weight>").Split(' ');
            yield return (prefix + "weighting <weight> lower <lower> upper <upper>").Split(' ');
            yield return ("no " + prefix + "weighting").Split(' ');
            foreach (string method in new[] { "round-robin", "host-dependent", "weighted" })
                yield return (prefix + "load-balancing " + method).Split(' ');
            yield return ("no " + prefix + "load-balancing").Split(' ');
        }
    }

    private bool ExecuteGateway(string[] tokens, out string response)
    {
        response = "";
        if (tokens.Length >= 2 && tokens[0] == "show" && tokens[1] is "standby" or "vrrp" or "glbp")
        {
            response = _topology == null ? "% Topology unavailable." :
                TopologyFirstHopRedundancy.Show(_topology, _device, tokens[1]);
            return true;
        }
        bool remove = tokens[0] == "no";
        var command = remove ? tokens.Skip(1).ToArray() : tokens;
        if (_mode != 3 || command.Length < 3 || command[0] is not ("standby" or "vrrp" or "glbp")) return false;
        if (IsNxos || _device.Kind is not ("Router" or "Layer3Switch") ||
            !_state.Running.TryGetValue(_iface, out var nic) ||
            !(_iface.Contains("Ethernet", StringComparison.OrdinalIgnoreCase) || _iface.StartsWith("Vlan", StringComparison.OrdinalIgnoreCase)) ||
            IsSwitch && !_iface.StartsWith("Vlan", StringComparison.OrdinalIgnoreCase))
        { response = "% First-hop redundancy requires a supported IOS routed Ethernet interface or SVI."; return true; }

        string protocol = command[0];
        if (!int.TryParse(command[1], out int id) || id < (protocol == "vrrp" ? 1 : 0) || id > (protocol == "glbp" ? 1023 : 255))
        { response = "% Invalid first-hop redundancy group number."; return true; }
        var groups = _state.RoutingFeatures.GatewayGroups;
        var current = groups.FirstOrDefault(g => g.Protocol == protocol && g.Group == id && g.Interface == _iface);
        var group = current ?? new TopologyGatewayGroup { Interface = _iface, Protocol = protocol, Group = id };
        string action = command[2];
        bool tracking = action == "track" || action == "weighting" && command.Length > 3 && command[3] == "track";
        if (tracking)
        {
            int index = protocol == "glbp" ? 4 : 3;
            int decrement = 10;
            if (!int.TryParse(command[index], out int track) || track < 1 || track > 1000 ||
                command.Length > index + 1 && (!int.TryParse(command[index + 2], out decrement) || decrement is < 1 or > 254))
            { response = "% Specify a track ID of 1–1000 and a decrement of 1–254."; return true; }
            var tracks = new Dictionary<int, int>(group.Tracks);
            if (remove) tracks.Remove(track); else tracks[track] = decrement;
            group = group with { Tracks = tracks };
        }
        else if (action == "ip")
        {
            if (remove)
            {
                if (current != null && (command.Length == 3 || group.Address == command[3])) groups.Remove(current);
                ConfigurationChanged?.Invoke();
                return true;
            }
            if (!TopologyDhcpServer.Unicast(command[3], out uint ip))
            { response = "% Invalid virtual IPv4 address."; return true; }
            if (TopologyStaticRouting.ParseIp(nic.Address, out uint local) &&
                TopologyStaticRouting.ParseMask(nic.Mask, out uint mask) &&
                ((ip & mask) != (local & mask) || mask < 0xfffffffe && ((ip & ~mask) == 0 || (ip & ~mask) == ~mask) ||
                 ip == local && protocol != "vrrp"))
            { response = "% The virtual address must be usable on this subnet and distinct from the interface address except for a VRRP owner."; return true; }
            string address = TopologyStaticRouting.Format(ip);
            if (groups.Any(g => g != current && g.Interface == _iface && g.Address == address))
            { response = "% This interface already has a group for the virtual address."; return true; }
            group = group with { Address = address };
        }
        else if (action == "priority")
        {
            int priority = 100;
            if (!remove && (!int.TryParse(command[3], out priority) ||
                priority < (protocol == "standby" ? 0 : 1) || priority > (protocol == "vrrp" ? 254 : 255)))
            { response = "% Invalid gateway priority."; return true; }
            group = group with { Priority = priority };
        }
        else if (action == "preempt") group = group with { Preempt = !remove };
        else if (action == "load-balancing") group = group with { LoadBalancing = remove ? "none" : command[3] };
        else if (action == "weighting")
        {
            int weight = 100, lower = 1, upper = 100;
            if (!remove)
            {
                if (!int.TryParse(command[3], out weight) || weight is < 1 or > 254)
                { response = "% GLBP weighting must be 1–254."; return true; }
                upper = weight;
                if (command.Length > 4 &&
                    (!int.TryParse(command[5], out lower) || !int.TryParse(command[7], out upper) ||
                    lower < 1 || lower > upper || upper > weight))
                { response = "% GLBP thresholds must satisfy 1 <= lower <= upper <= weight."; return true; }
            }
            group = group with { Weight = weight, Lower = lower, Upper = upper };
        }
        else return false;

        if (current != null) groups[groups.IndexOf(current)] = group;
        else if (!remove) groups.Add(group);
        ConfigurationChanged?.Invoke();
        return true;
    }
}
