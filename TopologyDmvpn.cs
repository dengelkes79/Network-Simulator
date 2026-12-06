using System.Net;
using System.Net.Sockets;
using System.Text;

namespace CertExamStudio_V2._0;

internal static class TopologyDmvpn
{
    private sealed record Node(TopologyDevice Device, string Port, TopologyCliInterface Config, IPAddress Nbma);

    internal static bool Up(NetworkTopologyData topology, TopologyDevice device, string port)
    {
        if (TopologyGre.ResolvingUnderlay || TopologyIpsec.ResolvingUnderlay) return false;
        var local = Nodes(topology).FirstOrDefault(node => node.Device == device && node.Port == port);
        if (local == null) return false;
        return local.Config.NhrpServer.Length == 0 || RegisteredHub(topology, local, Nodes(topology)) != null;
    }

    private static IEnumerable<Node> Nodes(NetworkTopologyData topology)
    {
        foreach (var device in topology.Devices)
            foreach (var (port, config) in device.Cli.Running)
                if (TopologyGre.IsTunnel(port) && config.GreMultipoint && config.AdminUp &&
                    config.NhrpNetworkId > 0 && config.GreDestination.Length == 0 &&
                    config.Vrf.Length == 0 && config.GreTransportVrf.Length == 0 &&
                    config.IpsecProfile.Length == 0 && TopologyGre.CarriesIpv4(config) &&
                    TopologyGre.TransportFamily(config) == AddressFamily.InterNetwork &&
                    TopologyGre.Address(config.Address, out _) && TopologyDevicePower.Ready(device) &&
                    TopologyGre.PhysicalSource(topology, device, config.GreSource, AddressFamily.InterNetwork) is { } source)
                    yield return new(device, port, config, source.Ip);
    }

    private static Node? RegisteredHub(NetworkTopologyData topology, Node spoke, IEnumerable<Node> nodes)
    {
        var candidates = nodes.Where(node => node.Device != spoke.Device && node.Config.NhrpServer.Length == 0 &&
            node.Config.NhrpNetworkId == spoke.Config.NhrpNetworkId && node.Config.Address == spoke.Config.NhrpServer &&
            spoke.Config.NhrpMap.GetValueOrDefault(node.Config.Address) == node.Nbma.ToString()).Take(2).ToArray();
        if (candidates.Length != 1) return null;
        var hub = candidates[0];
        return Transport(topology, spoke, hub) != null && Transport(topology, hub, spoke) != null ? hub : null;
    }

    private static TopologyGre.Transport? Transport(NetworkTopologyData topology, Node from, Node to, string? capture = null)
    {
        var outer = TopologyGre.Underlay(topology, from.Device, from.Port, automaticDestination: to.Nbma);
        return outer != null && TopologyGre.Forward(topology, from.Device, outer, 47, capture, out var endpoint) &&
            endpoint == to.Device ? outer : null;
    }

    internal static TopologyGre.Peer? Resolve(NetworkTopologyData topology, TopologyDevice device, string port,
        Func<string, TopologyCliInterface, bool> nextHop, string? capture)
    {
        if (TopologyGre.ResolvingUnderlay || TopologyIpsec.ResolvingUnderlay) return null;
        var nodes = Nodes(topology).ToArray();
        var local = nodes.FirstOrDefault(node => node.Device == device && node.Port == port);
        if (local == null) return null;
        var hub = local.Config.NhrpServer.Length == 0 ? local : RegisteredHub(topology, local, nodes);
        if (hub == null) return null;
        var candidates = nodes.Where(node => node.Device != local.Device && nextHop(node.Port, node.Config) &&
            (node == hub || RegisteredHub(topology, node, nodes) == hub)).Take(2).ToArray();
        if (candidates.Length != 1) return null;
        var peer = candidates[0];
        return Transport(topology, local, peer, capture) is { } outer
            ? new(peer.Device, peer.Port, outer, 47) : null;
    }

    internal static string Show(NetworkTopologyData? topology, TopologyDevice device, bool dmvpn)
    {
        var header = dmvpn ? "Interface  Peer NBMA Addr  Peer Tunnel Addr  State" :
            "Interface  Protocol Address  NBMA Address  Type";
        if (topology == null) return header;
        var rows = new List<string>();
        var nodes = Nodes(topology).ToArray();
        foreach (var local in nodes.Where(node => node.Device == device))
        {
            var hub = local.Config.NhrpServer.Length == 0 ? local : RegisteredHub(topology, local, nodes);
            if (hub == null) continue;
            foreach (var peer in nodes.Where(node => node.Device != local.Device &&
                (node == hub || RegisteredHub(topology, node, nodes) == hub)))
            {
                if (Transport(topology, local, peer) == null) continue;
                rows.Add(dmvpn ? $"{local.Port,-10} {peer.Nbma,-15} {peer.Config.Address,-16} UP" :
                    $"{local.Port,-10} {peer.Config.Address,-17} {peer.Nbma,-13} {(peer == hub ? "static" : "dynamic")}");
            }
        }
        return header + "\n" + (rows.Count == 0 ? "No operational NHRP peers." : string.Join("\n", rows));
    }

    internal static void Append(StringBuilder config, TopologyCliInterface tunnel)
    {
        if (tunnel.GreMultipoint) config.Append("\n tunnel mode gre multipoint");
        if (tunnel.NhrpNetworkId != 0) config.Append("\n ip nhrp network-id ").Append(tunnel.NhrpNetworkId);
        foreach (var mapping in tunnel.NhrpMap)
            config.Append($"\n ip nhrp map {mapping.Key} {mapping.Value}");
        if (tunnel.NhrpServer.Length != 0) config.Append("\n ip nhrp nhs ").Append(tunnel.NhrpServer);
    }
}

public sealed partial class TopologyCliEngine
{
    private IEnumerable<string[]> DmvpnGrammar(int mode)
    {
        if (_device.Kind != "Router" || IsNxos) yield break;
        string[] commands = mode switch
        {
            1 => ["show dmvpn", "show ip nhrp"],
            3 when TopologyGre.IsTunnel(_iface) => ["tunnel mode gre multipoint", "no tunnel mode gre multipoint",
                "ip nhrp network-id <value>", "no ip nhrp network-id", "ip nhrp nhs <ipv4>", "no ip nhrp nhs <ipv4>",
                "ip nhrp map <ipv4> <ipv4>", "no ip nhrp map <ipv4> <ipv4>"],
            _ => []
        };
        foreach (var command in commands) yield return command.Split(' ');
    }

    private bool TryDmvpn(string[] tokens, out string result)
    {
        result = "";
        var words = tokens[0] == "do" ? tokens[1..] : tokens;
        if (words is ["show", "dmvpn"] or ["show", "ip", "nhrp"])
        {
            result = TopologyDmvpn.Show(_topology, _device, words.Length == 2);
            return true;
        }
        if (_mode != 3 || !TopologyGre.IsTunnel(_iface) || !_state.Running.TryGetValue(_iface, out var cfg)) return false;
        bool remove = words[0] == "no";
        if (remove) words = words[1..];
        switch (words)
        {
            case ["tunnel", "mode", "gre", "multipoint"]:
                if (!remove && (cfg.GreDestination.Length != 0 || cfg.IpsecProfile.Length != 0))
                { result = "% Remove the point-to-point destination or protection profile first."; return true; }
                cfg.GreMultipoint = !remove;
                if (!remove) { cfg.GreModeExplicit = false; cfg.IpsecMode = ""; cfg.GreIpv6 = false; cfg.IpInIp = false; cfg.NativeTunnel = NativeTunnelMode.None; }
                break;
            case ["ip", "nhrp", "network-id", ..]:
                if (remove) cfg.NhrpNetworkId = 0;
                else if (!uint.TryParse(words[^1], out uint id) || id == 0)
                { result = "% Invalid NHRP network ID."; return true; }
                else cfg.NhrpNetworkId = id;
                break;
            case ["ip", "nhrp", "nhs", var hub]:
                if (!TopologyGre.Address(hub, out uint hubIp))
                { result = "% Invalid NHRP server address."; return true; }
                var normalized = TopologyStaticRouting.Format(hubIp);
                if (!remove || cfg.NhrpServer == normalized) cfg.NhrpServer = remove ? "" : normalized;
                break;
            case ["ip", "nhrp", "map", var overlay, var nbma]:
                if (!TopologyGre.Address(overlay, out uint overlayIp) || !TopologyGre.Address(nbma, out uint nbmaIp))
                { result = "% Invalid NHRP mapping."; return true; }
                string key = TopologyStaticRouting.Format(overlayIp);
                string value = TopologyStaticRouting.Format(nbmaIp);
                if (!remove) cfg.NhrpMap[key] = value;
                else if (cfg.NhrpMap.GetValueOrDefault(key) == value) cfg.NhrpMap.Remove(key);
                break;
            default: return false;
        }
        ConfigurationChanged?.Invoke();
        return true;
    }
}

