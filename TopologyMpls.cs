namespace CertExamStudio_V2._0;

internal static class TopologyMpls
{
    internal sealed record Neighbor(TopologyDevice Device, string LocalPort, string PeerPort, uint Address);
    internal readonly record struct Action(int? OutLabel, string Operation);
    private const int ImplicitNull = 3;

    internal static bool Enabled(TopologyDevice device, string port) => device.Kind == "Router" &&
        device.Cli.Running.GetValueOrDefault(port) is { MplsIp: true, Vrf.Length: 0, AdminUp: true } &&
        TopologyDevicePower.Ready(device);

    internal static IEnumerable<Neighbor> Neighbors(NetworkTopologyData topology, TopologyDevice device)
    {
        if (device.Kind != "Router" || !device.Cli.Running.Any(x => x.Value.MplsIp)) yield break;
        foreach (var link in topology.Links)
        {
            bool from = link.FromId == device.Id;
            if (!from && link.ToId != device.Id) continue;
            string local = from ? link.FromInterface : link.ToInterface;
            string remote = from ? link.ToInterface : link.FromInterface;
            var peer = topology.Devices.FirstOrDefault(d => d.Id == (from ? link.ToId : link.FromId));
            if (peer == null || !Enabled(device, local) || !Enabled(peer, remote) ||
                !TopologyLinkRuntime.IsCableOperational(link, device, local, peer, remote)) continue;
            var a = device.Cli.Running[local];
            var b = peer.Cli.Running[remote];
            if (TopologyGre.Address(a.Address, out uint source) && TopologyGre.Address(b.Address, out uint target) && source != target &&
                TopologyStaticRouting.ParseMask(a.Mask, out uint am) && TopologyStaticRouting.ParseMask(b.Mask, out uint bm) &&
                am != 0 && bm != 0 && (source & am) == (target & am) && (source & bm) == (target & bm))
                yield return new(peer, local, remote, target);
        }
    }

    private static IEnumerable<(TopologyDevice Device, uint Address)> Loopbacks(NetworkTopologyData topology) =>
        topology.Devices.Where(d => d.Kind == "Router" && TopologyDevicePower.Ready(d)).SelectMany(d => d.Cli.Running
            .Where(x => x.Key.StartsWith("Loopback", StringComparison.OrdinalIgnoreCase) &&
                x.Value is { AdminUp: true, Vrf.Length: 0, Mask: "255.255.255.255" } && TopologyGre.Address(x.Value.Address, out _))
            .Select(x => (d, Address: Parse(x.Value.Address))));

    private static uint Parse(string address) => TopologyStaticRouting.ParseIp(address, out uint value) ? value : 0;

    private static int? Binding(NetworkTopologyData topology, TopologyDevice device, uint fec, HashSet<TopologyDevice>? visited = null)
    {
        var f = Loopbacks(topology).GroupBy(x => x.Address).Where(g => g.Count() == 1)
            .Select(g => g.Single()).OrderBy(x => x.Address).ToArray();
        int index = Array.FindIndex(f, row => row.Address == fec);
        if (index < 0) return null;
        visited ??= new();
        if (!visited.Add(device)) return null;
        if (f[index].Device == device) return ImplicitNull;
        if (TopologyStaticRouting.Best(device, topology, fec) is not { Mask: uint.MaxValue, Code: not 'L', NextHopVrf.Length: 0 } route ||
            !Enabled(device, route.Port)) return null;
        var downstream = Neighbors(topology, device).FirstOrDefault(n => n.LocalPort == route.Port && n.Address == route.NextHop);
        if (downstream == null || Binding(topology, downstream.Device, fec, visited) == null) return null;
        var routers = topology.Devices.Where(d => d.Kind == "Router").OrderBy(d => d.Id, StringComparer.Ordinal).ToArray();
        return 16 + index * routers.Length + Array.IndexOf(routers, device);
    }

    internal static Action Resolve(NetworkTopologyData topology, TopologyDevice device, string egress,
        TopologyDevice peer, string peerPort, uint fec, int? incoming)
    {
        if ((!incoming.HasValue && !Enabled(device, egress)) ||
            !Neighbors(topology, device).Any(n => n.Device == peer && n.LocalPort == egress && n.PeerPort == peerPort) ||
            Binding(topology, peer, fec) is not int remote)
            return new(null, incoming.HasValue ? "drop" : "");
        if (remote == ImplicitNull) return new(null, incoming.HasValue ? "pop (PHP)" : "");
        return new(remote, incoming.HasValue ? "swap" : "push");
    }

    internal static bool Accept(NetworkTopologyData topology, TopologyDevice device, string ingress, uint fec, int label) =>
        Enabled(device, ingress) && Binding(topology, device, fec) == label;

    internal static string Show(NetworkTopologyData? topology, TopologyDevice device, bool neighbors)
    {
        if (topology == null) return "% Topology unavailable.";
        if (neighbors)
            return "Peer                  IPv4 address      Interface\n" + string.Join("\n", Neighbors(topology, device)
                .Select(n => $"{n.Device.DisplayHostname,-21} {TopologyStaticRouting.Format(n.Address),-17} {n.LocalPort}"));
        var rows = new List<string>();
        var peers = Neighbors(topology, device).ToArray();
        foreach (uint fec in Loopbacks(topology).Select(x => x.Address).Distinct().Order())
        {
            if (Binding(topology, device, fec) is not int local || local == ImplicitNull ||
                TopologyStaticRouting.Best(device, topology, fec) is not { } route) continue;
            var next = peers.FirstOrDefault(n => n.LocalPort == route.Port && n.Address == route.NextHop);
            if (next == null || Binding(topology, next.Device, fec) is not int outgoing) continue;
            rows.Add($"{local,-12}{(outgoing == ImplicitNull ? "Pop Label" : outgoing.ToString()),-16}" +
                $"{TopologyStaticRouting.Format(fec) + "/32",-20}{route.Port,-24}{TopologyStaticRouting.Format(next.Address)}");
        }
        return "Local Label Outgoing Label  Prefix              Outgoing Interface      Next Hop\n" + string.Join("\n", rows);
    }
}

public sealed partial class TopologyCliEngine
{
    private IEnumerable<string[]> MplsGrammar(int mode)
    {
        if (_device.Kind != "Router" || IsNxos) yield break;
        if (mode == 1)
        {
            yield return ["show", "mpls", "ldp", "neighbor"];
            yield return ["show", "mpls", "forwarding-table"];
        }
        if (mode == 3)
        {
            yield return ["mpls", "ip"];
            yield return ["no", "mpls", "ip"];
        }
    }

    private bool TryMpls(string[] tokens, out string response)
    {
        response = "";
        var words = tokens[0] == "do" ? tokens[1..] : tokens;
        if (words is ["show", "mpls", ..])
        {
            response = TopologyMpls.Show(_topology, _device, words.Length == 4);
            return true;
        }
        if (_mode != 3 || words is not (["mpls", "ip"] or ["no", "mpls", "ip"])) return false;
        if (TopologyGre.IsTunnel(_iface) || TopologyVlans.Subinterface(_iface) ||
            _iface.StartsWith("Loopback", StringComparison.OrdinalIgnoreCase) ||
            !_state.Running.TryGetValue(_iface, out var port) || port.Vrf.Length != 0)
        { response = "% MPLS requires a physical IPv4 interface in the global routing table."; return true; }
        port.MplsIp = words.Length == 2;
        ConfigurationChanged?.Invoke();
        return true;
    }
}

