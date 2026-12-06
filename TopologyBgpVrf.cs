using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Runtime.CompilerServices;
using System.Text;

namespace CertExamStudio_V2._0;

public sealed class TopologyBgpVrfFamily
{
    public string Vrf { get; set; } = "";
    public Dictionary<string, TopologyBgpVrfPeer> Peers { get; set; } = new();
    public List<string> Networks { get; set; } = new();
}

public sealed class TopologyBgpVrfPeer
{
    public int RemoteAs { get; set; }
    public bool Active { get; set; }
    public TopologyBgpPeerOptions Policy { get; set; } = new();
}

internal static class TopologyBgpVrf
{
    private sealed record Session(string Device, string Vrf, string Neighbor);
    private sealed class Runtime
    {
        internal readonly Dictionary<string, NetworkTopologyData> Domains = new(StringComparer.OrdinalIgnoreCase);
        internal HashSet<Session> Sessions = new();
        internal readonly Queue<(long Sequence, string Device, string Message)> Logs = new();
        internal long Sequence;
    }

    private static readonly ConditionalWeakTable<NetworkTopologyData, Runtime> States = new();

    private static TopologyBgpVrfFamily? Family(TopologyDevice device, string vrf) =>
        device.Cli.BgpEnabled ? device.Cli.RoutingFeatures.BgpVrfFamilies.Find(item =>
            item.Vrf.Equals(vrf, StringComparison.OrdinalIgnoreCase)) : null;

    private static NetworkTopologyData View(NetworkTopologyData topology, Runtime state, string vrf)
    {
        if (!state.Domains.TryGetValue(vrf, out var view))
            state.Domains.Add(vrf, view = new());
        var members = new Dictionary<string, TopologyDevice>();
        foreach (var device in topology.Devices)
        {
            if (Family(device, vrf) is not { } family || !device.PoweredOn || device.Cli.IsBooting) continue;
            var projected = new TopologyDevice { Id = device.Id, Name = device.DisplayHostname, Kind = device.Kind };
            var cli = projected.Cli;
            cli.BgpEnabled = true;
            cli.BgpAs = device.Cli.BgpAs;
            cli.BgpRouterId = device.Cli.BgpRouterId;
            cli.BgpNetworks = family.Networks;
            cli.BgpPeers = family.Peers.Where(p => p.Value.Active).ToDictionary(p => p.Key, p => p.Value.RemoteAs);
            cli.RoutingFeatures.BgpNeighbors = family.Peers.ToDictionary(p => p.Key, p => p.Value.Policy);
            cli.RoutingFeatures.BgpTimers = device.Cli.RoutingFeatures.BgpTimers;
            cli.PrefixLists = device.Cli.PrefixLists;
            cli.RoutingFeatures.AccessLists = device.Cli.RoutingFeatures.AccessLists;
            cli.RoutingFeatures.AccessBindings = device.Cli.RoutingFeatures.AccessBindings;
            foreach (var (port, cfg) in device.Cli.Running)
                if (cfg.Vrf.Equals(vrf, StringComparison.OrdinalIgnoreCase))
                    cli.Running[port] = new() { Address = cfg.Address, Mask = cfg.Mask, AdminUp = cfg.AdminUp };
            members.Add(device.Id, projected);
        }
        view.Devices = members.Values.ToList();
        view.Links = topology.Links.Where(link =>
            members.TryGetValue(link.FromId, out var from) && from.Cli.Running.ContainsKey(link.FromInterface) &&
            members.TryGetValue(link.ToId, out var to) && to.Cli.Running.ContainsKey(link.ToInterface)).ToList();
        return view;
    }

    internal static void Poll(NetworkTopologyData topology)
    {
        var names = topology.Devices.Where(device => device.Cli.BgpEnabled)
            .SelectMany(device => device.Cli.RoutingFeatures.BgpVrfFamilies).Select(f => f.Vrf)
            .ToHashSet(StringComparer.OrdinalIgnoreCase);
        if (names.Count == 0 && !States.TryGetValue(topology, out _)) return;
        var state = States.GetOrCreateValue(topology);
        foreach (string stale in state.Domains.Keys.Where(name => !names.Contains(name)).ToArray())
            state.Domains.Remove(stale);
        var sessions = new HashSet<Session>();
        foreach (string vrf in names)
        {
            var view = View(topology, state, vrf);
            foreach (var device in view.Devices)
                foreach (var peer in BgpRoutingR82.Peers(device, view))
                    sessions.Add(new(device.Id, vrf.ToUpperInvariant(), peer.remoteIp));
        }
        foreach (var session in state.Sessions.Except(sessions)) Record(session, false);
        foreach (var session in sessions.Except(state.Sessions)) Record(session, true);
        state.Sessions = sessions;

        void Record(Session session, bool up)
        {
            var device = topology.Devices.FirstOrDefault(d => d.Id == session.Device);
            if (device == null || device.Cli.IsBooting || !device.PoweredOn) return;
            string detail = $"VRF {session.Vrf} neighbor {session.Neighbor} {(up ? "Established" : "Idle")}";
            ProtocolEventJournal.Record(topology, device, "BGP", detail);
            if (!device.Cli.BgpLogNeighborChanges) return;
            string stamp = DateTime.Now.ToString("MMM d HH:mm:ss.fff", CultureInfo.InvariantCulture);
            string message = $"*{stamp}: %BGP-5-ADJCHANGE: {detail} (simulated)";
            state.Logs.Enqueue((++state.Sequence, device.Id, message));
            if (state.Logs.Count > 2000) state.Logs.Dequeue();
            TopologySyslog.Emit(topology, device, message);
        }
    }

    internal static long Cursor(NetworkTopologyData topology) =>
        States.TryGetValue(topology, out var state) ? state.Sequence : 0;

    internal static string SyslogSince(NetworkTopologyData topology, TopologyDevice device, ref long cursor)
    {
        if (!States.TryGetValue(topology, out var state)) return "";
        long previous = cursor;
        cursor = state.Sequence;
        return string.Join("\n", state.Logs.Where(row => row.Sequence > previous && row.Device == device.Id)
            .Select(row => row.Message));
    }

    internal static IEnumerable<string> SyslogHistory(NetworkTopologyData topology, TopologyDevice device) =>
        States.TryGetValue(topology, out var state)
            ? state.Logs.Where(row => row.Device == device.Id).Select(row => row.Message)
            : Enumerable.Empty<string>();

    internal static IEnumerable<TopologyStaticRouting.RouteEntry> Learned(
        TopologyDevice device, NetworkTopologyData topology, string vrf)
    {
        if (Family(device, vrf) is not { } family || !device.PoweredOn || device.Cli.IsBooting) yield break;
        var view = View(topology, States.GetOrCreateValue(topology), family.Vrf);
        var projected = view.Devices.Single(d => d.Id == device.Id);
        foreach (var route in BgpRoutingR82.Best(projected, view).Values.Where(r => !r.Local && r.NextHopReachable))
        {
            var parts = route.Prefix.Split('/');
            if (!TopologyStaticRouting.ParseIp(parts[0], out uint network) ||
                !int.TryParse(parts[1], out int length) || length is < 0 or > 32 ||
                !TopologyStaticRouting.ParseIp(route.NextHop, out uint hop)) continue;
            var resolved = TopologyBgpUnderlay.Resolve(projected, view, hop);
            if (resolved == null) continue;
            yield return new() { Network = network, Mask = length == 0 ? 0 : uint.MaxValue << (32 - length),
                NextHop = hop, Port = resolved.Port, Code = 'B', Distance = 20, Metric = route.Metric };
        }
    }

    internal static string Show(TopologyDevice device, NetworkTopologyData topology, string vrf, bool summary)
    {
        if (Family(device, vrf) is not { } family) return "% BGP is not configured in that VRF.";
        var view = View(topology, States.GetOrCreateValue(topology), family.Vrf);
        var projected = view.Devices.FirstOrDefault(d => d.Id == device.Id);
        if (projected == null) return "% BGP VRF is not operational.";
        return $"VRF {family.Vrf}\n" + (summary ? BgpRoutingR82.Summary(projected, view) : BgpRoutingR82.Table(projected, view));
    }

    internal static void AppendConfiguration(StringBuilder sb, TopologyRoutingFeatures features)
    {
        foreach (var family in features.BgpVrfFamilies.OrderBy(f => f.Vrf, StringComparer.OrdinalIgnoreCase))
        {
            sb.Append("\n address-family ipv4 vrf ").Append(family.Vrf);
            foreach (var (ip, peer) in family.Peers.OrderBy(p => p.Key))
            {
                sb.Append($"\n  neighbor {ip} remote-as {peer.RemoteAs}");
                if (peer.Active) sb.Append($"\n  neighbor {ip} activate");
                if (peer.Policy.PrefixListIn.Length > 0) sb.Append($"\n  neighbor {ip} prefix-list {peer.Policy.PrefixListIn} in");
                if (peer.Policy.PrefixListOut.Length > 0) sb.Append($"\n  neighbor {ip} prefix-list {peer.Policy.PrefixListOut} out");
            }
            foreach (string network in family.Networks)
                sb.Append("\n  network ").Append(network.Replace(" ", " mask "));
            sb.Append("\n exit-address-family");
        }
    }
}

public sealed partial class TopologyCliEngine
{
    private string _bgpVrf = "";
    private IEnumerable<string[]> BgpVrfGrammar(int mode) => (mode switch
    {
        1 => new[] { "show bgp ipv4 unicast vrf <name>", "show bgp ipv4 unicast vrf <name> summary" },
        9 => new[] { "address-family ipv4 vrf <name>", "no address-family ipv4 vrf <name>" },
        29 => new[] { "exit-address-family", "exit", "end", "neighbor <ip> remote-as <asn>",
            "no neighbor <ip>", "neighbor <ip> activate", "no neighbor <ip> activate",
            "neighbor <ip> prefix-list <name> in", "neighbor <ip> prefix-list <name> out",
            "no neighbor <ip> prefix-list <name> in", "no neighbor <ip> prefix-list <name> out",
            "network <ip> mask <mask>", "no network <ip> mask <mask>" },
        _ => Array.Empty<string>()
    }).Select(command => command.Split(' '));

    private bool ExecuteBgpVrf(string[] tokens, out string response)
    {
        response = "";
        bool remove = tokens[0] == "no";
        var t = remove ? tokens.Skip(1).ToArray() : tokens;
        var families = _state.RoutingFeatures.BgpVrfFamilies;
        if (_mode == 1 && t.Length is 6 or 7 && t[0] == "show" && t[1] == "bgp" && t[4] == "vrf")
        {
            response = _topology == null ? "% Topology unavailable." : TopologyBgpVrf.Show(_device, _topology, t[5], t.Length == 7);
            return true;
        }
        if (_mode == 9 && t.Length == 4 && t[0] == "address-family" && t[2] == "vrf")
        {
            if (IsNxos || _device.Kind != "Router") { response = "% BGP VRF requires an IOS router."; return true; }
            var family = families.Find(item => item.Vrf.Equals(t[3], StringComparison.OrdinalIgnoreCase));
            if (remove)
            {
                if (family != null) families.Remove(family);
            }
            else
            {
                if (!KnownIpv4Vrf(t[3])) { response = "% Unknown IPv4 VRF. Assign it to an interface first."; return true; }
                if (family == null) { family = new() { Vrf = t[3] }; families.Add(family); }
                _bgpVrf = family.Vrf;
                _mode = 29;
            }
        }
        else if (_mode == 29 && t[0] != "end")
        {
            if (t[0] is "exit" or "exit-address-family") { _mode = 9; return true; }
            var family = families.Single(item => item.Vrf == _bgpVrf);
            if (t[0] == "network")
            {
                if (!TopologyStaticRouting.ParseIp(t[1], out uint ip) || !TopologyStaticRouting.ParseMask(t[3], out uint mask))
                { response = "% Invalid BGP network or mask."; return true; }
                string network = TopologyStaticRouting.Format(ip & mask) + " " + TopologyStaticRouting.Format(mask);
                family.Networks.Remove(network);
                if (!remove) family.Networks.Add(network);
            }
            else
            {
                if (!TopologyStaticRouting.ParseIp(t[1], out uint ip))
                { response = "% Invalid BGP neighbor."; return true; }
                string neighbor = TopologyStaticRouting.Format(ip);
                if (t.Length == 2) family.Peers.Remove(neighbor);
                else if (t[2] == "remote-as")
                {
                    if (!int.TryParse(t[3], out int asn) || asn < 1 || asn == _state.BgpAs)
                    { response = "% This BGP VRF supports external peers with a different AS."; return true; }
                    if (!family.Peers.TryGetValue(neighbor, out var peer)) family.Peers[neighbor] = peer = new();
                    peer.RemoteAs = asn;
                }
                else if (!family.Peers.TryGetValue(neighbor, out var peer))
                { response = "% Configure the neighbor remote-as first."; return true; }
                else if (t[2] == "activate") peer.Active = !remove;
                else if (t[4] == "in") peer.Policy.PrefixListIn = remove ? "" : t[3];
                else peer.Policy.PrefixListOut = remove ? "" : t[3];
            }
        }
        else return false;
        ConfigurationChanged?.Invoke();
        return true;
    }
}
