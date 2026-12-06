using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Runtime.CompilerServices;
using System.Text;

namespace CertExamStudio_V2._0;

public sealed class BgpIpv6Family
{
    public bool Enabled { get; set; }
    public Dictionary<string, int> Peers { get; set; } = new();
    public HashSet<string> Active { get; set; } = new();
    public HashSet<string> SendCommunity { get; set; } = new();
    public HashSet<string> DefaultOriginate { get; set; } = new();
    public HashSet<string> ReflectorClients { get; set; } = new();
    public HashSet<string> NextHopSelf { get; set; } = new();
    public Dictionary<string, string> OutboundMaps { get; set; } = new();
    public Dictionary<string, string> InboundMaps { get; set; } = new();
    public HashSet<string> Networks { get; set; } = new();
    public string IsisImportTag { get; set; } = "";
    public string IsisImportMap { get; set; } = "";
    public int EigrpImportAsn { get; set; }
    public string EigrpImportMap { get; set; } = "";
    public int Ospfv3ImportProcess { get; set; }
    public string Ospfv3ImportMap { get; set; } = "";
    public string RipngImportProcess { get; set; } = "";
    public string RipngImportMap { get; set; } = "";
    public bool RedistributeStatic { get; set; }
    public string StaticRouteMap { get; set; } = "";
}

// Directly peered IPv6 speakers exchange one round of path updates per simulation tick.
internal static class TopologyBgpIpv6
{
    internal sealed record Path(TopologyDevice Receiver, string Prefix, IPAddress NextHop, string Peer, string AsPath, bool Internal, int LocalPreference = 100, string Communities = "", int? Med = null, int Weight = 0, string PeerRouterId = "", string OriginatorId = "", string ClusterList = "", bool RedistributedOrigin = false)
    {
        internal bool HasCluster(string cluster) => ClusterList.Split(' ', StringSplitOptions.RemoveEmptyEntries).Contains(cluster);
        internal string[] Tags => Communities.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        internal int Distance => Internal ? 200 : 20;
    }
    internal sealed record Route(Path Path, TopologyIpv6StaticForwarding.Interface Egress, IPAddress Gateway);
    private sealed record Session(TopologyDevice Receiver, string Peer);
    private sealed class State
    {
        internal HashSet<Session> Sessions = new();
        internal HashSet<Path> Received = new();
        internal Dictionary<Session, HashSet<Path>> SentByPeer = new();
        internal HashSet<Path> Selected = new();
    }
    private static readonly ConditionalWeakTable<NetworkTopologyData, State> States = new();

    internal static IEnumerable<Route> Routes(NetworkTopologyData t, TopologyDevice d, bool resolveThroughIsis = true)
    {
        if (!States.TryGetValue(t, out var s)) yield break;
        var local = Origins(t, d).ToHashSet();
        var eligible = s.Received.Where(p => p.Receiver == d && (!local.Contains(p.Prefix) || p.Weight > 32768 || (p.Weight == 32768 && p.LocalPreference > 100)))
            .Select(p => (Path: p, Hop: TopologyIpv6StaticForwarding.ResolveBgpHop(t, d, p.NextHop, includeIsis: resolveThroughIsis, includeBgpImports: false)))
            .Where(candidate => candidate.Hop.HasValue);
        foreach (var prefix in eligible.GroupBy(candidate => candidate.Path.Prefix))
        {
            // Compare MED within each neighboring AS before comparing the surviving paths across ASes.
            var finalists = prefix.GroupBy(c => c.Path.AsPath.Split(' ')[0]).Select(group => group
                .OrderByDescending(c => c.Path.Weight).ThenByDescending(c => c.Path.LocalPreference)
                .ThenBy(c => c.Path.AsPath.Split(' ', StringSplitOptions.RemoveEmptyEntries).Length)
                .ThenBy(c => c.Path.Med ?? 0).ThenBy(c => c.Path.Internal)
                .ThenBy(c => c.Path.Peer, StringComparer.Ordinal).First());
            var winner = finalists.OrderByDescending(c => c.Path.Weight).ThenByDescending(c => c.Path.LocalPreference)
                .ThenBy(c => c.Path.AsPath.Split(' ', StringSplitOptions.RemoveEmptyEntries).Length)
                .ThenBy(c => c.Path.Internal).ThenBy(c => c.Path.Peer, StringComparer.Ordinal).First();
            var hop = winner.Hop!.Value;
            yield return new(winner.Path, hop.Egress, hop.Gateway);
        }
    }

    internal static IEnumerable<string> Established(NetworkTopologyData t, TopologyDevice d) =>
        States.TryGetValue(t, out var s) ? s.Sessions.Where(p => p.Receiver == d).Select(p => p.Peer) : Enumerable.Empty<string>();

    internal static IEnumerable<string> RouteLines(NetworkTopologyData t, TopologyDevice d) =>
        Routes(t, d).Select(r => $"B  {r.Path.Prefix} [{r.Path.Distance}/0] via {r.Path.NextHop}, {r.Egress.Port}");

    internal static IEnumerable<IsisIpv6Prefix> NativeInternalPrefixes(NetworkTopologyData topology, TopologyDevice device, int asn)
    {
        if (!device.Cli.RoutingFeatures.BgpIpv6.Enabled || device.Cli.BgpAs != asn) yield break;
        // An import must resolve independently of the routes it can inject.
        foreach (var route in Routes(topology, device, resolveThroughIsis: false))
            if (route.Path.Internal && !route.Path.RedistributedOrigin && IPNetwork.TryParse(route.Path.Prefix, out var prefix) &&
                prefix.PrefixLength > 0 && !prefix.BaseAddress.IsIPv6LinkLocal && !prefix.BaseAddress.IsIPv6Multicast)
                yield return new(prefix.BaseAddress, prefix.PrefixLength, 0);
    }

    private static IEnumerable<string> ImportedOrigins(NetworkTopologyData topology, TopologyDevice device)
    {
        var family = device.Cli.RoutingFeatures.BgpIpv6;
        var candidates = Enumerable.Empty<(IsisIpv6Prefix Prefix, string Map)>();
        if (family.IsisImportTag.Length > 0)
            candidates = TopologyIsisRouting.NativeIpv6Prefixes(topology, device, family.IsisImportTag)
                .Select(prefix => (prefix, family.IsisImportMap));
        if (family.EigrpImportAsn > 0)
            candidates = candidates.Concat(TopologyEigrpIpv6.NativePrefixes(topology, device, family.EigrpImportAsn)
                .Select(prefix => (prefix, family.EigrpImportMap)));
        if (family.Ospfv3ImportProcess > 0)
            candidates = candidates.Concat(TopologyOspfv3.NativePrefixes(topology, device, family.Ospfv3ImportProcess.ToString())
                .Select(prefix => (prefix, family.Ospfv3ImportMap)));
        if (family.RipngImportProcess.Length > 0)
            candidates = candidates.Concat(TopologyRipng.NativePrefixes(topology, device, family.RipngImportProcess)
                .Select(prefix => (prefix, family.RipngImportMap)));
        foreach (var (prefix, map) in candidates)
            if (TopologyRedistribution.EvaluateOspfv3(device.Cli, map, prefix).Permit)
                yield return $"{prefix.Network}/{prefix.Length}";
    }

    private static IEnumerable<string> Origins(NetworkTopologyData t, TopologyDevice d) =>
        ConfiguredOrigins(t, d).Union(ImportedOrigins(t, d));

    private static IEnumerable<string> ConfiguredOrigins(NetworkTopologyData t, TopologyDevice d)
    {
        var connected = TopologyIpv6StaticForwarding.Interfaces(t, d)
            .Select(n => $"{IsisLeafCodec.Ipv6Network(n.Address.GetAddressBytes(), n.Length)}/{n.Length}");
        var family = d.Cli.RoutingFeatures.BgpIpv6;
        var statics = TopologyIpv6StaticForwarding.ActiveStaticRoutes(t, d).Select(r => r.Route.Prefix).ToArray();
        var networks = family.Networks.Intersect(connected.Concat(statics));
        if (!family.RedistributeStatic) return networks;
        return networks.Union(statics.Where(prefix =>
        {
            if (prefix == "::/0") return false;
            if (family.StaticRouteMap.Length == 0) return true;
            var network = IPNetwork.Parse(prefix);
            return TopologyRedistribution.EvaluateOspfv3(d.Cli, family.StaticRouteMap,
                new IsisIpv6Prefix(network.BaseAddress, network.PrefixLength, 0)).Permit;
        }));
    }

    private static bool PrefixListPermits(TopologyCliState cli, string name, string prefix)
    {
        var network = IPNetwork.Parse(prefix);
        var candidate = new IsisIpv6Prefix(network.BaseAddress, network.PrefixLength, 0);
        return cli.PrefixLists.Where(e => e.Name.Equals(name, StringComparison.OrdinalIgnoreCase))
            .OrderBy(e => e.Sequence).FirstOrDefault(e => TopologyRedistribution.MatchesIpv6Prefix(e, candidate))?.Permit == true;
    }

    private static TopologyRouteMapEntry? MatchMap(TopologyCliState cli, string name, Path path)
    {
        foreach (var clause in cli.RouteMaps.Where(m => m.Name.Equals(name, StringComparison.OrdinalIgnoreCase)).OrderBy(m => m.Sequence))
        {
            if (clause.MatchPrefixList.Length > 0 || clause.MatchTags.Count > 0 ||
                clause.MatchPacketAcl.Length > 0) continue;
            if (clause.MatchCommunityList.Length > 0 && !TopologyBgpPolicy.CommunityPermits(
                cli.RoutingFeatures, clause.MatchCommunityList, path.Tags, clause.CommunityExact)) continue;
            if (clause.MatchIpv6PrefixList.Length > 0 && !PrefixListPermits(cli, clause.MatchIpv6PrefixList, path.Prefix))
                continue;
            return clause.Permit ? clause : null;
        }
        return null;
    }

    private static Path? ApplyInbound(TopologyCliState cli, Path path)
    {
        if (!cli.RoutingFeatures.BgpIpv6.InboundMaps.TryGetValue(path.Peer, out var name)) return path;
        var clause = MatchMap(cli, name, path);
        return clause == null ? null : path with {
            LocalPreference = clause.SetLocalPreference ?? path.LocalPreference,
            Weight = clause.SetWeight ?? path.Weight,
            Med = clause.SetMetric ?? path.Med,
            Communities = string.Join(" ", TopologyBgpPolicy.Communities(path.Tags, clause))
        };
    }

    private static Path? ApplyOutbound(TopologyCliState cli, string name, Path path)
    {
        var clause = MatchMap(cli, name, path);
        if (clause == null) return null;
        path = path with { Med = clause.SetMetric ?? path.Med, Communities = string.Join(" ", TopologyBgpPolicy.Communities(path.Tags, clause)) };
        if (clause.PrependAs.Count == 0) return path;
        var sequence = path.AsPath.Split(' ', StringSplitOptions.RemoveEmptyEntries).ToList();
        sequence.InsertRange(path.Internal ? 0 : 1, clause.PrependAs.Select(asn => asn.ToString()));
        return path with { AsPath = string.Join(" ", sequence) };
    }

    internal static void Tick(NetworkTopologyData t)
    {
        var routers = t.Devices.Where(d => d.Cli.BgpEnabled && d.Cli.Ipv6UnicastRouting &&
            d.Cli.RoutingFeatures.BgpIpv6.Enabled && TopologyDevicePower.Ready(d)).ToArray();
        if (routers.Length == 0 && !States.TryGetValue(t, out _)) return;
        var previous = States.GetOrCreateValue(t);
        var sessions = new HashSet<Session>();
        var received = new HashSet<Path>();
        var sentByPeer = new Dictionary<Session, HashSet<Path>>();
        var ports = routers.SelectMany(d => TopologyIpv6StaticForwarding.Interfaces(t, d)).ToArray();
        foreach (var local in ports)
        foreach (var remote in ports)
        {
            var d = local.Device;
            var peer = remote.Device;
            string address = remote.Address.ToString(), source = local.Address.ToString();
            var family = d.Cli.RoutingFeatures.BgpIpv6;
            var other = peer.Cli.RoutingFeatures.BgpIpv6;
            if (peer == d || !family.Active.Contains(address) ||
                family.Peers.GetValueOrDefault(address) != peer.Cli.BgpAs || !other.Active.Contains(source) ||
                other.Peers.GetValueOrDefault(source) != d.Cli.BgpAs ||
                !TopologyIpv6StaticForwarding.OnLink(remote.Address, local.Address, local.Length) ||
                !TopologyIpv6StaticForwarding.OnLink(local.Address, remote.Address, remote.Length)) continue;
            var path = TopologyVlans.Path(t, peer, remote.Port, d, local.Port);
            var session = new Session(d, address);
            if (path == null || !sessions.Add(session)) continue;
            if (!previous.Sessions.Contains(session))
                TopologyIpv6Neighbors.Learn(d, local.Port, remote.Address, peer, remote.Port);
            bool inside = d.Cli.BgpAs == peer.Cli.BgpAs;
            string peerId = BgpRoutingR82.RouterId(peer);
            string receiverId = BgpRoutingR82.RouterId(d);
            string receiverCluster = TopologyBgpReflector.Cluster(d);
            var originAs = inside ? "" : peer.Cli.BgpAs.ToString();
            var learnedRoutes = Routes(t, peer).ToArray();
            var configured = ConfiguredOrigins(t, peer).ToHashSet();
            var incoming = configured.Concat(ImportedOrigins(t, peer).Except(configured))
                .Except(learnedRoutes.Select(r => r.Path.Prefix))
                .Select(p => new Path(d, p, remote.Address, address, originAs, inside, RedistributedOrigin: !configured.Contains(p)))
                .ToHashSet();
            foreach (var route in learnedRoutes)
            {
                var learned = route.Path;
                bool reflecting = inside && learned.Internal;
                if (learned.Peer == source || learned.AsPath.Split(' ').Contains(d.Cli.BgpAs.ToString())) continue;
                if (reflecting && !TopologyBgpReflector.CanReflect(other.ReflectorClients.Contains(learned.Peer),
                    other.ReflectorClients.Contains(source), peer.Cli.RoutingFeatures.BgpClientToClientReflection)) continue;
                if (learned.Tags.Contains("no-advertise") || (!inside && learned.Tags.Contains("no-export"))) continue;
                string asPath = inside ? learned.AsPath : (originAs + " " + learned.AsPath).TrimEnd();
                var hop = !inside || (!reflecting && other.NextHopSelf.Contains(source)) ? remote.Address : learned.NextHop;
                string originator = reflecting ? (learned.OriginatorId.Length == 0 ? learned.PeerRouterId : learned.OriginatorId) : "";
                string clusters = reflecting ? (TopologyBgpReflector.Cluster(peer) + " " + learned.ClusterList).TrimEnd() : "";
                incoming.Add(new(d, learned.Prefix, hop, address, asPath, inside,
                    inside ? learned.LocalPreference : 100, learned.Communities, inside ? learned.Med : null,
                    OriginatorId: originator, ClusterList: clusters, RedistributedOrigin: learned.RedistributedOrigin));
            }
            if (other.DefaultOriginate.Contains(source))
            {
                incoming.RemoveWhere(update => update.Prefix == "::/0");
                incoming.Add(new Path(d, "::/0", remote.Address, address, originAs, inside));
            }
            incoming = incoming.Select(update => update with { PeerRouterId = peerId }).ToHashSet();
            if (other.OutboundMaps.TryGetValue(source, out var exportMap))
                incoming = incoming.Select(p => ApplyOutbound(peer.Cli, exportMap, p)).OfType<Path>().ToHashSet();
            if (!other.SendCommunity.Contains(source))
                incoming = incoming.Select(p => p with { Communities = "" }).ToHashSet();
            var outbound = new Session(peer, source);
            var prior = previous.SentByPeer.GetValueOrDefault(outbound) ?? new HashSet<Path>();
            var retained = incoming.Select(r => r.Prefix).ToHashSet();
            foreach (var change in incoming.Except(prior).Select(r => $"MP_REACH_NLRI {r.Prefix} next hop {r.NextHop}; AS path {r.AsPath}" + (inside ? $"; local preference {r.LocalPreference}" : "") + (r.Med.HasValue ? $"; MED {r.Med}" : "") + (r.Communities.Length > 0 ? $"; communities {r.Communities}" : "")
                + (r.ClusterList.Length > 0 ? $"; ORIGINATOR_ID {r.OriginatorId}; CLUSTER_LIST {r.ClusterList}" : ""))
                .Concat(prior.Where(r => !retained.Contains(r.Prefix)).Select(r => "MP_UNREACH_NLRI " + r.Prefix)))
                foreach (var edge in path)
                    SimulatedSpanJournal.Observe(t, edge.From, edge.FromPort, edge.To, edge.ToPort, "BGP",
                        address, source, "Simulated IPv6 unicast UPDATE " + change);
            sentByPeer[outbound] = incoming;
            foreach (var update in incoming)
            {
                if (inside && update.ClusterList.Length > 0 &&
                    (update.OriginatorId == receiverId || update.HasCluster(receiverCluster))) continue;
                if ((inside || !update.AsPath.Split(' ').Contains(d.Cli.BgpAs.ToString())) && ApplyInbound(d.Cli, update) is { } accepted)
                    received.Add(accepted);
            }
        }
        foreach (var session in sessions.Except(previous.Sessions))
            ProtocolEventJournal.Record(t, session.Receiver, "BGP", $"neighbor {session.Peer} Up; IPv6 unicast Established");
        foreach (var session in previous.Sessions.Except(sessions))
            ProtocolEventJournal.Record(t, session.Receiver, "BGP", $"neighbor {session.Peer} Down; IPv6 unicast Idle");
        foreach (var route in received.Except(previous.Received))
            ProtocolEventJournal.Record(t, route.Receiver, "BGP", $"IPv6 route {route.Prefix} via {route.NextHop} learned");
        foreach (var route in previous.Received.Except(received).Where(old => !received.Any(p => p.Receiver == old.Receiver && p.Peer == old.Peer && p.Prefix == old.Prefix)))
            ProtocolEventJournal.Record(t, route.Receiver, "BGP", $"IPv6 route {route.Prefix} via {route.NextHop} withdrawn");
        previous.Sessions = sessions;
        previous.SentByPeer = sentByPeer;
        previous.Received = received;
        var selected = routers.SelectMany(d => Routes(t, d)).Select(r => r.Path).ToHashSet();
        foreach (var path in selected.Except(previous.Selected))
            ProtocolEventJournal.Record(t, path.Receiver, "BGP", $"IPv6 best path {path.Prefix} via {path.NextHop} selected; AS path {path.AsPath}; local preference {path.LocalPreference}" + (path.Med.HasValue ? $"; MED {path.Med}" : "") + $"; weight {path.Weight}");
        foreach (var path in previous.Selected.Except(selected))
            if (!selected.Any(p => p.Receiver == path.Receiver && p.Prefix == path.Prefix))
                ProtocolEventJournal.Record(t, path.Receiver, "BGP", $"IPv6 best path {path.Prefix} via {path.NextHop} removed");
        previous.Selected = selected;
    }

    internal static string DisplayPaths(NetworkTopologyData t, TopologyDevice d, string[] args)
    {
        var features = d.Cli.RoutingFeatures;
        bool exact = args[^1] == "exact-match" && args.Length > 2;
        Func<Path, bool> include;
        string empty = "No matching IPv6 BGP paths.";
        switch (args[0])
        {
            case "neighbors":
                if (!TopologyIpv6StaticForwarding.Unicast(args[1], out var peer) || !features.BgpIpv6.Peers.ContainsKey(peer.ToString()))
                    return "% Unknown IPv6 BGP neighbor.";
                include = p => p.Peer == peer.ToString();
                break;
            case "detail":
                include = _ => true;
                break;
            case "community":
                var tags = new HashSet<string>();
                foreach (string token in args.Skip(1).Take(args.Length - 1 - (exact ? 1 : 0)))
                {
                    if (!TopologyBgpPolicy.Community(token, out var tag)) return "% Invalid standard community.";
                    tags.Add(tag);
                }
                include = p => p.Communities.Length > 0 && (exact ? tags.SetEquals(p.Tags) : tags.IsSubsetOf(p.Tags));
                break;
            case "community-list":
                if (!features.CommunityLists.ContainsKey(args[1])) return "% Unknown standard community list.";
                include = p => TopologyBgpPolicy.CommunityPermits(features, args[1], p.Tags, exact);
                break;
            case "prefix-list":
                include = p => PrefixListPermits(d.Cli, args[1], p.Prefix);
                break;
            case "route-map":
                include = p => MatchMap(d.Cli, args[1], p) != null;
                break;
            default:
                if (!TopologyIpv6StaticForwarding.Prefix(args[0], out var prefix)) return "% Specify an IPv6 prefix.";
                if (args.Length == 2 && args[1] == "longer-prefixes")
                {
                    var parent = IPNetwork.Parse(prefix);
                    include = p =>
                    {
                        var candidate = IPNetwork.Parse(p.Prefix);
                        return candidate.PrefixLength >= parent.PrefixLength && parent.Contains(candidate.BaseAddress);
                    };
                }
                else include = p => p.Prefix == prefix;
                empty = "No BGP paths for " + prefix + ".";
                break;
        }
        var origins = Origins(t, d).Select(p => new Path(d, p, IPAddress.IPv6Any, "", "", false));
        var received = States.GetOrCreateValue(t).Received.Where(p => p.Receiver == d);
        var best = Routes(t, d).Select(r => r.Path).ToHashSet();
        var lines = new List<string>();
        foreach (var group in origins.Concat(received).Where(include).GroupBy(p => p.Prefix).OrderBy(g => g.Key, StringComparer.Ordinal))
        {
            lines.Add("BGP paths for " + group.Key);
            foreach (var path in group.OrderBy(p => p.Peer, StringComparer.Ordinal))
            {
                if (path.Peer.Length == 0) { lines.Add($"  Locally originated ({(best.Any(p => p.Prefix == path.Prefix) ? "alternate" : "best")}), community: none, weight 32768"); continue; }
                string status = best.Contains(path) ? "best" : TopologyIpv6StaticForwarding.ResolveBgpHop(t, d, path.NextHop) == null
                    ? "inaccessible next hop" : "alternate";
                lines.Add($"  From {path.Peer} ({status}), next hop {path.NextHop}, AS path {path.AsPath}, local preference {path.LocalPreference}, MED {path.Med?.ToString() ?? "unset (effective 0)"}, weight {path.Weight}");
                lines.Add("    Community: " + (path.Communities.Length == 0 ? "none" : path.Communities));
                if (path.ClusterList.Length > 0)
                    lines.Add($"    Originator: {path.OriginatorId}, Cluster list: {path.ClusterList}");
            }
        }
        return lines.Count == 0 ? empty : string.Join("\n", lines);
    }

    internal static string AdvertisedRoutes(NetworkTopologyData t, TopologyDevice d, string neighbor)
    {
        if (!TopologyIpv6StaticForwarding.Unicast(neighbor, out var ip) || !d.Cli.RoutingFeatures.BgpIpv6.Peers.ContainsKey(ip.ToString()))
            return "% Unknown IPv6 BGP neighbor.";
        var sent = States.GetOrCreateValue(t).SentByPeer.GetValueOrDefault(new(d, ip.ToString()));
        if (sent == null || sent.Count == 0) return "No IPv6 BGP routes advertised to " + ip + ".";
        return string.Join("\n", new[] { "Network  Next hop  AS path  MED  Communities" }
            .Concat(sent.OrderBy(p => p.Prefix, StringComparer.Ordinal).Select(p =>
                $"{p.Prefix}  {p.NextHop}  {(p.AsPath.Length == 0 ? "local" : p.AsPath)}  {p.Med?.ToString() ?? "unset"}  {(p.Communities.Length == 0 ? "none" : p.Communities)}")));
    }

    internal static string Neighbors(NetworkTopologyData t, TopologyDevice d, string? address)
    {
        var family = d.Cli.RoutingFeatures.BgpIpv6;
        var state = States.GetOrCreateValue(t);
        if (address != null)
        {
            if (!TopologyIpv6StaticForwarding.Unicast(address, out var ip) || !family.Peers.ContainsKey(ip.ToString()))
                return "% Unknown IPv6 BGP neighbor.";
            address = ip.ToString();
        }
        var lines = new List<string>();
        foreach (var peer in family.Peers.Where(p => address == null || p.Key == address).OrderBy(p => p.Key))
        {
            lines.Add($"BGP neighbor is {peer.Key}, remote AS {peer.Value}, {(peer.Value == d.Cli.BgpAs ? "internal" : "external")} link");
            lines.Add("  BGP state = " + (state.Sessions.Contains(new(d, peer.Key)) ? "Established" : "Idle"));
            lines.Add($"  IPv6 unicast: {(family.Active.Contains(peer.Key) ? "activated" : "inactive")}, accepted prefixes {state.Received.Count(p => p.Receiver == d && p.Peer == peer.Key)}");
            if (peer.Value == d.Cli.BgpAs)
                lines.Add("  Route reflector client: " + (family.ReflectorClients.Contains(peer.Key) ? "yes" : "no"));
            lines.Add("  Default origination: " + (family.DefaultOriginate.Contains(peer.Key) ? "enabled" : "disabled"));
            lines.Add("  Send standard community: " + (family.SendCommunity.Contains(peer.Key) ? "enabled" : "disabled"));
            lines.Add($"  Inbound route-map: {family.InboundMaps.GetValueOrDefault(peer.Key, "none")}; outbound route-map: {family.OutboundMaps.GetValueOrDefault(peer.Key, "none")}");
        }
        return lines.Count == 0 ? "No IPv6 BGP neighbors configured." : string.Join("\n", lines);
    }

    internal static string Reflector(NetworkTopologyData t, TopologyDevice d)
    {
        var family = d.Cli.RoutingFeatures.BgpIpv6;
        var state = States.GetOrCreateValue(t);
        bool clientReflection = d.Cli.RoutingFeatures.BgpClientToClientReflection;
        var clients = family.ReflectorClients.Where(p => family.Peers.GetValueOrDefault(p) == d.Cli.BgpAs).Order().ToArray();
        return string.Join("\n", new[] { $"IPv6 unicast route reflection, cluster ID {TopologyBgpReflector.Cluster(d)}",
            $"Client-to-client reflection: {(clientReflection ? "enabled" : "disabled")}", $"Configured clients: {clients.Length}",
            "Client  State  Reflected prefixes sent" }
            .Concat(clients.Select(p =>
            {
                var session = new Session(d, p);
                int reflected = state.SentByPeer.GetValueOrDefault(session)?.Count(route => route.ClusterList.Length > 0) ?? 0;
                string status = !family.Active.Contains(p) ? "Inactive" : state.Sessions.Contains(session) ? "Established" : "Idle";
                return $"{p}  {status}  {reflected}";
            })));
    }

    internal static string AddressFamilies(NetworkTopologyData t, TopologyDevice d)
    {
        if (!d.Cli.BgpEnabled) return "% BGP is not configured";
        var features = d.Cli.RoutingFeatures;
        var established4 = BgpRoutingR82.Peers(d, t).Select(peer => peer.remoteIp).ToHashSet();
        var established6 = Established(t, d).ToHashSet();
        var lines = new List<string> {
            $"BGP unicast address families, local AS {d.Cli.BgpAs}",
            "Family  Neighbor  Remote AS  State  Inbound policy  Outbound policy"
        };
        foreach (var peer in d.Cli.BgpPeers.OrderBy(peer => peer.Key, StringComparer.Ordinal))
        {
            var policy = features.BgpNeighbors.GetValueOrDefault(peer.Key);
            string state = established4.Contains(peer.Key) ? "Established" : "Idle";
            string inbound = Ipv4Policy(policy?.RouteMapIn, policy?.PrefixListIn);
            string outbound = Ipv4Policy(policy?.RouteMapOut, policy?.PrefixListOut);
            lines.Add($"IPv4  {peer.Key}  {peer.Value}  {state}  {inbound}  {outbound}");
        }

        var family = features.BgpIpv6;
        foreach (var peer in family.Peers.OrderBy(peer => peer.Key, StringComparer.Ordinal))
        {
            string state = !family.Enabled || !family.Active.Contains(peer.Key) ? "Inactive" :
                established6.Contains(peer.Key) ? "Established" : "Idle";
            string inbound = family.InboundMaps.TryGetValue(peer.Key, out var mapIn) ? "route-map " + mapIn : "none";
            string outbound = family.OutboundMaps.TryGetValue(peer.Key, out var mapOut) ? "route-map " + mapOut : "none";
            lines.Add($"IPv6  {peer.Key}  {peer.Value}  {state}  {inbound}  {outbound}");
        }

        if (lines.Count == 2) lines.Add("No unicast BGP neighbors configured.");
        return string.Join("\n", lines);
    }

    private static string Ipv4Policy(string? routeMap, string? prefixList)
    {
        var policies = new List<string>();
        if (!string.IsNullOrEmpty(routeMap)) policies.Add("route-map " + routeMap);
        if (!string.IsNullOrEmpty(prefixList)) policies.Add("prefix-list " + prefixList);
        return policies.Count == 0 ? "none" : string.Join(", ", policies);
    }

    internal static string Show(NetworkTopologyData t, TopologyDevice d, bool summary)
    {
        var s = States.GetOrCreateValue(t);
        if (!summary)
        {
            var selected = Routes(t, d).Select(r => r.Path).ToHashSet();
            return string.Join("\n", new[] { "Network  Next hop  AS path / status  Local preference" }
                .Concat(Origins(t,d).Select(p => $"{p}  ::  i  100"))
                .Concat(s.Received.Where(r => r.Receiver == d).Select(r =>
                    $"{r.Prefix}  {r.NextHop}  {r.AsPath} i" +
                    (TopologyIpv6StaticForwarding.ResolveBgpHop(t, d, r.NextHop) == null ? " (inaccessible next hop)" : selected.Contains(r) ? " (best)" : "") + $"  {r.LocalPreference}")));
        }
        return string.Join("\n", new[] { $"IPv6 unicast BGP, local AS {d.Cli.BgpAs}", "Neighbor  AS  State  Prefixes received" }
            .Concat(d.Cli.RoutingFeatures.BgpIpv6.Peers.Select(p =>
                $"{p.Key}  {p.Value}  {(s.Sessions.Contains(new(d,p.Key)) ? "Established" : "Idle")}  {s.Received.Count(r => r.Receiver == d && r.Peer == p.Key)}")));
    }

    internal static void Append(StringBuilder sb, BgpIpv6Family f)
    {
        foreach (var p in f.Peers.OrderBy(p => p.Key)) sb.Append($"\n neighbor {p.Key} remote-as {p.Value}");
        if (!f.Enabled) return;
        sb.Append("\n address-family ipv6 unicast");
        foreach (string p in f.Active.Order()) sb.Append($"\n  neighbor {p} activate");
        foreach (string p in f.SendCommunity.Order()) sb.Append($"\n  neighbor {p} send-community");
        foreach (string p in f.ReflectorClients.Order()) sb.Append($"\n  neighbor {p} route-reflector-client");
        foreach (string p in f.DefaultOriginate.Order()) sb.Append($"\n  neighbor {p} default-originate");
        foreach (string p in f.NextHopSelf.Order()) sb.Append($"\n  neighbor {p} next-hop-self");
        foreach (var p in f.OutboundMaps.OrderBy(p => p.Key)) sb.Append($"\n  neighbor {p.Key} route-map {p.Value} out");
        foreach (var p in f.InboundMaps.OrderBy(p => p.Key)) sb.Append($"\n  neighbor {p.Key} route-map {p.Value} in");
        if (f.IsisImportTag.Length > 0)
            sb.Append($"\n  redistribute isis {f.IsisImportTag} route-map {f.IsisImportMap}");
        if (f.EigrpImportAsn > 0)
            sb.Append($"\n  redistribute eigrp {f.EigrpImportAsn} route-map {f.EigrpImportMap}");
        if (f.Ospfv3ImportProcess > 0)
            sb.Append($"\n  redistribute ospf {f.Ospfv3ImportProcess} route-map {f.Ospfv3ImportMap}");
        if (f.RipngImportProcess.Length > 0)
            sb.Append($"\n  redistribute rip {f.RipngImportProcess} route-map {f.RipngImportMap}");
        if (f.RedistributeStatic)
            sb.Append("\n  redistribute static").Append(f.StaticRouteMap.Length == 0 ? "" : " route-map " + f.StaticRouteMap);
        foreach (string n in f.Networks.Order()) sb.Append($"\n  network {n}");
        sb.Append("\n exit-address-family");
    }
}

public sealed partial class TopologyCliEngine
{
    private static readonly string[][] BgpShowGrammar = BuildBgpShowGrammar().ToArray();

    private static IEnumerable<string[]> BuildBgpShowGrammar()
    {
        yield return new[] { "show", "bgp", "address-families" };
        foreach (string family in new[] { "show bgp", "show bgp ipv4", "show bgp ipv4 unicast" })
            foreach (string suffix in new[] { "", "summary", "neighbors", "<prefix>" })
                yield return (family + " " + suffix).TrimEnd().Split(' ');
        foreach (string family in new[] { "show bgp ipv6", "show bgp ipv6 unicast" })
        {
            foreach (string suffix in new[] { "", "summary", "<ipv6-prefix>", "<ipv6-prefix> longer-prefixes", "detail", "cluster-ids", "neighbors", "neighbors <ipv6-address>", "neighbors <ipv6-address> routes", "neighbors <ipv6-address> advertised-routes",
                "community", "community-list <name>", "community-list <name> exact-match", "prefix-list <name>", "route-map <name>" })
                yield return (family + " " + suffix).TrimEnd().Split(' ');
            for (int count = 1; count <= 8; count++)
            {
                var rule = (family + " community").Split(' ').Concat(Enumerable.Repeat("<community>", count)).ToArray();
                yield return rule;
                yield return rule.Append("exact-match").ToArray();
            }
        }
    }

    private static string BgpHelpLine(string option)
    {
        string description = option switch {
            "ipv4" => "IPv4 address family", "ipv6" => "IPv6 address family", "unicast" => "Unicast address family",
            "address-families" => "Display IPv4 and IPv6 unicast sessions and policy bindings",
            "summary" => "Summarize BGP neighbor status", "detail" => "Display path details for all prefixes",
            "advertised-routes" => "Display paths sent to this neighbor after export policy",
            "cluster-ids" => "Display IPv6 route reflection status and clients",
            "longer-prefixes" => "Include the specified prefix and its more-specific routes",
            "routes" => "Display accepted paths from this neighbor",
            "neighbors" => "Display BGP neighbor information", "<ipv6-address>" => "IPv6 address of a configured peer",
            "<prefix>" => "IPv4 network and prefix length", "<ipv6-prefix>" => "IPv6 network and prefix length",
            "community" => "Display paths carrying standard communities", "community-list" => "Display paths permitted by a community list",
            "prefix-list" => "Display paths permitted by a prefix list", "route-map" => "Display paths permitted by a route-map",
            "<community>" => "Standard community value or well-known name", "exact-match" => "Match the complete community set",
            "<name>" => "Configured policy name", "<cr>" => "Run the command", "vrf" => "Select a routing instance", _ => ""
        };
        return $"  {option,-17}{description}".TrimEnd();
    }

    private const int BgpIpv6Mode = 38;
    private bool TryBgpIpv6(string[] tokens, out string result)
    {
        result = "";
        var w = tokens.AsSpan();
        if (w.Length > 0 && w[0] == "do") w = w[1..];
        if (w.Length >= 2 && w[0] == "show" && w[1] == "bgp")
        {
            var args = w[2..];
            if (args.Length == 1 && args[0] == "address-families")
            {
                result = _topology == null ? "% Topology unavailable" : TopologyBgpIpv6.AddressFamilies(_topology, _device);
                return true;
            }
            bool ipv6 = args.Length > 0 && args[0] == "ipv6";
            if (ipv6 || (args.Length > 0 && args[0] == "ipv4")) args = args[1..];
            if (args.Length > 0 && args[0] == "unicast") args = args[1..];
            if (!ipv6 && args.Length > 0 && args[0] == "vrf") return false;
            if (_topology == null) result = "% Topology unavailable";
            else if (ipv6 && (args.Length == 0 || args[0] == "summary"))
                result = TopologyBgpIpv6.Show(_topology, _device, args.Length != 0);
            else if (ipv6 && args.Length == 1 && args[0] == "cluster-ids")
                result = TopologyBgpIpv6.Reflector(_topology, _device);
            else if (ipv6 && args.Length == 3 && args[0] == "neighbors" && args[2] == "advertised-routes")
                result = TopologyBgpIpv6.AdvertisedRoutes(_topology, _device, args[1]);
            else if (ipv6 && args[0] == "neighbors" && args.Length <= 2)
                result = TopologyBgpIpv6.Neighbors(_topology, _device, args.Length == 1 ? null : args[1]);
            else if (ipv6) result = TopologyBgpIpv6.DisplayPaths(_topology, _device, args.ToArray());
            else if (args.Length == 0) result = BgpRoutingR82.Table(_device, _topology);
            else if (args[0] == "summary") result = BgpRoutingR82.Summary(_device, _topology);
            else if (args[0] == "neighbors") result = ShowBgpNeighborDiagnostics();
            else result = TopologyBgpPolicy.Detail(_device, _topology, args[0]);
            return true;
        }
        bool no = w.Length > 0 && w[0] == "no";
        if (no) w = w[1..];
        var f = _state.RoutingFeatures.BgpIpv6;
        if (_mode == 9 && w.SequenceEqual(new[] {"address-family","ipv6","unicast"}))
        {
            f.Enabled = !no;
            if (no) { f.Active.Clear(); f.InboundMaps.Clear(); f.OutboundMaps.Clear(); f.Networks.Clear(); f.RedistributeStatic = false; f.StaticRouteMap = ""; f.IsisImportTag = f.IsisImportMap = ""; f.EigrpImportAsn = 0; f.EigrpImportMap = ""; f.Ospfv3ImportProcess = 0; f.Ospfv3ImportMap = ""; f.RipngImportProcess = f.RipngImportMap = ""; f.NextHopSelf.Clear(); f.SendCommunity.Clear(); f.DefaultOriginate.Clear(); f.ReflectorClients.Clear(); }
            else _mode = BgpIpv6Mode;
        }
        else if (_mode == BgpIpv6Mode && w.Length == 1 && w[0] is "exit" or "exit-address-family")
            _mode = 9;
        else if (_mode == BgpIpv6Mode && w is ["redistribute", "rip", ..])
        {
            if (no ? w.Length != 3 : w.Length != 5 || w[3] != "route-map")
                result = "% Specify a RIPng process name and route-map.";
            else if (!no || f.RipngImportProcess.Equals(w[2], StringComparison.OrdinalIgnoreCase))
            {
                f.RipngImportProcess = no ? "" : w[2];
                f.RipngImportMap = no ? "" : w[4];
            }
        }
        else if (_mode == BgpIpv6Mode && w is ["redistribute", "ospf", ..])
        {
            if ((no ? w.Length != 3 : w.Length != 5 || w[3] != "route-map") ||
                !int.TryParse(w[2], out int process) || process is < 1 or > 65535)
                result = "% Specify an OSPFv3 process number and route-map.";
            else if (!no || f.Ospfv3ImportProcess == process)
            {
                f.Ospfv3ImportProcess = no ? 0 : process;
                f.Ospfv3ImportMap = no ? "" : w[4];
            }
        }
        else if (_mode == BgpIpv6Mode && w is ["redistribute", "eigrp", ..])
        {
            if ((no ? w.Length != 3 : w.Length != 5 || w[3] != "route-map") ||
                !int.TryParse(w[2], out int asn) || asn is < 1 or > 65535)
                result = "% Specify an IPv6 EIGRP AS number and route-map.";
            else if (!no || f.EigrpImportAsn == asn)
            {
                f.EigrpImportAsn = no ? 0 : asn;
                f.EigrpImportMap = no ? "" : w[4];
            }
        }
        else if (_mode == BgpIpv6Mode && w is ["redistribute", "isis", ..])
        {
            if (no ? w.Length != 3 : w.Length != 5 || w[3] != "route-map")
                result = "% Specify an IS-IS process tag and route-map.";
            else if (!no || f.IsisImportTag.Equals(w[2], StringComparison.OrdinalIgnoreCase))
            {
                f.IsisImportTag = no ? "" : w[2];
                f.IsisImportMap = no ? "" : w[4];
            }
        }
        else if (_mode == BgpIpv6Mode && w is ["redistribute", "static", ..])
        {
            f.RedistributeStatic = !no;
            f.StaticRouteMap = !no && w.Length == 4 ? w[3] : "";
        }
        else if (_mode == BgpIpv6Mode && w.Length == 2 && w[0] == "network")
        {
            if (!TopologyIpv6StaticForwarding.Prefix(w[1], out var p)) result = "% Invalid IPv6 prefix.";
            else if (no) f.Networks.Remove(p); else f.Networks.Add(p);
        }
        else if ((_mode == 9 || _mode == BgpIpv6Mode) && w.Length >= 2 && w[0] == "neighbor" &&
                 (_mode == BgpIpv6Mode || w[1].Contains(':')))
        {
            if (!TopologyIpv6StaticForwarding.Unicast(w[1], out var ip) || ip.IsIPv6LinkLocal)
            { result = "% Specify a global IPv6 unicast neighbor."; return true; }
            string address = ip.ToString();
            if (_mode == 9 && no && w.Length == 2) { f.Peers.Remove(address); f.InboundMaps.Remove(address); f.OutboundMaps.Remove(address); f.Active.Remove(address); f.NextHopSelf.Remove(address); f.SendCommunity.Remove(address); f.DefaultOriginate.Remove(address); f.ReflectorClients.Remove(address); }
            else if (_mode == 9 && w.Length == 4 && w[2] == "remote-as" && int.TryParse(w[3], out int asn) && asn > 0)
            {
                f.Peers[address] = asn;
                if (asn != _state.BgpAs) f.ReflectorClients.Remove(address);
            }
            else if (_mode == BgpIpv6Mode && w.Length == 3 && w[2] == "route-reflector-client")
            {
                if (no) f.ReflectorClients.Remove(address);
                else if (f.Peers.TryGetValue(address, out var remoteAs) && remoteAs == _state.BgpAs)
                    f.ReflectorClients.Add(address);
                else result = "% Configure an internal IPv6 BGP neighbor before marking it as a client.";
            }
            else if (_mode == BgpIpv6Mode && w.Length == 3 && w[2] == "activate" && f.Peers.ContainsKey(address))
            { if (no) f.Active.Remove(address); else f.Active.Add(address); }
            else if (_mode == BgpIpv6Mode && w.Length == 3 && w[2] == "default-originate" && f.Peers.ContainsKey(address))
            { if (no) f.DefaultOriginate.Remove(address); else f.DefaultOriginate.Add(address); }
            else if (_mode == BgpIpv6Mode && w.Length == 3 && w[2] == "next-hop-self" && f.Peers.ContainsKey(address))
            { if (no) f.NextHopSelf.Remove(address); else f.NextHopSelf.Add(address); }
            else if (_mode == BgpIpv6Mode && (w.Length == 3 || (w.Length == 4 && w[3] == "standard"))
                     && w[2] == "send-community" && f.Peers.ContainsKey(address))
            { if (no) f.SendCommunity.Remove(address); else f.SendCommunity.Add(address); }
            else if (_mode == BgpIpv6Mode && w.Length == 5 && w[2] == "route-map" && (w[4] == "in" || w[4] == "out") && f.Peers.ContainsKey(address))
            {
                var bindings = w[4] == "in" ? f.InboundMaps : f.OutboundMaps;
                if (!no) bindings[address] = w[3];
                else if (string.Equals(bindings.GetValueOrDefault(address), w[3], StringComparison.OrdinalIgnoreCase))
                    bindings.Remove(address);
            }
            else result = "% Configure a valid IPv6 remote-as before activating this neighbor.";
        }
        else return false;
        if (result.Length == 0) ConfigurationChanged?.Invoke();
        return true;
    }
}
