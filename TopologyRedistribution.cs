using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;

namespace CertExamStudio_V2._0;

public sealed class TopologyOspfExportPolicy
{
    // 1 = internal (intra/inter-area), 2 = external type 1, 4 = external type 2.
    public int RouteTypes { get; set; } = 1;
    public bool ExplicitMatch { get; set; }
    public string RouteMap { get; set; } = "";
    public TopologyOspfExportPolicy Clone() => new() { RouteTypes = RouteTypes, ExplicitMatch = ExplicitMatch, RouteMap = RouteMap };
}

internal static class TopologyRedistribution
{
    internal sealed record Decision(bool Permit, uint? Tag = null, int? Metric = null, int? MetricType = null, TopologyRouteMapEntry? Clause = null);
    internal static Decision Evaluate(TopologyCliState state, string policy, uint network, int length, uint tag = 0, IReadOnlyCollection<string>? communities = null)
    {
        if (string.IsNullOrWhiteSpace(policy)) return new(true);
        foreach (var clause in state.RouteMaps.Where(e => e.Name.Equals(policy, StringComparison.OrdinalIgnoreCase)).OrderBy(e => e.Sequence))
        {
            if(clause.MatchIpv6PrefixList.Length>0||(clause.MatchPacketAcl.Length>0||HasForwardingAction(clause)))continue;
            if(clause.MatchCommunityList!=""&&!TopologyBgpPolicy.CommunityPermits(state.RoutingFeatures,clause.MatchCommunityList,communities,clause.CommunityExact))continue;
            if (clause.MatchTags.Count > 0 && !clause.MatchTags.Contains(tag)) continue;
            if (!string.IsNullOrWhiteSpace(clause.MatchPrefixList))
            {
                bool match = false;
                foreach (var entry in state.PrefixLists.Where(e => e.Name.Equals(clause.MatchPrefixList, StringComparison.OrdinalIgnoreCase)).OrderBy(e => e.Sequence))
                {
                    if (!TopologyStaticRouting.ParseIp(entry.Network, out uint address)) continue;
                    uint mask = entry.Length == 0 ? 0 : uint.MaxValue << (32 - entry.Length);
                    if ((network & mask) != (address & mask)) continue;
                    if (entry.Ge.HasValue || entry.Le.HasValue)
                    { if (length < (entry.Ge ?? entry.Length) || length > (entry.Le ?? 32)) continue; }
                    else if (length != entry.Length) continue;
                    match = entry.Permit; break;
                }
                if (!match) continue;
            }
            return new(clause.Permit, clause.SetTag, clause.SetMetric, clause.SetMetricType,clause);
        }
        return new(false); // Missing policies and unmatched routes fail closed.
    }
    internal static Decision EvaluateIsisIpv6(TopologyCliState state,string policy,IsisIpv6Prefix prefix)
    {
        if(policy.Length==0)return new(true);
        foreach(var clause in state.RouteMaps.Where(e=>e.Name.Equals(policy,StringComparison.OrdinalIgnoreCase)).OrderBy(e=>e.Sequence))
        {
            if(clause.MatchTags.Count>0||clause.MatchCommunityList.Length>0||clause.SetTag!=null||
                clause.SetMetricType!=null||clause.SetEigrpMetric!=null||clause.SetLocalPreference!=null||
                clause.SetWeight!=null||clause.PrependAs.Count>0||clause.SetCommunities!=null)
                return new(false);
            if(clause.MatchPrefixList.Length>0||(clause.MatchPacketAcl.Length>0||HasForwardingAction(clause)))continue;
            if(clause.MatchIpv6PrefixList.Length>0)
            {
                var entry=state.PrefixLists.Where(e=>e.Name.Equals(clause.MatchIpv6PrefixList,StringComparison.OrdinalIgnoreCase))
                    .OrderBy(e=>e.Sequence).FirstOrDefault(e=>MatchesIpv6Prefix(e,prefix));
                if(entry?.Permit!=true)continue;
            }
            return new(clause.Permit&&clause.SetMetric is not (<1 or >16777214),Metric:clause.SetMetric);
        }
        return new(false);
    }

    internal static Decision EvaluateOspfv3(TopologyCliState state, string policy, IsisIpv6Prefix prefix)
    {
        if (policy.Length == 0) return new(true);
        foreach (var clause in state.RouteMaps.Where(e => e.Name.Equals(policy, StringComparison.OrdinalIgnoreCase))
                     .OrderBy(e => e.Sequence))
        {
            if (clause.MatchPrefixList.Length > 0 || clause.MatchPacketAcl.Length > 0 ||
                clause.MatchCommunityList.Length > 0 || clause.MatchTags.Count > 0 || HasForwardingAction(clause))
                continue;
            if (clause.MatchIpv6PrefixList.Length > 0 &&
                state.PrefixLists.Where(e => e.Name.Equals(clause.MatchIpv6PrefixList, StringComparison.OrdinalIgnoreCase))
                    .OrderBy(e => e.Sequence).FirstOrDefault(e => MatchesIpv6Prefix(e, prefix))?.Permit != true)
                continue;
            return new(clause.Permit, clause.SetTag, clause.SetMetric, clause.SetMetricType);
        }
        return new(false);
    }

    internal static bool MatchesIpv6Prefix(TopologyPrefixListEntry entry,IsisIpv6Prefix prefix)
    {
        if(!entry.Network.Contains(':')||entry.Length is <0 or >128||
            !System.Net.IPAddress.TryParse(entry.Network,out var network))return false;
        int minimum=entry.Ge??entry.Length;
        int maximum=entry.Le??(entry.Ge.HasValue?128:entry.Length);
        return prefix.Length>=minimum&&prefix.Length<=maximum&&
            IsisLeafCodec.Ipv6Network(prefix.Network.GetAddressBytes(),entry.Length).Equals(network);
    }

    internal static bool PrefixPermits(TopologyCliState state, string name, uint network, int length)
    {
        if (name.Length == 0) return true;
        foreach (var e in state.PrefixLists.Where(e => e.Name.Equals(name, StringComparison.OrdinalIgnoreCase)).OrderBy(e => e.Sequence))
        {
            if (!TopologyStaticRouting.ParseIp(e.Network, out uint address)) continue;
            uint mask = e.Length == 0 ? 0 : uint.MaxValue << (32 - e.Length);
            if ((network & mask) != (address & mask)) continue;
            if (e.Ge.HasValue || e.Le.HasValue)
            { if (length < (e.Ge ?? e.Length) || length > (e.Le ?? 32)) continue; }
            else if (length != e.Length) continue;
            return e.Permit;
        }
        return false;
    }
    private static bool HasForwardingAction(TopologyRouteMapEntry map) =>
        map.MatchIpv6PacketAcl.Length > 0 || map.PolicyIpv6NextHop.Length > 0 ||
        map.PolicyDefaultNextHop.Length > 0 || map.PolicyRecursiveNextHop.Length > 0 ||
        map.PolicyInterfaces.Count > 0 || map.PolicyDefaultInterfaces.Count > 0;

    internal static string RouteMapText(TopologyRouteMapEntry map)
    {
        var s = new StringBuilder($"route-map {map.Name} {(map.Permit ? "permit" : "deny")} {map.Sequence}");
        if (map.MatchIpv6PacketAcl.Length > 0) s.Append("\n match ipv6 address ").Append(map.MatchIpv6PacketAcl);
        if (map.PolicyIpv6NextHop.Length > 0) s.Append("\n set ipv6 next-hop ").Append(map.PolicyIpv6NextHop);
        if (map.MatchPacketAcl.Length > 0) s.Append("\n match ip address ").Append(map.MatchPacketAcl);
        if (map.PolicyDefaultNextHop.Length > 0)
            s.Append("\n set ip default next-hop ").Append(map.PolicyDefaultNextHop);
        if (map.PolicyNextHopTrack == 0 && map.PolicyNextHop.Length > 0)
            s.Append("\n set ip next-hop ").Append(map.PolicyNextHop);
        foreach (var entry in map.OrderedTrackedNextHops())
            s.Append("\n set ip next-hop verify-availability ").Append(entry.Value.Address)
                .Append(' ').Append(entry.Key).Append(" track ").Append(entry.Value.Track);
        if (map.PolicyRecursiveNextHop.Length > 0)
            s.Append("\n set ip next-hop recursive ").Append(map.PolicyRecursiveNextHop);
        if (map.PolicyInterfaces.Count > 0)
            s.Append("\n set interface ").AppendJoin(' ', map.PolicyInterfaces);
        if (map.PolicyDefaultInterfaces.Count > 0)
            s.Append("\n set default interface ").AppendJoin(' ', map.PolicyDefaultInterfaces);
        if (map.MatchPrefixList.Length > 0) s.Append("\n match ip address prefix-list ").Append(map.MatchPrefixList);
        if (map.MatchIpv6PrefixList.Length > 0) s.Append("\n match ipv6 address prefix-list ").Append(map.MatchIpv6PrefixList);
        if (map.MatchTags.Count > 0) s.Append("\n match tag ").Append(string.Join(" ", map.MatchTags));
        if (map.SetTag.HasValue) s.Append("\n set tag ").Append(map.SetTag.Value);
        if(map.SetEigrpMetric!=null)s.Append("\n set metric ").Append(string.Join(" ",map.SetEigrpMetric));
        if (map.SetMetric.HasValue) s.Append("\n set metric ").Append(map.SetMetric.Value);
        if (map.SetMetricType.HasValue) s.Append("\n set metric-type type-").Append(map.SetMetricType.Value);
        TopologyBgpPolicy.AppendMap(s,map);
        return s.ToString();
    }
    internal static string OspfExportText(TopologyOspfExportPolicy p)
    {
        var s = new StringBuilder();
        if (p.ExplicitMatch)
        {
            s.Append(" match");
            if ((p.RouteTypes & 1) != 0) s.Append(" internal");
            if ((p.RouteTypes & 2) != 0) s.Append(" external 1");
            if ((p.RouteTypes & 4) != 0) s.Append(" external 2");
        }
        if (p.RouteMap.Length > 0) s.Append(" route-map ").Append(p.RouteMap);
        return s.ToString();
    }
    internal static bool ConnectedOrStaticWins(TopologyDevice d, NetworkTopologyData t, uint network, uint mask, int distance)
    {
        var connected = d.Cli.Running.Where(p => p.Value.AdminUp &&
            (p.Key.StartsWith("Loopback", StringComparison.OrdinalIgnoreCase) || TopologyLinkRuntime.IsOperational(t, d, p.Key)))
            .Select(p => (p.Key, p.Value.Address, p.Value.Mask)).ToArray();
        if (connected.Any(p => TopologyStaticRouting.ParseIp(p.Address, out uint ip) && TopologyStaticRouting.ParseMask(p.Mask, out uint m) &&
            ((m == mask && (ip & m) == network) || (mask == uint.MaxValue && ip == network)))) return true;
        foreach (var route in d.Cli.StaticRoutes.Where(r => r.Vrf.Length == 0 && r.Distance < distance && TopologyIpSla.Active(d,t,r.TrackId)))
        {
            if (!TopologyStaticRouting.ParseIp(route.Network, out uint ip) || !TopologyStaticRouting.ParseMask(route.Mask, out uint m) || m != mask || (ip & m) != network) continue;
            if (route.ExitInterface.Equals("Null0",StringComparison.OrdinalIgnoreCase)&&route.NextHop.Length==0) return true;
            if (route.ExitInterface.Length > 0 && !connected.Any(p => p.Key == route.ExitInterface)) continue;
            if (route.NextHop.Length == 0) { if (route.ExitInterface.Length > 0) return true; continue; }
            if (TopologyStaticRouting.ParseIp(route.NextHop, out uint hop) && connected.Any(p =>
                (route.ExitInterface.Length == 0 || p.Key == route.ExitInterface) && TopologyStaticRouting.ParseIp(p.Address, out uint local) &&
                TopologyStaticRouting.ParseMask(p.Mask, out uint subnet) && (local & subnet) == (hop & subnet))) return true;
        }
        return false;
    }
}


