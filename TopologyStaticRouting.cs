// CERTEXAM_PBQ_GRADING_PHASE2
// CERTEXAM_R64_OSPF_INTERAREA
// CERTEXAM_R58_EIGRP_ROUTES
// CERTEXAM_R47_OSPF_ECMP_OPEN_ALL
// CERTEXAM_R44_OSPF_COST_SPF
// CERTEXAM_R39_LOCAL_ROUTE_FORWARDING
// CERTEXAM_R34_OSPF_FOUNDATION
// CERTEXAM_R33_MODE_RIP_PRECEDENCE
// PHASE3C_R32_EXIT_INTERFACE_STATIC
// PHASE3C_R31_RIP_IPMAP
// PHASE3B_R26_LOOPBACK_CANVAS_TEXT
// PHASE3B_R25_TRACEROUTE
using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Text;

namespace CertExamStudio_V2._0
{
    public sealed class TopologyStaticRoute
    {
        public string Vrf { get; set; } = "";
        public string Network { get; set; } = "";
        public string Mask { get; set; } = "";
        public string NextHop { get; set; } = "";
        public string NextHopVrf { get; set; } = "";
        public string ExitInterface { get; set; } = "";
        public int Distance { get; set; } = 1;
        public int TrackId {get;set;}
        public bool Bfd {get;set;}
    }

    // Educational IPv4 forwarding model. No real packets or real sockets; ACLs evaluate modeled IPv4 flows.
    internal static class TopologyStaticRouting
    {
        private sealed class PingSequence { internal long Next; }
        private static readonly System.Runtime.CompilerServices.ConditionalWeakTable<NetworkTopologyData, PingSequence> PingProbes = new();
        internal static bool ParseIp(string value, out uint result)
        {
            result = 0;
            var parts = value.Split('.');
            if (parts.Length != 4) return false;
            foreach (var part in parts)
            {
                if (part.Length == 0 || part.Length > 3 || (part.Length > 1 && part[0] == '0') ||
                    part.Any(c => c < '0' || c > '9') || !byte.TryParse(part, out var octet)) return false;
                result = (result << 8) | octet;
            }
            return true;
        }
        internal static string Format(uint ip) => $"{ip >> 24}.{(ip >> 16) & 255}.{(ip >> 8) & 255}.{ip & 255}";
        internal static bool ParseMask(string text, out uint mask)
        {
            if (!ParseIp(text, out mask)) return false;
            uint inverse = ~mask;
            return (inverse & (inverse + 1)) == 0;
        }
        private static int Length(uint mask) { int n = 0; while ((mask & 0x80000000u) != 0) { n++; mask <<= 1; } return n; }
        private static bool Router(TopologyDevice d) => d.Kind == "Router" || d.Kind == "Layer3Switch" || d.Kind == "Firewall" || d.Kind == "Cloud";
        internal static bool Up(TopologyDevice d, string port, NetworkTopologyData topology)
        {
            var state = d.Cli;
            if (state == null || state.IsBooting || !state.Running.TryGetValue(port, out var cfg) || !cfg.AdminUp) return false;
            if(d.Kind=="Firewall" && (!state.Asa.Interfaces.TryGetValue(port,out var asa)||asa.Name.Length==0))return false;
            if (port.StartsWith("Loopback", StringComparison.OrdinalIgnoreCase)) return true;
            if ((d.Kind == "Switch" || d.Kind == "Layer3Switch") && port.StartsWith("Vlan", StringComparison.OrdinalIgnoreCase) &&
                int.TryParse(port[4..], out int vlan))
                return TopologyVlans.SviUp(topology,d,port);
            return TopologyLinkRuntime.IsOperational(topology, d, port);
        }
        internal sealed class RouteEntry
        {
            internal uint Network, Mask, NextHop;
            internal string Port = "";
            internal string NextHopVrf = "";
            internal int Distance;
            internal int Metric;
            internal bool Wire;
            internal char Code; // X = EIGRP external (D EX)
            internal string IsisLevel = "";
        }
        // For the same prefix and AD, OSPF compares path type before cost:
        // intra-area, inter-area, external type 1, then external type 2.
        private static int OspfPathPreference(char code) => code switch
        {
            'I' => 1,
            'E' or 'N' => 2,
            'F' or 'M' => 3,
            _ => 0
        };
        internal static List<RouteEntry> Routes(TopologyDevice device, NetworkTopologyData topology,string vrf="")
        {
            TopologyIpSla.Tick(topology);
            var entries = ConnectedRoutes(device, topology, vrf);
            if (device.Cli == null) return entries;
            if(vrf.Length>0)
            {
                entries.AddRange(TopologyIsisRouting.Learned(device,topology,vrf).Select(isis=>new RouteEntry
                {Network=isis.Network,Mask=isis.Mask,NextHop=isis.NextHop,Port=isis.Port,Distance=115,Metric=isis.Metric,Code='i',IsisLevel=isis.Level}));
                entries.AddRange(TopologyOspfVrf.Learned(device, topology, vrf).Select(ospf => new RouteEntry
                { Network = ospf.Network, Mask = ospf.Mask, NextHop = ospf.NextHop, Port = ospf.Port,
                  Distance = 110, Metric = ospf.Cost, Code = 'O' }));
                entries.AddRange(TopologyEigrpVrf.Learned(device, topology, vrf).Select(eigrp => new RouteEntry
                { Network = eigrp.Network, Mask = eigrp.Mask, NextHop = eigrp.NextHop, Port = eigrp.Port,
                  Distance = 90, Metric = (int)eigrp.Metric, Code = 'D' }));
                entries.AddRange(TopologyRipRouting.VrfLearned(device, topology, vrf).Select(rip => new RouteEntry
                { Network = rip.Network, Mask = rip.Mask, NextHop = rip.NextHop, Port = rip.Port,
                  Distance = 120, Metric = rip.Distance, Code = 'R' }));
                entries.AddRange(TopologyBgpVrf.Learned(device, topology, vrf));
                AddStaticRoutes(device, topology, vrf, entries);
                return SelectRoutes(entries,device);
            }
            foreach(var leased in device.Cli.HostDhcpLeases)
                if(device.Cli.Running.GetValueOrDefault(leased.Key)?.DhcpEnabled==true&&!leased.Value.Released&&(!leased.Value.ExpiresUtc.HasValue||leased.Value.ExpiresUtc>DateTime.UtcNow)&&ParseIp(leased.Value.Gateway,out uint leaseGateway)&&entries.Any(e=>e.Code=='C'&&e.Port==leased.Key&&(leaseGateway&e.Mask)==e.Network))
                    entries.Add(new RouteEntry{Network=0,Mask=0,NextHop=leaseGateway,Port=leased.Key,Distance=254,Code='S'});
            if (!Router(device))
            {
                if (ParseIp(device.Cli.DefaultGateway, out uint gateway))
                {
                    var connected = entries.Where(e => e.Code == 'C' && (gateway & e.Mask) == e.Network)
                        .OrderByDescending(e => Length(e.Mask)).FirstOrDefault();
                    if (connected != null) entries.Add(new RouteEntry { Network = 0, Mask = 0, NextHop = gateway,
                        Port = connected.Port, Distance = 1, Code = 'S' });
                }
                return entries;
            }
            if(device.Kind!="Cloud")
            {
            foreach (var eigrp in TopologyEigrpRouting.Learned(device, topology))
                entries.Add(new RouteEntry {Network=eigrp.Network,Mask=eigrp.Mask,
                    NextHop=eigrp.NextHop,Port=eigrp.Port,Distance=90,
                    Metric=(int)eigrp.Metric,Code='D'});
            var ripRoutes = TopologyRipRouting.Learned(device,topology);
            foreach(var isis in TopologyIsisRouting.Learned(device,topology))
            {
                // Keep forwarding toward the RIP source while this border can
                // export it. A copy from another border can point back at us.
                if (isis.External && ripRoutes.Any(r => r.Network == isis.Network && r.Mask == isis.Mask &&
                    TopologyIsisRouting.ExportsRipRoute(device,r,isis.Level)))
                    continue;
                entries.Add(new RouteEntry {Network=isis.Network,Mask=isis.Mask,NextHop=isis.NextHop,
                    Port=isis.Port,Distance=115,Metric=isis.Metric,Code='i',IsisLevel=isis.Level});
            }
            foreach(var imported in TopologyIgpRedistribution.Eigrp(device,topology))
                entries.Add(new RouteEntry {Network=imported.Network,Mask=imported.Mask,NextHop=imported.NextHop,Port=imported.Port,Distance=170,Metric=imported.Metric,Code='X'});
            foreach (var ext in TopologyEigrpExternalR84f.Learned(device,topology))
                entries.Add(new RouteEntry {Network=ext.Network,Mask=ext.Mask,
                    NextHop=ext.NextHop,Port=ext.Port,Distance=170,Metric=ext.Metric,Code='X'});
            foreach (var ia in TopologyOspfInterArea.Learned(device,topology).Concat(TopologyOspfAreaPolicy.StubDefaults(device,topology)))
                entries.Add(new RouteEntry {Network=ia.Network,Mask=ia.Mask,
                    NextHop=ia.NextHop,Port=ia.Port,Distance=110,Metric=ia.Cost,Code='I'});
            HashSet<(uint Network,uint Mask)>? nativeIsis = null;
            foreach(var ext in TopologyOspfRouting.External(device,topology))
            {
                // A boundary must forward an IS-IS prefix toward its native
                // source while that source is reachable. A copy from another
                // boundary would otherwise win on OSPF administrative distance.
                if(device.Cli.RoutingFeatures.OspfIsisImport is {} import &&
                    ext.RedistributionPath.Contains(TopologyIgpRedistribution.IsisOrigin))
                {
                    nativeIsis ??= TopologyIsisRouting.NativeRedistributionSources(device,topology,import.IsisTag)
                        .Select(route=>(route.Network,route.Mask)).ToHashSet();
                    if(nativeIsis.Contains((ext.Network,ext.Mask)))continue;
                }
                entries.Add(new RouteEntry {Network=ext.Network,Mask=ext.Mask,
                    NextHop=ext.NextHop,Port=ext.Port,Distance=110,Metric=ext.Metric,
                    Code=ext.LsaType==7?(ext.Type==1?'N':'M'):(ext.Type==1?'E':'F')});
            }
            foreach (var o in TopologyOspfRouting.Learned(device, topology))
                entries.Add(new RouteEntry { Network=o.Network,Mask=o.Mask,
                    NextHop=o.NextHop,Port=o.Port,Distance=110,Metric=o.Cost,Code='O' });
            foreach(var wire in TopologyOspfWire.WireRoutes(topology,device))
                if(!entries.Any(e=>e.Code=='O'&&e.Network==wire.Network&&e.Mask==wire.Mask&&e.NextHop==wire.NextHop&&e.Port==wire.Port&&e.Distance==wire.Distance&&e.Metric==wire.Metric))entries.Add(wire);
            entries.AddRange(TopologyEigrpWire.WireRoutes(topology,device));
            entries.AddRange(TopologyIsisWire.WireRoutes(topology,device));
            entries.AddRange(TopologyRoutingSummaries.Local(device,topology,entries));
            // R82c: eligible directly-peered eBGP best paths participate in the
            // common RIB. Resolve each BGP next hop on an operational connected
            // interface; an unresolved next hop must not create a usable route.
            if (device.Cli.BgpEnabled)
                foreach (var bgp in BgpRoutingR82.Installed(device, topology).Where(r => !r.Local || r.Aggregate))
                {
                    var parts = bgp.Prefix.Split('/');
                    if (parts.Length != 2 || !ParseIp(parts[0], out uint bgpNetwork) ||
                        !int.TryParse(parts[1], out int prefixLength) || prefixLength < 0 || prefixLength > 32 ||
                        !ParseIp(bgp.NextHop, out uint bgpHop)) continue;
                    uint bgpMask = prefixLength == 0 ? 0 : 0xffffffffu << (32 - prefixLength);
                    if(bgp.Aggregate){entries.Add(new RouteEntry {Network=bgpNetwork&bgpMask,Mask=bgpMask,Port="Null0",Distance=200,Metric=0,Code='B'});continue;}
                    var resolved=TopologyBgpUnderlay.Resolve(device,topology,bgpHop);
                    if(resolved==null)continue;
                    entries.Add(new RouteEntry {Network = bgpNetwork & bgpMask, Mask = bgpMask,
                        NextHop = resolved.NextHop==0?bgpHop:resolved.NextHop, Port = resolved.Port, Distance = bgp.Ibgp?200:20, Metric = bgp.Metric, Code = 'B'});
                }
            foreach (var rip in ripRoutes)
                entries.Add(new RouteEntry { Network=rip.Network, Mask=rip.Mask,
                    NextHop=rip.NextHop, Port=rip.Port, Distance=120, Metric=rip.Distance, Code='R' });
            }
            AddStaticRoutes(device, topology, vrf, entries);
            entries.RemoveAll(entry=>device.Cli.Running.TryGetValue(entry.Port,out var port)&&port.Vrf.Length>0);
            return SelectRoutes(entries,device);
        }

        internal static IEnumerable<RouteEntry> NativeStaticRoutes(TopologyDevice device, NetworkTopologyData topology)
        {
            var entries = ConnectedRoutes(device, topology, "");
            AddStaticRoutes(device, topology, "", entries);
            return SelectRoutes(entries, device).Where(route => route.Code == 'S');
        }

        private static List<RouteEntry> ConnectedRoutes(TopologyDevice device, NetworkTopologyData topology, string vrf)
        {
            var entries = new List<RouteEntry>();
            if (device.Cli == null) return entries;
            foreach (var x in device.Cli.Running)
            {
                if (!x.Value.Vrf.Equals(vrf,StringComparison.OrdinalIgnoreCase)||!Up(device, x.Key, topology) || !ParseIp(x.Value.Address, out uint ip) ||
                    !ParseMask(x.Value.Mask, out uint mask)) continue;
                entries.Add(new RouteEntry { Network = ip & mask, Mask = mask, Port = x.Key, Code = 'C' });
                entries.Add(new RouteEntry { Network = ip, Mask = 0xffffffff, Port = x.Key, Code = 'L' });
            }
            return entries;
        }

        private static void AddStaticRoutes(TopologyDevice device, NetworkTopologyData topology, string vrf, List<RouteEntry> entries)
        {
            foreach (var sr in device.Cli.StaticRoutes.Where(route => route.Vrf.Equals(vrf, StringComparison.OrdinalIgnoreCase)))
            {
                if (!TopologyIpSla.Active(device,topology,sr.TrackId))continue;
                if (!ParseIp(sr.Network,out uint net) || !ParseMask(sr.Mask,out uint mask)) continue;
                bool hasHop=ParseIp(sr.NextHop,out uint hop);
                if (sr.NextHopVrf.Length > 0)
                {
                    if (!hasHop || mask == 0 || vrf.Length == 0 ||
                        sr.NextHopVrf.Equals(vrf, StringComparison.OrdinalIgnoreCase)) continue;
                    // Resolve only against an operational connected network in the named VRF.
                    // This keeps leaked routes out of recursive next-hop resolution.
                    var exit = device.Cli.Running.Where(port =>
                            port.Value.Vrf.Equals(sr.NextHopVrf, StringComparison.OrdinalIgnoreCase) &&
                            Up(device, port.Key, topology) &&
                            ParseIp(port.Value.Address, out uint ip) && ip != hop &&
                            ParseMask(port.Value.Mask, out uint linkMask) && (ip & linkMask) == (hop & linkMask) &&
                            PolicyPeerReachable(device, topology, sr.NextHopVrf, port.Key, hop))
                        .OrderByDescending(port => { ParseMask(port.Value.Mask, out uint linkMask); return Length(linkMask); })
                        .FirstOrDefault();
                    if (exit.Key != null)
                        entries.Add(new RouteEntry { Network = net, Mask = mask, NextHop = hop,
                            Port = exit.Key, NextHopVrf = sr.NextHopVrf, Distance = sr.Distance, Code = 'S' });
                    continue;
                }
                if(!string.IsNullOrEmpty(sr.ExitInterface))
                {
                    if(sr.ExitInterface=="Null0") {entries.Add(new(){Network=net&mask,Mask=mask,Port="Null0",Distance=sr.Distance,Code='S'});continue;}
                    if (!Up(device, sr.ExitInterface, topology) ||
                        !device.Cli.Running[sr.ExitInterface].Vrf.Equals(vrf, StringComparison.OrdinalIgnoreCase)) continue;
                    if(hasHop && !entries.Any(e=>e.Code=='C' && e.Port==sr.ExitInterface && (hop & e.Mask)==e.Network)) continue;
                    entries.Add(new RouteEntry { Network=net & mask, Mask=mask, NextHop=hasHop?hop:0,
                        Port=sr.ExitInterface, Distance=sr.Distance, Code='S' });
                }
                else
                {
                    if(!hasHop) continue;
                    var connected=entries.Where(e=>e.Code=='C' && (hop & e.Mask)==e.Network)
                        .OrderByDescending(e=>Length(e.Mask)).FirstOrDefault();
                    if(connected==null || sr.Bfd && !TopologyBfd.Available(topology, device, sr.NextHop, connected.Port)) continue;
                    entries.Add(new RouteEntry { Network=net & mask, Mask=mask, NextHop=hop,
                        Port=connected.Port, Distance=sr.Distance, Code='S' });
                }
            }
        }

        private static List<RouteEntry> SelectRoutes(List<RouteEntry> entries,TopologyDevice device)
        {
            // R39: retain BOTH local and connected entries for a loopback /32.
            // Suppress inferior learned/static routes for a prefix with C/L.
            // For all other prefixes choose the lowest administrative distance.
            return entries.GroupBy(e => (e.Network,e.Mask))
                .SelectMany(g =>
                {
                    var local = g.Where(e => e.Code == 'L').ToList();
                    var connected = g.Where(e => e.Code == 'C').ToList();
                    if (local.Count > 0 || connected.Count > 0)
                        return local.Concat(connected);
                    var ranked = g.OrderBy(e => e.Distance).ThenBy(e => OspfPathPreference(e.Code)).ThenBy(e => e.Code!='i'?0:e.IsisLevel=="L1"?0:e.IsisLevel=="L2"?1:2).ThenBy(e => e.Metric).ToList();
                    var winner = ranked[0];
                    if (winner.Code == 'O' || winner.Code == 'I' || winner.Code == 'E' || winner.Code == 'F' || winner.Code == 'N' || winner.Code == 'M' || winner.Code == 'D' || winner.Code == 'X' || winner.Code == 'i' || winner.Code is 'S' or 'R' or 'B')
                    {
                        var eligible=ranked.Where(e => e.Code == winner.Code && e.Distance == winner.Distance &&
                            (winner.Code=='D'?e.Metric<=((long)winner.Metric*device.Cli.RoutingFeatures.EigrpVariance):e.Metric == winner.Metric && (winner.Code!='i'||e.IsisLevel==winner.IsisLevel)))
                            .OrderBy(e => e.Metric).ThenBy(e => e.NextHop).ThenBy(e => e.Port, StringComparer.Ordinal);
                        var features = device.Cli.RoutingFeatures;
                        int limit = winner.Code switch
                        {
                            'i' => TopologyIsisRouting.MaximumPaths(device),
                            'D' => features.EigrpMaximumPaths,
                            'B' => features.BgpMaximumPaths,
                            'R' => features.Rip.MaximumPaths,
                            'O' or 'I' or 'E' or 'F' or 'N' or 'M' => features.OspfMaximumPaths,
                            _ => 4
                        };
                        return eligible.DistinctBy(e => (e.NextHop, e.Port)).Take(limit);
                    }
                    return ranked.Take(1);
                }).ToList();
        }
        internal static string? Egress(TopologyDevice d, NetworkTopologyData t, uint destination) => Best(d,t,destination)?.Port;
        internal static RouteEntry? Best(TopologyDevice d, NetworkTopologyData t, uint destination,string vrf="") =>
            Routes(d, t,vrf).Where(e => (destination & e.Mask) == e.Network)
                .OrderByDescending(e => Length(e.Mask))
                // A /32 destination owned by this router must be delivered locally.
                .ThenBy(e => e.Code == 'L' ? 0 : e.Code == 'C' ? 1 : 2)
                .ThenBy(e => e.Distance).FirstOrDefault();
        internal static RouteEntry? FlowRoute(TopologyDevice d,NetworkTopologyData t,TopologyAccessLists.Packet packet,string vrf="")
        {
            var paths = DestinationRoutes(d, t, packet.Destination, vrf);
            if (paths.Length <= 1 || paths[0].Code is 'C' or 'L') return paths.FirstOrDefault();
            int minimum = paths.Min(route => route.Metric);
            bool eigrp = paths[0].Code == 'D';
            if (eigrp && d.Cli.RoutingFeatures.EigrpMinimumTrafficShare)
                paths = paths.Where(route => route.Metric == minimum).ToArray();
            uint hash=2166136261;
            foreach(uint value in new[]{packet.Source,packet.Destination,(uint)packet.SourcePort,(uint)packet.DestinationPort})hash=unchecked((hash^value)*16777619);
            foreach(char value in packet.Protocol)hash=unchecked((hash^value)*16777619);
            hash^=hash>>16;hash=unchecked(hash*0x85ebca6b);hash^=hash>>13;hash=unchecked(hash*0xc2b2ae35);hash^=hash>>16;
            int maximum = paths.Max(route => route.Metric);
            var weights = paths.Select(route => eigrp && route.Metric > 0 ? Math.Max(1, maximum / route.Metric) : 1).ToArray();
            ulong slot = hash % (ulong)weights.Sum(weight => (long)weight);
            for (int index = 0; index < paths.Length; index++)
            {
                if (slot < (ulong)weights[index]) return paths[index];
                slot -= (ulong)weights[index];
            }
            return paths[0];
        }

        internal static RouteEntry[] DestinationRoutes(TopologyDevice d, NetworkTopologyData t, uint destination, string vrf = "")
        {
            var matches = Routes(d, t, vrf).Where(route => (destination & route.Mask) == route.Network)
                .OrderByDescending(route => Length(route.Mask))
                .ThenBy(route => route.Code == 'L' ? 0 : route.Code == 'C' ? 1 : 2)
                .ThenBy(route => route.Distance).ToArray();
            if (matches.Length == 0) return matches;
            var first = matches[0];
            return matches.Where(route => route.Mask == first.Mask && route.Code == first.Code).ToArray();
        }
        // Grade only the installed, winning RIB entries (not advertisements).
        internal static bool MatchInstalledRoute(TopologyDevice device, NetworkTopologyData topology,
            string prefix, string requiredCode, out string observed)
        {
            observed="No installed route";
            var parts=prefix.Split('/');
            if(parts.Length!=2 || !ParseIp(parts[0],out uint ip) ||
                !int.TryParse(parts[1],out int len) || len<0 || len>32)
                {observed="Invalid prefix";return false;}
            uint mask=len==0?0:0xffffffffu<<(32-len);
            var routes=Routes(device,topology).Where(r=>r.Network==(ip&mask) && r.Mask==mask).ToList();
            if(routes.Count==0)return false;
            // R82e1: compare only the installed RIB winner.
            var winner=routes.OrderBy(r=>r.Code=='L'?0:r.Code=='C'?1:2)
                .ThenBy(r=>r.Distance).First();
            observed=winner.Code=='I'?"O IA":winner.Code=='X'?"D EX":winner.Code=='i'?"i "+winner.IsisLevel:winner.Code.ToString();
            return string.Equals(observed,requiredCode.Trim(),StringComparison.OrdinalIgnoreCase);
        }
        internal static string ShowEigrp(TopologyDevice device, NetworkTopologyData topology)
        {
            var active=Routes(device,topology).Where(e=>e.Code=='D' || e.Code=='X')
                .OrderBy(e=>e.Network).ThenBy(e=>e.NextHop).ToList();
            return active.Count==0?"No EIGRP routes in routing table.":string.Join("\n",
                active.Select(e=>$"{(e.Code=='X'?"D EX":"D"),-4} {Format(e.Network)}/{Length(e.Mask)} [{e.Distance}/{e.Metric}] via {Format(e.NextHop)}{(e.Wire?", "+e.Port+" (wire)":"")}"));
        }
        internal static string ShowBgp(TopologyDevice device, NetworkTopologyData topology)
        {
            var active = Routes(device, topology).Where(e => e.Code == 'B')
                .OrderBy(e => e.Network).ThenBy(e => e.NextHop).ToList();
            return active.Count == 0 ? "No BGP routes in routing table." : string.Join("\n",
                active.Select(e => $"B    {Format(e.Network)}/{Length(e.Mask)} [{e.Distance}/{e.Metric}] via {Format(e.NextHop)}"));
        }
        internal static string ShowOspf(TopologyDevice device, NetworkTopologyData topology)
        {
            var active=Routes(device,topology).Where(e=>e.Code=='O' || e.Code=='I' || e.Code=='E' || e.Code=='F'||e.Code=='N'||e.Code=='M')
                .OrderBy(e=>e.Network).ThenBy(e=>e.Mask).ToList();
            return active.Count==0?"No OSPF routes in routing table.":string.Join("\n",
                active.Select(e=>$"{(e.Code=='I'?"O IA":e.Code=='E'?"O E1":e.Code=='F'?"O E2":e.Code=='N'?"O N1":e.Code=='M'?"O N2":"O"),-4} {Format(e.Network)}/{Length(e.Mask)} [110/{e.Metric}] via {Format(e.NextHop)}{(e.Wire?", "+e.Port+" (wire)":"")}"));
        }
        internal static string Show(TopologyDevice device, NetworkTopologyData? topology, string vrf = "")
        {
            if (topology == null) return "% Routing table unavailable without topology.";
            var sb = new StringBuilder(
                "Codes: L - local, C - connected, S - static, R - RIP, B - BGP\n" +
                "       D - EIGRP, EX - EIGRP external, O - OSPF, IA - OSPF inter area\n" +
                "       N1 - OSPF NSSA external type 1, N2 - OSPF NSSA external type 2\n" +
                "       E1 - OSPF external type 1, E2 - OSPF external type 2\n" +
                "       i - IS-IS, su - IS-IS summary, L1 - IS-IS level-1, L2 - IS-IS level-2\n" +
                "       ia - IS-IS inter area, * - candidate default\n\n");
            if (vrf.Length > 0) sb.Insert(0, $"Routing Table: {vrf}\n");
            var entries = Routes(device, topology, vrf).OrderBy(e => e.Network).ThenByDescending(e => Length(e.Mask)).ToList();
            var defaultRoute = entries.FirstOrDefault(e => e.Network == 0 && e.Mask == 0);
            sb.Append(defaultRoute == null ? "Gateway of last resort is not set" :
                $"Gateway of last resort is {(defaultRoute.NextHop == 0 ? defaultRoute.Port : Format(defaultRoute.NextHop))} to network 0.0.0.0");
            foreach (var e in entries)
            {
                var network = Format(e.Network) + "/" + Length(e.Mask);
                string code = e.Code switch
                {
                    'X' => "D EX", 'I' => "O IA", 'E' => "O E1", 'F' => "O E2",
                    'N' => "O N1", 'M' => "O N2",
                    'i' => e.Port == "Null0" ? "i su" : "i " + e.IsisLevel,
                    _ => e.Code.ToString()
                };
                if (e.Network == 0 && e.Mask == 0) code += "*";
                if (e.NextHopVrf.Length > 0) code += "+";
                sb.Append($"\n{code,-4} {network}");
                if (e.Port == "Null0")
                    sb.Append($" [{e.Distance}/{e.Metric}] is a summary, Null0");
                else if (e.Code == 'S')
                    sb.Append(e.NextHop == 0
                        ? $" [ {e.Distance}/0] is directly connected, {e.Port} (static exit interface)"
                        : $" [ {e.Distance}/0] via {Format(e.NextHop)}, {e.Port}{(e.NextHopVrf.Length == 0 ? "" : " (VRF " + e.NextHopVrf + ")")}");
                else if (e.Code is 'L' or 'C')
                    sb.Append($" is directly connected, {e.Port}");
                else
                {
                    sb.Append($" [{e.Distance}/{e.Metric}] via {Format(e.NextHop)}");
                    if (e.Code == 'i' || e.Wire) sb.Append($", {e.Port}{(e.Wire ? " (wire)" : "")}");
                }
            }
            return sb.ToString();
        }
        private static bool SameWire(TopologyDevice source, string fromPort, TopologyDevice dest, string toPort,
                                     NetworkTopologyData t)
        {
            return TopologyPingSimulator.CanReachLayer2(t, source, fromPort, dest, toPort);
        }
        private static bool Forward(TopologyDevice current, uint destination, NetworkTopologyData t,
                                    HashSet<string> visited, int hops, TopologyAccessLists.Packet packet, bool count)
            => ForwardPacket(current,t,visited,hops,packet,count,"",out _,out _);
        private static RouteEntry? PolicyRoute(TopologyDevice device,NetworkTopologyData topology,string policy,
            TopologyAccessLists.Packet packet,string vrf,RouteEntry? normalRoute)
        {
            var clause = device.Cli.RouteMaps.Where(m=>m.Name.Equals(policy,StringComparison.OrdinalIgnoreCase)&&
                m.MatchPrefixList.Length==0&&m.MatchIpv6PrefixList.Length==0&&m.MatchTags.Count==0&&m.MatchCommunityList.Length==0)
                .OrderBy(m=>m.Sequence).FirstOrDefault(m=>m.MatchIpv6PacketAcl.Length==0 && m.PolicyIpv6NextHop.Length==0 &&
                    (m.MatchPacketAcl.Length==0 || TopologyAccessLists.MatchesPolicy(device,m.MatchPacketAcl,packet)));
            if (clause?.Permit != true) return null;
            var candidates = clause.OrderedTrackedNextHops().Select(entry => entry.Value);
            if (clause.PolicyNextHopTrack == 0 && clause.PolicyNextHop.Length > 0)
                candidates = candidates.Append(new(clause.PolicyNextHop, 0));
            foreach (var candidate in candidates)
                if (TopologyIpSla.Active(device, topology, candidate.Track) &&
                    DirectPolicyHop(device, topology, vrf, candidate.Address) is { } direct)
                    return direct;

            if (ParseIp(clause.PolicyRecursiveNextHop, out uint recursive) &&
                Best(device, topology, recursive, vrf) is { Mask: not 0 } resolved &&
                PolicyPeerReachable(device, topology, vrf, resolved.Port, resolved.NextHop == 0 ? recursive : resolved.NextHop))
                return PolicyEgress(resolved.Port, resolved.NextHop == 0 ? recursive : resolved.NextHop);

            var interfaceRoute = PolicyInterfaceRoute(device, topology, vrf,
                clause.PolicyInterfaces, packet.Destination, normalRoute);
            if (interfaceRoute != null) return interfaceRoute;

            // A default route does not count as an explicit destination route for the default actions.
            if (normalRoute is { Mask: not 0 }) return null;
            return DirectPolicyHop(device, topology, vrf, clause.PolicyDefaultNextHop)
                ?? PolicyInterfaceRoute(device, topology, vrf, clause.PolicyDefaultInterfaces, packet.Destination, normalRoute);
        }

        private static RouteEntry PolicyEgress(string port, uint hop = 0) =>
            new() { Port = port, NextHop = hop };

        private static bool PolicyPeerReachable(TopologyDevice device, NetworkTopologyData topology,
            string vrf, string port, uint hop) =>
            Up(device, port, topology) && TopologyOspfBroadcast.Layer2Peers(device, port, topology).Any(peer =>
                peer.Device.Cli.Running.TryGetValue(peer.Port, out var cfg) &&
                cfg.Vrf.Equals(vrf, StringComparison.OrdinalIgnoreCase) &&
                ParseIp(cfg.Address, out uint address) && address == hop && Up(peer.Device, peer.Port, topology));

        private static RouteEntry? DirectPolicyHop(TopologyDevice device, NetworkTopologyData topology,
            string vrf, string address)
        {
            if (!ParseIp(address, out uint hop)) return null;
            var connected = Routes(device, topology, vrf).Where(route => route.Code == 'C' && (hop & route.Mask) == route.Network)
                .OrderByDescending(route => Length(route.Mask))
                .FirstOrDefault(route => PolicyPeerReachable(device, topology, vrf, route.Port, hop));
            return connected == null ? null : PolicyEgress(connected.Port, hop);
        }

        private static RouteEntry? PolicyInterfaceRoute(TopologyDevice device, NetworkTopologyData topology,
            string vrf, IEnumerable<string> interfaces, uint destination, RouteEntry? normalRoute)
        {
            foreach (string port in interfaces)
            {
                if (port == "Null0") return PolicyEgress(port);
                if (!Up(device, port, topology) || !device.Cli.Running[port].Vrf.Equals(vrf, StringComparison.OrdinalIgnoreCase))
                    continue;

                uint hop = normalRoute?.Port == port && normalRoute.NextHop != 0 ? normalRoute.NextHop : destination;
                if (PolicyPeerReachable(device, topology, vrf, port, hop)) return PolicyEgress(port, hop);

                // A direct cable between two routed ports supplies an unambiguous peer.
                // On a shared Ethernet segment, use a resolved adjacency or try the next action.
                foreach (var link in topology.Links)
                {
                    bool outbound = link.FromId == device.Id && link.FromInterface == port;
                    bool inbound = link.ToId == device.Id && link.ToInterface == port;
                    if (!outbound && !inbound) continue;
                    var peer = topology.Devices.FirstOrDefault(d => d.Id == (outbound ? link.ToId : link.FromId));
                    string peerPort = outbound ? link.ToInterface : link.FromInterface;
                    if (peer != null && Router(peer) && peer.Kind != "Cloud" &&
                        peer.Cli.Running.TryGetValue(peerPort, out var cfg) &&
                        cfg.Vrf.Equals(vrf, StringComparison.OrdinalIgnoreCase) &&
                        ParseIp(cfg.Address, out hop) && hop != 0 && Up(peer, peerPort, topology) &&
                        SameWire(device, port, peer, peerPort, topology))
                        return PolicyEgress(port, hop);
                }
            }
            return null;
        }

        internal sealed class Ipv4EchoDatagram(int size, bool dontFragment)
        {
            private const int HeaderBytes = 20;
            private List<int> _sizes = new() { size };
            internal int Size { get; } = size;
            internal bool DontFragment { get; } = dontFragment;
            internal string Feedback { get; private set; } = "";

            internal bool Fit(int mtu)
            {
                if (_sizes.All(length => length <= mtu)) return true;
                if (DontFragment) return false;
                int chunk = (mtu - HeaderBytes) / 8 * 8;
                var fragments = new List<int>();
                foreach (var length in _sizes)
                {
                    int remaining = length - HeaderBytes;
                    while (remaining + HeaderBytes > mtu)
                    {
                        fragments.Add(chunk + HeaderBytes);
                        remaining -= chunk;
                    }
                    fragments.Add(remaining + HeaderBytes);
                }
                _sizes = fragments;
                return true;
            }

            internal string Describe() => _sizes.Count == 1
                ? $"IPv4 length {_sizes[0]}, DF={(DontFragment ? 1 : 0)}"
                : $"IPv4 fragments (total lengths): {string.Join(", ", _sizes)} bytes, DF=0";

            internal void TooBig(TopologyDevice router, NetworkTopologyData topology, string vrf, int hops,
                TopologyAccessLists.Packet packet, int mtu, bool count, bool observe)
            {
                if (hops == 0)
                {
                    Feedback = $"Local IPv4 MTU {mtu}: cannot send {Size} bytes with DF set.";
                    return;
                }
                var route = Best(router, topology, packet.Source, vrf);
                if (route == null || !router.Cli.Running.TryGetValue(route.Port, out var nic) ||
                    !ParseIp(nic.Address, out var address)) return;

                var quote = new TopologyAccessLists.QuotedFlow(packet.Source, packet.Destination,
                    packet.Protocol, packet.SourcePort, packet.DestinationPort);
                var error = new TopologyAccessLists.Packet(address, packet.Source, "icmp", 0, 0, "unreachable", quote);
                string detail = $"ICMP type 3 code 4 (fragmentation needed), next-hop MTU {mtu}";
                if (ForwardPacket(router, topology, new HashSet<string>(), 0, error, count, "",
                    out var delivered, out var recipient, observe: observe, label: detail, vrf: vrf) &&
                    recipient?.Id == SourceDeviceId && delivered.Destination == SourceAddress)
                    Feedback = $"{detail}, reported by {Format(address)}.";
            }

            internal string SourceDeviceId { get; set; } = "";
            internal uint SourceAddress { get; set; }
        }

        private sealed record Nat64Return(TopologyDevice Translator, uint Address, string Protocol, int Port);

        internal static bool Nat64Exchange(NetworkTopologyData topology, TopologyDevice translator,
            TopologyNat64.Binding binding, uint target, int destinationPort, Func<TopologyDevice, bool>? accepts,
            out TopologyDevice? server)
        {
            server = null;
            var route = Best(translator, topology, target);
            if (route == null || route.Code == 'L' || translator.Cli.Running.GetValueOrDefault(route.Port)?.Nat64Enabled != true)
                return false;
            var request = new TopologyAccessLists.Packet(binding.Address, target, binding.Protocol,
                binding.GlobalPort, destinationPort, "echo");
            if (!ForwardPacket(translator, topology, new HashSet<string>(), 0, request, true, "",
                out var arrived, out server, observe: true, label: "NAT64 request") ||
                server == null || arrived.Destination != target || arrived.DestinationPort != destinationPort ||
                accepts?.Invoke(server) == false) return false;
            var reply = new TopologyAccessLists.Packet(arrived.Destination, arrived.Source, arrived.Protocol,
                arrived.DestinationPort, arrived.SourcePort, "echo-reply");
            var terminator = new Nat64Return(translator, binding.Address, binding.Protocol, binding.GlobalPort);
            return ForwardPacket(server, topology, new HashSet<string>(), 0, reply, true, "",
                out var returned, out var receiver, observe: true, label: "NAT64 reply", nat64Return: terminator) &&
                receiver == translator && returned.Destination == binding.Address && returned.DestinationPort == binding.GlobalPort;
        }

        private static bool ForwardPacket(TopologyDevice current,NetworkTopologyData t,HashSet<string> visited,int hops,
            TopologyAccessLists.Packet packet,bool count,string ingress,out TopologyAccessLists.Packet delivered,out TopologyDevice? receiver,int ttl=64,bool observe=false,string label="traceroute",TopologyAsaDiagnostics.Probe? probe=null,TopologyCloudBoundary? hostBoundary=null,string vrf="", Action<string>? recordDeliveryVrf=null, Ipv4EchoDatagram? datagram=null, bool traceRequest=false, int forwardingLimit=16, Nat64Return? nat64Return=null, int? mplsLabel=null)
        {
            delivered=packet;receiver=null;
            if (mplsLabel.HasValue && !TopologyMpls.Accept(t,current,ingress,packet.Destination,mplsLabel.Value)) return false;
            // A TTL-limited trace can observe a forwarding loop. Echo replies still
            // use the general loop guard because they have no trace hop limit.
            if (traceRequest)
            {
                if (hops > ttl) return false;
            }
            else if (hops > forwardingLimit || !visited.Add(current.Id)) return false;
            if(ingress.Length>0&&current.Cli.Running.TryGetValue(ingress,out var input)&&!input.Vrf.Equals(vrf,StringComparison.OrdinalIgnoreCase))return false;
            if(current.Kind=="Firewall"&&ingress.Length>0&&!Up(current,ingress,t))return TopologyAsaDiagnostics.Drop(current,count,"interface-down","Input interface is not operational.",probe);
            probe?.Phase("INPUT","ALLOW",TopologyAsaDiagnostics.Packet(packet));
            if (count && ingress.Length > 0) TopologyFlowMonitor.Record(current, ingress, true, packet);
            // IOS wire ACL processing is separate from ASA real-address policy.
            packet=TopologyNat.Incoming(current,ingress,packet);
            packet=TopologyAsaNat.Incoming(current,ingress,packet,count,out string requiredExit);
            probe?.Phase("UN-NAT","ALLOW",TopologyAsaDiagnostics.Packet(packet)+(requiredExit.Length>0?"; required egress "+requiredExit:"; no destination translation"));
            if (nat64Return is { } boundary && current == boundary.Translator && vrf.Length == 0 &&
                current.Cli.Running.GetValueOrDefault(ingress)?.Nat64Enabled == true &&
                packet.Destination == boundary.Address && packet.Protocol == boundary.Protocol &&
                packet.DestinationPort == boundary.Port)
            {
                delivered = packet;
                receiver = current;
                return true;
            }
            uint destination=packet.Destination;
            bool scopedGreOuter = TopologyGre.ResolvingUnderlay && vrf.Length > 0;
            var route=FlowRoute(current,t,packet,vrf);
            string? policy = route?.Code != 'L' && current.Kind == "Router"
                ? ingress.Length == 0 && hops == 0 ? current.Cli.LocalPolicyRouteMap
                    : current.Cli.Running.GetValueOrDefault(ingress)?.IpPolicyRouteMap
                : null;
            bool policyApplied = !string.IsNullOrEmpty(policy);
            var policyRoute = policyApplied ? PolicyRoute(current,t,policy!,packet,vrf,route) : null;
            route = policyRoute ?? route;
            if (policyRoute?.Port == "Null0")
                return TopologyAsaDiagnostics.Drop(current, count, "policy-discard", "Policy selected Null0.", probe);
            if(hostBoundary!=null&&route==null&&current.Kind=="Cloud"&&current.Cli.Cloud.Mode=="HostNat"&&ingress==current.Cli.Cloud.HostPort&&Up(current,ingress,t))
            {
                // An unresolved configured route must not turn into a host-network bypass.
                if(current.Cli.StaticRoutes.Any(r=>ParseIp(r.Network,out uint n)&&ParseMask(r.Mask,out uint m)&&(destination&m)==(n&m)))return false;
                hostBoundary.Cloud=current;hostBoundary.Ingress=ingress;hostBoundary.Wire=packet;delivered=packet;receiver=current;return true;
            }
            if(route==null)return TopologyAsaDiagnostics.Drop(current,count,"no-route","No installed route for "+Format(destination),probe);
            if(requiredExit.Length>0&&route.Port!=requiredExit)return TopologyAsaDiagnostics.Drop(current,count,"nat-egress-mismatch","Translated host does not route to its configured real interface.",probe);
            if (scopedGreOuter && (route.NextHopVrf.Length != 0 || TopologyGre.IsTunnel(route.Port) ||
                !vrf.Equals(current.Cli.Running.GetValueOrDefault(route.Port)?.Vrf, StringComparison.OrdinalIgnoreCase))) return false;
            probe?.Phase("ROUTE-LOOKUP","ALLOW",$"{Format(route.Network)}/{Length(route.Mask)} via {(route.NextHop==0?"connected":Format(route.NextHop))}, {current.Cli.Asa.Interfaces.GetValueOrDefault(route.Port)?.Name ?? route.Port}");
            if(route.Code=='L'||route.Code=='C'&&route.Mask==0xffffffffu&&current.Cli.Running.Any(i=>Up(current,i.Key,t)&&ParseIp(i.Value.Address,out uint own)&&own==destination))
            {if(ingress.Length>0 && !TopologyControlPlane.Permit(current,packet,count))return false;if(current.Kind=="Firewall" && ingress.Length>0 && route.Port!=ingress)return TopologyAsaDiagnostics.Drop(current,count,"far-interface","Local delivery to another ASA interface is not permitted.",probe);probe?.Phase("LOCAL-DELIVERY","ALLOW","Destination is the receiving ASA interface; transit policy does not apply.");if(probe!=null)probe.Allowed=true;delivered=packet;receiver=current;recordDeliveryVrf?.Invoke(vrf);return true;}
            if(current.Kind=="Layer3Switch"&&ingress.Length>0&&!current.Cli.IpRouting)
            {if(count)ProtocolEventJournal.Record(t,current,"VLAN","IPv4 transit suppressed; ip routing disabled");return false;}
            if(current.Kind=="Firewall" && ingress.Length>0)
            {
                if(!TopologyAsaPolicy.Permit(current,ingress,route.Port,packet,count,out string reason,out string detail))return TopologyAsaDiagnostics.Drop(current,count,reason,detail,probe);
                probe?.Phase("ACCESS-LIST","ALLOW",detail);
            }
            if(hops>=ttl) { delivered=packet;receiver=current;return true; }
            if(!TopologyAsaNat.Outgoing(current,ingress,route.Port,ref packet,count))return TopologyAsaDiagnostics.Drop(current,count,"nat-allocation","NAT allocation or protocol is unavailable.",probe);
            probe?.Phase("NAT","ALLOW",TopologyAsaDiagnostics.Packet(packet));
            if(!TopologyNat.Outgoing(current,ingress,route.Port,ref packet))return false;
            if(!TopologyAccessLists.Permit(current,route.Port,false,packet,count,local:hops==0))return false;
            if (!TopologyQos.Egress(current, route.Port, ref packet, count, datagram?.Size + 28 ?? 64)) return false;
            if (count) TopologyFlowMonitor.Record(current, route.Port, false, packet);
            uint target=route.NextHop!=0?route.NextHop:destination;
            string egressVrf = route.NextHopVrf.Length == 0 ? vrf : route.NextHopVrf;
            string hopLabel = vrf.Length == 0 || scopedGreOuter ? label : route.NextHopVrf.Length == 0
                ? $"VRF {vrf}" : $"VRF {vrf} -> {egressVrf}";
            bool isTunnel = TopologyGre.IsTunnel(route.Port);
            var tunnelConfig = isTunnel ? current.Cli.Running.GetValueOrDefault(route.Port) : null;
            if (tunnelConfig != null && !TopologyGre.CarriesIpv4(tunnelConfig)) return false;
            if (tunnelConfig != null && !TopologyIpsec.Vti(tunnelConfig))
            {
                int mtu = Math.Clamp(tunnelConfig.Ipv4Mtu ?? (1500 - TopologyGre.Ipv4PayloadOverhead(tunnelConfig)), 68, 1500);
                if (datagram != null && !datagram.Fit(mtu))
                {
                    datagram.TooBig(current, t, vrf, hops, packet, mtu, count, observe);
                    return false;
                }
            }
            if (TopologyIpsec.Protected(tunnelConfig))
            {
                if (TopologyIpsec.Resolve(t, current, route.Port, ipv6: false,
                    nic => route.NextHop == 0 || ParseIp(nic.Address, out uint address) && address == target) is not { } tunnel ||
                    !TopologyAccessLists.Permit(tunnel.Device, tunnel.Port, true, packet, count) ||
                    !TopologyIpsec.Transfer(t, current, route.Port, tunnel, count || observe, count || observe)) return false;
                if ((count || observe) && TopologyIpsec.ProtectedGre(tunnelConfig))
                    TopologyGre.Record(t, current, route.Port, tunnel.Device, tunnel.Port, ipv6: false);
                return ForwardPacket(tunnel.Device, t, visited, hops + 1, packet, count, tunnel.Port,
                    out delivered, out receiver, ttl, observe, label, null, hostBoundary, egressVrf,
                    recordDeliveryVrf, datagram, traceRequest, forwardingLimit, nat64Return);
            }
            if (tunnelConfig != null)
            {
                int protocol = TopologyGre.Protocol(tunnelConfig, ipv6: false);
                string? capture = count || observe
                    ? $"{TopologyGre.Mode(tunnelConfig)} protocol {protocol}, inner IPv4 {Format(packet.Source)} -> {Format(packet.Destination)}, {TopologyAsaDiagnostics.Description(packet)}" : null;
                if (TopologyGre.Resolve(t, current, route.Port,
                    (_, nic) => route.NextHop == 0 && !tunnelConfig.GreMultipoint || ParseIp(nic.Address, out uint address) && address == target,
                    capture) is not { } tunnel ||
                    !TopologyAccessLists.Permit(tunnel.Device, tunnel.Port, true, packet, count)) return false;
                if (count || observe) TopologyGre.Record(t, current, route.Port, tunnel, ipv6: false);
                return ForwardPacket(tunnel.Device, t, visited, hops + 1, packet, count, tunnel.Port,
                    out delivered, out receiver, ttl, observe, label, null, hostBoundary, egressVrf,
                    recordDeliveryVrf, datagram, traceRequest, forwardingLimit, nat64Return);
            }
            // An interface-only static route over point-to-point serial sends to its peer.
            bool serialStatic = route.Code == 'S' && route.NextHop == 0 && TopologyConnectionRules.IsSerial(route.Port);
            var gateway = TopologyFirstHopRedundancy.Resolve(t, current, route.Port, target, egressVrf);
            if (gateway.Virtual && gateway.Neighbor == null) return false;
            if (target == destination && gateway.Neighbor?.Device == current)
            {
                delivered = packet;
                receiver = current;
                recordDeliveryVrf?.Invoke(vrf);
                return true;
            }
            foreach(var peer in t.Devices)
            {
                if(peer.Id==current.Id||peer.Cli?.Running==null)continue;
                foreach(var iface in peer.Cli.Running)
                {
                    if (!iface.Value.Vrf.Equals(egressVrf, StringComparison.OrdinalIgnoreCase) ||
                        !ParseIp(iface.Value.Address, out uint addr)) continue;
                    bool virtualPeer = gateway.Neighbor?.Device == peer && gateway.Neighbor.Port == iface.Key;
                    bool serialPeer = serialStatic && TopologyConnectionRules.IsSerial(iface.Key);
                    if ((gateway.Virtual ? !virtualPeer :
                        !serialPeer && addr != target && !TopologyNat.Owns(peer, iface.Key, target) && !TopologyAsaNat.Owns(peer, iface.Key, target)) ||
                        !Up(peer, iface.Key, t) || !SameWire(current, route.Port, peer, iface.Key, t)) continue;
                    List<TopologyVlans.Edge>? switchedPath = null;
                    if (TopologySwitchAcl.Active(t))
                    {
                        switchedPath = TopologyVlans.Path(t, current, route.Port, peer, iface.Key);
                        if (switchedPath == null || !TopologySwitchAcl.Arp(t, switchedPath, current, route.Port, peer, iface.Key, count) ||
                            !TopologySwitchAcl.Forward(t, switchedPath, current, route.Port, peer, iface.Key, 0x0800, count, packet))
                            return false;
                    }
                    if (datagram != null)
                    {
                        int mtu = Math.Clamp(current.Cli.Running.GetValueOrDefault(route.Port)?.Ipv4Mtu ?? 1500, 68, 1500);
                        if (!datagram.Fit(mtu))
                        {
                            datagram.TooBig(current, t, vrf, hops, packet, mtu, count, observe);
                            return false;
                        }
                    }
                    var mpls = egressVrf.Length == 0 && !virtualPeer && (mplsLabel.HasValue || TopologyMpls.Enabled(current, route.Port))
                        ? TopologyMpls.Resolve(t, current, route.Port, peer, iface.Key, packet.Destination, mplsLabel) : default;
                    if (mpls.Operation == "drop" || mplsLabel.HasValue && mpls.Operation == null) return false;
                    if ((count || observe) && !string.IsNullOrEmpty(mpls.Operation) &&
                        (switchedPath ?? TopologyVlans.Path(t, current, route.Port, peer, iface.Key)) is { } mplsPath)
                        TopologyVlans.Observe(t, mplsPath, "MPLS", Format(packet.Source), Format(packet.Destination),
                            $"MPLS {mpls.Operation}: {mplsLabel?.ToString() ?? "IPv4"} → {mpls.OutLabel?.ToString() ?? "IPv4"}");
                    if ((count || observe) && packet.Dscp != 0 && TopologyCapture.Enabled(t) &&
                        (switchedPath ?? TopologyVlans.Path(t, current, route.Port, peer, iface.Key)) is { } qosPath)
                        TopologyVlans.Observe(t, qosPath, packet.Protocol.ToUpperInvariant(),
                            Format(packet.Source), Format(packet.Destination), $"IPv4 DSCP {packet.Dscp}");
                    if(count&&current.Kind=="Cloud")ObserveForward(t,current,route.Port,packet,"Cloud simulated");
                    else if((observe&&(hopLabel!="ASA NAT"||current.Kind=="Firewall")) || (count&&policyApplied&&packet.Protocol=="icmp"))
                    {
                        var vlanPath=TopologyVlans.Path(t,current,route.Port,peer,iface.Key);
                        if(vlanPath!=null)TopologyVlans.Observe(t,vlanPath,packet.Protocol.ToUpperInvariant(),Format(packet.Source),Format(packet.Destination),(policyApplied?(policyRoute!=null?"PBR selected next hop":"PBR normal route"):hopLabel)+" "+TopologyAsaDiagnostics.Description(packet) +
                            (datagram != null && hopLabel == "IPv4 MTU probe" ? ", " + datagram.Describe() : ""));
                    }
                    if(probe!=null){probe.Phase("EGRESS","ALLOW",$"Resolved {peer.DisplayHostname}/{iface.Key}; firewall forwarding permitted.");probe.Allowed=true;delivered=packet;receiver=peer;return true;}
                    if (!TopologySwitchAcl.ReplacesSviAcl(switchedPath, peer, iface.Key, ipv6: false) &&
                        !TopologyAccessLists.Permit(peer, iface.Key, true, packet, count)) return false;
                    if (virtualPeer && destination == target)
                    {
                        delivered = packet;
                        receiver = peer;
                        recordDeliveryVrf?.Invoke(egressVrf);
                        return true;
                    }
                    if(Router(peer))return ForwardPacket(peer,t,visited,hops+1,packet,count,iface.Key,out delivered,out receiver,ttl,observe,label,null,hostBoundary,egressVrf,recordDeliveryVrf,datagram,traceRequest,forwardingLimit,nat64Return,mpls.OutLabel);
                    if(addr==packet.Destination){delivered=packet;receiver=peer;recordDeliveryVrf?.Invoke(egressVrf);return true;}
                }
            }
            return TopologyAsaDiagnostics.Drop(current,count,"no-adjacency","No operational next-hop interface resolved.",probe);
        }

        internal static bool ForwardTunnelOuter(TopologyDevice source, NetworkTopologyData t, uint from, uint to,
            string protocol, string? capture, out TopologyDevice? endpoint, string vrf = "")
        {
            var outer = new TopologyAccessLists.Packet(from, to, protocol, 0, 0, "");
            return ForwardPacket(source, t, new HashSet<string>(), 0, outer, false, "", out _,
                out endpoint, observe: capture != null, label: capture ?? protocol, vrf: vrf);
        }

        internal static string TraceAsa(TopologyDevice d,NetworkTopologyData t,string input,TopologyAccessLists.Packet packet)
        {
            using var nat=TopologyAsaNat.Query(t);using var policy=TopologyAsaPolicy.Query(t);
            var probe=new TopologyAsaDiagnostics.Probe();
            ForwardPacket(d,t,new HashSet<string>(),0,packet,false,input,out _,out _,64,false,"packet-tracer",probe);
            return probe.ToString();
        }
        internal static string AsaRoute(TopologyDevice d,NetworkTopologyData t,string address)
        {
            if(!ParseIp(address,out uint ip))return "% Invalid IPv4 destination.";
            var r=Best(d,t,ip);return r==null?"No route to "+address:$"Routing entry for {Format(r.Network)}/{Length(r.Mask)}\nDistance {r.Distance}, metric {r.Metric}\nvia {(r.NextHop==0?"connected":Format(r.NextHop))}, {d.Cli.Asa.Interfaces.GetValueOrDefault(r.Port)?.Name ?? r.Port}";
        }

        private static void ObserveForward(NetworkTopologyData topology,TopologyDevice source,string port,TopologyAccessLists.Packet packet,string label)
        {
            foreach(var link in topology.Links)
            {
                string peerId,peerPort;
                if(link.FromId==source.Id&&link.FromInterface==port){peerId=link.ToId;peerPort=link.ToInterface;}
                else if(link.ToId==source.Id&&link.ToInterface==port){peerId=link.FromId;peerPort=link.FromInterface;}
                else continue;
                var peer=topology.Devices.FirstOrDefault(d=>d.Id==peerId);
                if(peer!=null&&TopologyLinkRuntime.IsCableOperational(link,source,port,peer,peerPort))
                    SimulatedSpanJournal.Observe(topology,source,port,peer,peerPort,packet.Protocol.ToUpperInvariant(),Format(packet.Source),Format(packet.Destination),
                        label+" "+TopologyAsaDiagnostics.Description(packet));
            }
        }
        // R25: deterministic TTL/hop simulation; no real probes are transmitted.
        internal static string Trace(TopologyDevice source, NetworkTopologyData? topology, string destination, bool icmp=false, int basePort=33434, WindowsTrace? windows=null)
        {
            if (!TopologyHostResolver.TryResolve(source, destination, out destination, out var resolutionError, topology)) return resolutionError;
            if (!ParseIp(destination, out uint target)) return "% Invalid IPv4 destination.";
            if (topology == null) return "% No network topology available.";
            var sb = new StringBuilder(windows?.Header(Format(target)) ?? "Type escape sequence to abort.\nTracing the route to " +
                Format(target) + " (simulated)\n");
            if (windows != null && (target >> 24) == 127)
                return sb.AppendLine(WindowsTrace.Row(1, new[] { "<1 ms", "<1 ms", "<1 ms" }, Format(target)))
                    .Append("\nTrace complete.").ToString();
            var first=Best(source,topology,target);
            if(first==null || !source.Cli.Running.TryGetValue(first.Port,out var nic) || !ParseIp(nic.Address,out uint sourceIp))
                return sb.Append(windows == null ? "Destination unreachable (no source route)" : "Transmit error: Network is unreachable.").ToString();
            if(first.Code=='L')
                return windows == null ? sb.Append(Format(target)+"  1 ms  1 ms  1 ms").ToString()
                    : sb.AppendLine(WindowsTrace.Row(1, new[] { "<1 ms", "<1 ms", "<1 ms" }, Format(target)))
                        .Append("\nTrace complete.").ToString();
            bool bridgeExit=TopologyCloudHost.External(topology,Format(first.NextHop!=0?first.NextHop:target)) &&
                topology.Devices.Any(c=>TopologyCloudBridge.Mode(c)&&c.Cli.Cloud.Enabled&&TopologyCloudBridge.OnLan(topology,source,first.Port,c));
            if(first.Wire||bridgeExit)return "Traceroute over an Ethernet bridge is not implemented. No physical traceroute probes were sent.\nUse ping for router-originated Ethernet bridge ICMP.";

            for(int ttl=1;ttl<=(windows?.MaximumHops ?? 16);ttl++)
            {
                bool reached=false;
                if (windows == null) sb.Append($"{ttl,2}  ");
                string[] times = { "*", "*", "*" };
                string? hopAddress = null;
                for(int probe=0;probe<3;probe++)
                {
                    var packet=new TopologyAccessLists.Packet(sourceIp,target,icmp?"icmp":"udp",49152,icmp?0:basePort+(ttl-1)*3+probe,icmp?"echo":"");
                    if(!ForwardPacket(source,topology,new HashSet<string>(),0,packet,true,"",out var arrived,out var responder,ttl,true,traceRequest: windows != null) || responder==null)
                    { if (windows == null) sb.Append("*  ");continue; }
                    bool destinationReached=responder.Cli.Running.Any(i=>Up(responder,i.Key,topology)&&ParseIp(i.Value.Address,out uint a)&&a==arrived.Destination);
                    var back=Best(responder,topology,arrived.Source);
                    uint replyIp=arrived.Destination;
                    if(!destinationReached && (back==null || !responder.Cli.Running.TryGetValue(back.Port,out var replyNic) || !ParseIp(replyNic.Address,out replyIp)))
                    { if (windows == null) sb.Append("*  ");continue; }
                    var quote=new TopologyAccessLists.QuotedFlow(arrived.Source,arrived.Destination,arrived.Protocol,arrived.SourcePort,arrived.DestinationPort);
                    string type=destinationReached?(icmp?"echo-reply":"unreachable"):"time-exceeded";
                    var reply=new TopologyAccessLists.Packet(replyIp,arrived.Source,"icmp",0,icmp?arrived.SourcePort:0,type,icmp&&destinationReached?null:quote);
                    if(!ForwardPacket(responder,topology,new HashSet<string>(),0,reply,true,"",out var returned,out var receiver,64,true,forwardingLimit: windows == null ? 16 : 64) ||
                        receiver?.Id!=source.Id || returned.Destination!=sourceIp ||
                        returned.Quote is { } restored && (restored.Source!=sourceIp || restored.SourcePort!=packet.SourcePort))
                    { if (windows == null) sb.Append("*  ");continue; }
                    if (windows == null) sb.Append(Format(returned.Source)+"  1 ms  ");
                    else
                    {
                        times[probe] = "1 ms";
                        if (hopAddress == null || destinationReached) hopAddress = Format(returned.Source);
                    }
                    reached|=destinationReached;
                }
                if (windows != null)
                    sb.Append(WindowsTrace.Row(ttl, times, hopAddress == null ? null : windows.HopName(topology, source, hopAddress)));
                sb.AppendLine();
                if(reached)
                    return windows == null ? sb.ToString().TrimEnd() : sb.Append("\nTrace complete.").ToString();
            }
            if (windows != null) return sb.Append("\nTrace complete.").ToString();
            sb.AppendLine("Maximum hop count exceeded (16); probes or replies may be blocked by ACL or return path.");
            return sb.ToString().TrimEnd();
        }

        // Passive, synthetic ICMP observation on the resolved first-hop link only.
        // No Ethernet or IP bytes are constructed.
        internal static void ObservePingProbe(TopologyDevice source,NetworkTopologyData topology,
            string destination,bool success,long probeId=0,string? description=null,string protocol="ICMP")
        {
            if(!TopologyHostResolver.TryResolve(source,destination,out destination,out _, topology) || !ParseIp(destination,out uint ip))return;
            // The forwarding path already records local-policy ICMP using its actual egress.
            if(source.Kind=="Router"&&source.Cli.LocalPolicyRouteMap.Length>0)return;
            TopologyHostDiagnostics.ObserveArp(topology,source,destination);
            var paths = DestinationRoutes(source, topology, ip);
            // Packet forwarding already captures multipath egress and return traffic.
            if (paths.Length > 1 && paths[0].Code is not ('C' or 'L')) return;
            var route = paths.FirstOrDefault();
            if(route==null || route.Code == 'L' || string.IsNullOrWhiteSpace(route.Port))return;
            if(route.Code=='i'&&source.Cli.Running.TryGetValue(route.Port,out var initialNic)&&ParseIp(initialNic.Address,out uint local))
                route=FlowRoute(source,topology,new TopologyAccessLists.Packet(local,ip,"icmp",1,0))??route;
            if (probeId > 0) probeId = System.Threading.Interlocked.Increment(ref PingProbes.GetValue(topology, _ => new()).Next);
            uint hop=(route.NextHop!=0 && route.Code!='C' && route.Code!='L')?route.NextHop:ip;
            foreach(var endpoint in topology.Devices.Where(d=>d.Id!=source.Id))
            foreach(var nic in endpoint.Cli.Running)
            {
                if(!ParseIp(nic.Value.Address,out uint address)||address!=hop)continue;
                var path=TopologyVlans.Path(topology,source,route.Port,endpoint,nic.Key);
                if (success && path != null &&
                    TopologySwitchAcl.Mac(source.MacAddressFor(route.Port), out ulong sourceMac) &&
                    TopologySwitchAcl.Mac(endpoint.MacAddressFor(nic.Key), out ulong replyMac))
                {
                    foreach (var edge in path)
                    {
                        TopologyVlans.LearnMac(edge.To, edge.ToPort, edge.Vlan, sourceMac);
                        TopologyVlans.LearnMac(edge.From, edge.FromPort, edge.Vlan, replyMac);
                    }
                }
                // Routed bundles resolve to a physical member with no VLAN.
                if (path == null || !path.Any(e => e.Vlan == 0 || TopologyWireless.WirelessPort(e.FromPort) ||
                    e.Tag > 0 || TopologyLocalSpan.Monitors(e.From, e.FromPort) || TopologyLocalSpan.Monitors(e.To, e.ToPort) ||
                    e.From.Cli.Running.GetValueOrDefault(e.FromPort)?.Trunk == true ||
                    e.To.Cli.Running.GetValueOrDefault(e.ToPort)?.Trunk == true)) continue;
                string sip=source.Cli.Running[route.Port].Address;
                TopologyVlans.Observe(topology,path,protocol,sip,destination,description??"simulated echo request",probeId);
                if(success)TopologyVlans.Observe(topology,path.AsEnumerable().Reverse().Select(e=>new TopologyVlans.Edge(e.To,e.ToPort,e.From,e.FromPort,e.Tag,e.Vlan)).ToList(),"ICMP",destination,sip,"simulated echo reply (first-hop path)",probeId);
                return;
            }
            foreach(var link in topology.Links)
            {
                string peerId,peerPort;
                if(link.FromId==source.Id && link.FromInterface==route.Port)
                {peerId=link.ToId;peerPort=link.ToInterface;}
                else if(link.ToId==source.Id && link.ToInterface==route.Port)
                {peerId=link.FromId;peerPort=link.FromInterface;}
                else continue;
                var peer=topology.Devices.FirstOrDefault(d=>d.Id==peerId);
                if (peer == null || !TopologyLinkRuntime.IsCableOperational(link,source,route.Port,peer,peerPort)) continue;
                if (peer.Kind == "Switch" || peer.Kind == "Layer3Switch")
                {
                    bool resolved = topology.Devices.Where(d => d.Id != source.Id).Any(d => d.Cli.Running.Any(p =>
                        ParseIp(p.Value.Address, out uint address) && address == hop && Up(d, p.Key, topology) &&
                        SameWire(source, route.Port, d, p.Key, topology)));
                    if (!resolved && TopologyFirstHopRedundancy.Resolve(topology, source, route.Port, hop, "").Neighbor == null) continue;
                }
                else if (peer.Cli?.Running == null || !peer.Cli.Running.TryGetValue(peerPort, out var peerIf) ||
                    !Up(peer, peerPort, topology) || !ParseIp(peerIf.Address, out uint peerIp) || peerIp != hop) continue;
                var sourceIp=source.Cli?.Running?.TryGetValue(route.Port,out var srcIf)==true?srcIf.Address:"";
                SimulatedSpanJournal.Observe(topology,source,route.Port,peer,peerPort,
                    protocol,sourceIp,destination,description ?? "simulated echo request",probeId);
                if(success)
                    SimulatedSpanJournal.Observe(topology,peer,peerPort,source,route.Port,
                        "ICMP",destination,sourceIp,"simulated echo reply (first-hop observation)",probeId);
                break;
            }
        }
        // Resolve the IP neighbor used by the simulated host; the physical cable
        // may terminate on an intervening access switch.
        internal static (string SourcePort,string Address,TopologyDevice Peer,string PeerPort,string? VirtualMac)? FirstHop(
            TopologyDevice source,NetworkTopologyData topology,string destination)
        {
            if(!TopologyHostResolver.TryResolve(source,destination,out destination,out _, topology) || !ParseIp(destination,out uint ip))return null;
            var route=Best(source,topology,ip);
            if(route==null || route.Code=='L' || string.IsNullOrEmpty(route.Port))return null;
            uint next=route.NextHop!=0 && route.Code!='C'?route.NextHop:ip;
            var gateway = TopologyFirstHopRedundancy.Resolve(topology, source, route.Port, next, route.NextHopVrf);
            if (gateway.Virtual)
                return gateway.Neighbor == null ? null :
                    (route.Port, Format(next), gateway.Neighbor.Device, gateway.Neighbor.Port, gateway.Neighbor.Mac);

            foreach(var peer in topology.Devices.Where(d=>d.Id!=source.Id))
                foreach(var nic in peer.Cli.Running)
                    if(ParseIp(nic.Value.Address,out uint address) && address==next && Up(peer,nic.Key,topology) &&
                        SameWire(source,route.Port,peer,nic.Key,topology))return (route.Port,Format(next),peer,nic.Key,null);
            return null;
        }
        // UDP event delivery is one way; syslog does not require an acknowledgement.
        internal static bool Datagram(TopologyDevice source,NetworkTopologyData topology,string destination,
            int destinationPort,out TopologyDevice? receiver,out string sourceAddress)
        {
            receiver=null;sourceAddress="";
            if(!ParseIp(destination,out uint target))return false;
            var route=Best(source,topology,target);
            if(route==null||!source.Cli.Running.TryGetValue(route.Port,out var nic)||!ParseIp(nic.Address,out uint local))return false;
            var packet=new TopologyAccessLists.Packet(local,target,"udp",514,destinationPort,"");
            if(!ForwardPacket(source,topology,new HashSet<string>(),0,packet,true,"",out var arrived,out receiver,64,true,"Syslog"))return false;
            sourceAddress=Format(arrived.Source);return true;
        }
        internal static bool ServiceFlow(TopologyDevice source,NetworkTopologyData topology,string destination,string protocol,
            int sourcePort,int destinationPort,Func<TopologyDevice,bool> accepts,out TopologyDevice? server, string observationLabel = "DNS")
        {
            server=null;
            TopologyDhcpServer.Tick(topology);
            if(!ParseIp(destination,out uint target))return false;
            var initial=Best(source,topology,target);
            if(initial==null || !source.Cli.Running.TryGetValue(initial.Port,out var nic)||!ParseIp(nic.Address,out uint local))return false;
            var request=new TopologyAccessLists.Packet(local,target,protocol,sourcePort,destinationPort,"");
            if(!ForwardPacket(source,topology,new HashSet<string>(),0,request,true,"",out var arrived,out server,64,true,observationLabel)||server==null||arrived.DestinationPort!=destinationPort||!accepts(server))return false;
            var reply=new TopologyAccessLists.Packet(arrived.Destination,arrived.Source,protocol,arrived.DestinationPort,arrived.SourcePort,"");
            return ForwardPacket(server,topology,new HashSet<string>(),0,reply,true,"",out var returned,out var receiver,64,true,observationLabel) &&
                receiver?.Id==source.Id && returned.Destination==local && returned.DestinationPort==sourcePort &&
                returned.Source==target && returned.SourcePort==destinationPort;
        }
        internal static TopologyCloudBoundary? CloudRequest(TopologyDevice source,NetworkTopologyData topology,string destination,string protocol,int sourcePort,int destinationPort,bool count)
        {
            TopologyDhcpServer.Tick(topology);
            if(!ParseIp(destination,out uint target))return null;
            var route=Best(source,topology,target);
            if(route==null||!source.Cli.Running.TryGetValue(route.Port,out var nic)||!ParseIp(nic.Address,out uint local))return null;
            using var aq=count?null:TopologyAsaNat.Query(topology);using var pq=count?null:TopologyAsaPolicy.Query(topology);using var nq=TopologyNat.Query(topology,!count);
            var request=new TopologyAccessLists.Packet(local,target,protocol,sourcePort,destinationPort,protocol=="icmp"?"echo":"");
            var boundary=new TopologyCloudBoundary{Local=local,Original=request};
            return ForwardPacket(source,topology,new HashSet<string>(),0,request,count,"",out _,out _,hostBoundary:boundary)&&boundary.Cloud!=null?boundary:null;
        }
        internal static bool CloudResponse(TopologyDevice source,NetworkTopologyData topology,TopologyCloudBoundary boundary)
        {
            var p=boundary.Wire;
            var reply=new TopologyAccessLists.Packet(p.Destination,p.Source,p.Protocol,p.DestinationPort,p.SourcePort,p.Protocol=="icmp"?"echo-reply":"");
            return ForwardPacket(boundary.Cloud!,topology,new HashSet<string>(),0,reply,true,"",out var returned,out var receiver)&&receiver?.Id==source.Id&&returned.Destination==boundary.Local&&returned.DestinationPort==boundary.Original.SourcePort;
        }
        internal static bool CanPing(TopologyDevice source, NetworkTopologyData? topology, string destination, string sourceInterface = "",string vrf="")
            => CanFlow(source,topology,destination,"icmp",0,0,true,sourceInterface,vrf);
        internal static bool CanFlow(TopologyDevice source, NetworkTopologyData? topology, string destination,
            string protocol,int sourcePort,int destinationPort,bool count=false,string sourceInterface="",string vrf="",string? captureLabel=null, Func<TopologyDevice,int,bool>? accepts=null, Ipv4EchoDatagram? datagram=null, int requestTtl=64)
        {
            if (topology != null) TopologyDhcpServer.Tick(topology);
            if (topology == null || vrf.Length==0&&!TopologyHostResolver.TryResolve(source, destination, out destination, out _, topology) || !ParseIp(destination, out var target)) return false;
            // Require both a forward path and a return path to the source IP used by that path.
            var installed = DestinationRoutes(source, topology, target, vrf);
            var initial = installed.FirstOrDefault();
            if (initial == null) return false;
            if (initial.Code == 'L') return accepts?.Invoke(source,destinationPort) ?? true;
            string sourceAddress = "";
            if (source.Cli?.Running != null && source.Cli.Running.TryGetValue(initial.Port, out var outgoing))
                sourceAddress = outgoing.Address;
            if (initial.NextHopVrf.Length > 0)
                sourceAddress = source.Cli!.Running.FirstOrDefault(port =>
                    port.Value.Vrf.Equals(vrf, StringComparison.OrdinalIgnoreCase) && Up(source, port.Key, topology) &&
                    ParseIp(port.Value.Address, out _)).Value?.Address ?? "";
            if(sourceInterface!=""){if(!Up(source,sourceInterface,topology)||!source.Cli!.Running.TryGetValue(sourceInterface,out var specified)||!specified.Vrf.Equals(vrf,StringComparison.OrdinalIgnoreCase))return false;sourceAddress=specified.Address;}
            if (!ParseIp(sourceAddress, out uint sourceIp)) return false;
            using var asaNatQuery=count?null:TopologyAsaNat.Query(topology);
            using var asaQuery=count?null:TopologyAsaPolicy.Query(topology);
            using var natQuery=TopologyNat.Query(topology,!count);
            // ICMP uses a modeled identifier in SourcePort and in the reply's
            // DestinationPort. It is not an ICMP TCP/UDP port on the wire.
            if(protocol=="icmp"&&sourcePort==0)sourcePort=1;
            bool isisFlow=initial.Code=='i';
            bool observe=count&&(captureLabel!=null||vrf.Length>0||isisFlow||installed.Length>1||topology.Devices.Any(d=>d.Kind=="Firewall"&&d.Cli.Asa.Objects.Values.Any(o=>o.Translation.Length>0)));
            string observationLabel = captureLabel ?? (isisFlow ? "IS-IS ECMP" : installed.Length > 1 ? "Multipath" : "ASA NAT");
            var request=new TopologyAccessLists.Packet(sourceIp,target,protocol,sourcePort,destinationPort,"echo");
            if (datagram != null)
            {
                datagram.SourceDeviceId = source.Id;
                datagram.SourceAddress = sourceIp;
            }
            string deliveryVrf = vrf;
            if(!ForwardPacket(source,topology,new HashSet<string>(),0,request,count,"",out var arrived,out var destinationDevice,requestTtl,observe,observationLabel,vrf:vrf,recordDeliveryVrf:value => deliveryVrf = value, datagram:datagram)||destinationDevice==null||accepts?.Invoke(destinationDevice,arrived.DestinationPort)==false)return false;
            var reply=new TopologyAccessLists.Packet(arrived.Destination,arrived.Source,protocol,arrived.DestinationPort,arrived.SourcePort,"echo-reply");
            return ForwardPacket(destinationDevice,topology,new HashSet<string>(),0,reply,count,"",out var returned,out var recipient,64,observe,observationLabel,vrf:deliveryVrf,recordDeliveryVrf:value => deliveryVrf = value,
                datagram:datagram == null ? null : new Ipv4EchoDatagram(datagram.Size, false))&&
                deliveryVrf.Equals(vrf, StringComparison.OrdinalIgnoreCase) && recipient?.Id==source.Id &&
                returned.Destination==sourceIp && returned.DestinationPort==sourcePort &&
                (accepts==null || returned.Source==target && returned.SourcePort==destinationPort);
        }
    }
}




