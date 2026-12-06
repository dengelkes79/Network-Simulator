using System;
using System.Collections.Generic;
using System.Linq;
using System.Numerics;

namespace CertExamStudio_V2._0;

public sealed partial class TopologyCliEngine
{
    private static readonly string[][] OspfMatchForms = {
        new[]{"internal"},new[]{"external"},new[]{"external","1"},new[]{"external","2"},
        new[]{"internal","external"},new[]{"internal","external","1"},new[]{"internal","external","2"},
        new[]{"external","1","external","2"},new[]{"internal","external","1","external","2"}
    };
    private IEnumerable<string[]> RedistributionGrammar(int mode)
    {
        if (_device.Kind == "Router" && !IsNxos)
        {
            if (mode == 1)
            {
                yield return new[]{"show","ipv6","policy"};
                yield return new[]{"show","ip","policy"};
                yield return new[]{"show","ip","local","policy"};
            }
            if (mode == 2)
            {
                yield return new[]{"ip","local","policy","route-map","<name>"};
                yield return new[]{"no","ip","local","policy","route-map","<name>"};
                yield return new[]{"no","ip","local","policy","route-map"};
            }
            if (mode == 3)
            {
                yield return new[]{"ipv6","policy","route-map","<name>"};
                yield return new[]{"no","ipv6","policy","route-map"};
                yield return new[]{"no","ipv6","policy","route-map","<name>"};
                yield return new[]{"ip","policy","route-map","<name>"};
                yield return new[]{"no","ip","policy","route-map","<name>"};
                yield return new[]{"no","ip","policy","route-map"};
            }
            if (mode == 10)
            {
                yield return new[]{"match","ipv6","address","<name>"};
                yield return new[]{"no","match","ipv6","address"};
                yield return new[]{"set","ipv6","next-hop","<ipv6-address>"};
                yield return new[]{"no","set","ipv6","next-hop"};
                yield return new[]{"match","ip","address","<name>"};
                yield return new[]{"no","match","ip","address","<name>"};
                yield return new[]{"no","match","ip","address"};
                yield return new[]{"set","ip","default","next-hop","<ipv4>"};
                yield return new[]{"no","set","ip","default","next-hop","<ipv4>"};
                yield return new[]{"no","set","ip","default","next-hop"};
                yield return new[]{"set","ip","next-hop","<ipv4>"};
                yield return new[]{"set","ip","next-hop","recursive","<ipv4>"};
                yield return new[]{"no","set","ip","next-hop","recursive","<ipv4>"};
                yield return new[]{"no","set","ip","next-hop","recursive"};
                foreach (var action in new[] { new[] { "set", "interface" }, new[] { "set", "default", "interface" } })
                {
                    yield return action.Prepend("no").ToArray();
                    for (int count = 1; count <= Math.Max(1, InterfaceOptions("").Length + 1); count++)
                    {
                        var rule = action.Concat(Enumerable.Repeat("<interface>", count)).ToArray();
                        yield return rule;
                        yield return rule.Prepend("no").ToArray();
                    }
                }
                yield return new[]{"set","ip","next-hop","verify-availability","<ipv4>","<number>","track","<number>"};
                yield return new[]{"no","set","ip","next-hop","verify-availability","<ipv4>","<number>","track","<number>"};
                yield return new[]{"no","set","ip","next-hop","<ipv4>"};
                yield return new[]{"no","set","ip","next-hop"};
            }
        }
        if (mode == 2)
            foreach (string action in new[]{"permit","deny"})
                foreach (string bound in new[]{"ge","le"})
                    yield return new[]{"ip","prefix-list","<name>","seq","<seq>",action,"<prefix>",bound,"<length>"};
        if (mode == 9 && !IsNxos)
        {
            yield return new[]{"redistribute","rip","route-map","<name>"};
            yield return new[]{"no","redistribute","rip"};
            yield return new[]{"redistribute","isis","<tag>","route-map","<name>"};
            yield return new[]{"no","redistribute","isis","<tag>"};
        }
        if (mode == 9)
            foreach (bool no in new[] { false, true })
            {
                string[] start = no ? new[]{"no","redistribute","ospf","<process>"} : new[]{"redistribute","ospf","<process>"};
                yield return start;
                yield return start.Concat(new[]{"route-map","<name>"}).ToArray();
                foreach (var form in OspfMatchForms)
                {
                    var match = start.Concat(new[]{"match"}).Concat(form).ToArray();
                    yield return match;
                    if (!no) yield return match.Concat(new[]{"route-map","<name>"}).ToArray();
                }
            }
        if (mode == 10)
        {
            for (int n = 1; n <= 8; n++) yield return new[]{"match","tag"}.Concat(Enumerable.Repeat("<tag>", n)).ToArray();
            yield return new[]{"no","match","tag"};
            yield return new[]{"set","tag","<tag>"}; yield return new[]{"no","set","tag"};
            yield return new[]{"set","metric","<metric>"}; yield return new[]{"no","set","metric"};
            yield return new[]{"set","metric-type","type-1"}; yield return new[]{"set","metric-type","type-2"};
            yield return new[]{"no","set","metric-type"};
        }
        if (mode >= 1)
        {
            string[] start = mode == 1 ? Array.Empty<string>() : new[]{"do"};
            yield return start.Concat(new[]{"show","ip","ospf","database","nssa-external"}).ToArray();
            yield return start.Concat(new[]{"show","ip","ospf","database","nssa-external","<prefix>"}).ToArray();
            yield return start.Concat(new[]{"show","ip","ospf","database","external"}).ToArray();
            yield return start.Concat(new[]{"show","ip","ospf","database","external","<prefix>"}).ToArray();
        }
    }
    private bool ExecuteIpv4Policy(string[] tokens, out string response)
    {
        response = "";
        if (_device.Kind != "Router" || IsNxos) return false;
        bool remove = tokens[0] == "no";
        var args = remove ? tokens.Skip(1).ToArray() : tokens;
        if (_mode == 1 && args.SequenceEqual(new[]{"show","ip","policy"}))
        {
            response = "Interface              Route map";
            foreach (var pair in _state.Running.Where(p=>p.Value.IpPolicyRouteMap.Length>0).OrderBy(p=>p.Key))
                response += $"\n{pair.Key,-22} {pair.Value.IpPolicyRouteMap}";
            return true;
        }

        if (_mode == 1 && !remove && args.SequenceEqual(new[]{"show","ip","local","policy"}))
        {
            response = _state.LocalPolicyRouteMap.Length == 0 ? "Local policy routing is not enabled." :
                $"Local policy routing is enabled, using route map {_state.LocalPolicyRouteMap}";
            return true;
        }

        if (_mode == 2 && args.Take(4).SequenceEqual(new[]{"ip","local","policy","route-map"}))
        {
            if (!remove && args.Length == 5) _state.LocalPolicyRouteMap = args[4];
            else if (remove && (args.Length == 4 || args.Length == 5 &&
                _state.LocalPolicyRouteMap.Equals(args[4],StringComparison.OrdinalIgnoreCase))) _state.LocalPolicyRouteMap = "";
            else return remove && args.Length == 5;
            ConfigurationChanged?.Invoke();
            return true;
        }

        if (_mode == 3 && args.Take(3).SequenceEqual(new[]{"ip","policy","route-map"}))
        {
            if (!_state.Running.TryGetValue(_iface,out var iface)) return false;
            if (!remove && args.Length == 4) iface.IpPolicyRouteMap = args[3];
            else if (remove && (args.Length == 3 || args.Length == 4 &&
                iface.IpPolicyRouteMap.Equals(args[3],StringComparison.OrdinalIgnoreCase))) iface.IpPolicyRouteMap = "";
            else if (!remove || args.Length != 4) return false;
            ConfigurationChanged?.Invoke();
            return true;
        }

        if (_mode != 10) return false;
        var entry = _state.RouteMaps.FirstOrDefault(m =>
            m.Name.Equals(_routeMapName, StringComparison.OrdinalIgnoreCase) && m.Sequence == _routeMapSequence);
        if (entry == null) return false;

        bool defaultInterface = args.Take(3).SequenceEqual(new[] { "set", "default", "interface" });
        if (defaultInterface || args.Take(2).SequenceEqual(new[] { "set", "interface" }))
        {
            int offset = defaultInterface ? 3 : 2;
            if (!remove && args.Length == offset) return false;
            var ports = new List<string>();
            for (int i = offset; i < args.Length; i++)
            {
                string token = args[i];
                if (i + 1 < args.Length && char.IsDigit(args[i + 1][0]))
                    token += args[++i];
                var matches = token.Equals("Null0", StringComparison.OrdinalIgnoreCase)
                    ? new[] { "Null0" } : InterfaceOptions(token);
                if (matches.Length != 1)
                {
                    response = matches.Length == 0 ? "% Invalid policy interface." : "% Ambiguous policy interface.";
                    return true;
                }
                if (!ports.Contains(matches[0], StringComparer.OrdinalIgnoreCase)) ports.Add(matches[0]);
            }
            var configured = defaultInterface ? entry.PolicyDefaultInterfaces : entry.PolicyInterfaces;
            if (!remove || ports.Count == 0) configured.Clear();
            if (remove) configured.RemoveAll(port => ports.Contains(port, StringComparer.OrdinalIgnoreCase));
            else configured.AddRange(ports);
            ConfigurationChanged?.Invoke();
            return true;
        }

        if (args.Take(4).SequenceEqual(new[] { "set", "ip", "next-hop", "recursive" }))
        {
            if (args.Length != 5 && !(remove && args.Length == 4)) return false;
            string address = "";
            if (args.Length == 5)
            {
                if (!TopologyStaticRouting.ParseIp(args[4], out uint recursiveHop) || recursiveHop == 0 || (recursiveHop >> 24) >= 224)
                {
                    response = "% Specify a unicast IPv4 recursive next hop.";
                    return true;
                }
                address = TopologyStaticRouting.Format(recursiveHop);
            }
            if (remove && address.Length > 0 && entry.PolicyRecursiveNextHop != address) return true;
            entry.PolicyRecursiveNextHop = remove ? "" : address;
            ConfigurationChanged?.Invoke();
            return true;
        }
        if (args.Length < 3) return false;
        if (args.Take(4).SequenceEqual(new[]{"set","ip","default","next-hop"}))
        {
            if (args.Length != 5 && !(remove && args.Length == 4)) return false;
            string address = args.Length == 5 ? args[4] : "";
            if (!remove && (!TopologyStaticRouting.ParseIp(address,out uint defaultHop) || defaultHop == 0 || (defaultHop>>24)>=224))
            {
                response = "% Specify a unicast IPv4 default next hop.";
                return true;
            }
            if (remove && address.Length>0 && entry.PolicyDefaultNextHop!=address) return true;
            entry.PolicyDefaultNextHop = remove ? "" : address;
            ConfigurationChanged?.Invoke();
            return true;
        }
        bool tracked = args.Length == 8 && args[3] == "verify-availability";
        if (!tracked && args.Length > 4) return false;
        bool matchAcl = args.Take(3).SequenceEqual(new[]{"match","ip","address"}) &&
            (args.Length == 3 || args[3] != "prefix-list");
        bool setHop = args.Take(3).SequenceEqual(new[]{"set","ip","next-hop"});
        if (tracked && !setHop || !matchAcl && !setHop || !remove && args.Length != 4 && !tracked) return false;
        var map = entry;
        int track = 0, sequence = 0;
        if (tracked && (!int.TryParse(args[5],out sequence) || sequence is < 1 or > 65535 ||
            args[6] != "track" || !int.TryParse(args[7],out track) || track is < 1 or > 65535))
        {
            response = "% Specify a valid sequence and track ID.";
            return true;
        }
        string value = tracked ? args[4] : args.Length == 4 ? args[3] : "";
        if (setHop && (!remove || tracked) && (!TopologyStaticRouting.ParseIp(value,out uint hop) || hop == 0 || (hop>>24) >= 224))
        {
            response = "% Specify a unicast IPv4 next hop.";
            return true;
        }
        if (matchAcl)
        {
            if (remove && value.Length > 0 && !map.MatchPacketAcl.Equals(value,StringComparison.OrdinalIgnoreCase)) return true;
            map.MatchPacketAcl = remove ? "" : value;
        }
        else if (tracked)
        {
            var candidate = new TopologyTrackedPolicyNextHop(value,track);
            if (remove && !map.OrderedTrackedNextHops().Any(p=>p.Key==sequence && p.Value==candidate)) return true;
            if (map.PolicyNextHopTrack > 0)
                foreach (var trackedEntry in map.OrderedTrackedNextHops().ToArray())
                    map.TrackedPolicyNextHops[trackedEntry.Key] = trackedEntry.Value;
            map.PolicyNextHop = "";
            map.PolicyNextHopTrack = 0;
            if (remove) map.TrackedPolicyNextHops.Remove(sequence);
            else map.TrackedPolicyNextHops[sequence] = candidate;
        }
        else
        {
            if (remove && value.Length > 0 && !map.PolicyNextHop.Equals(value,StringComparison.OrdinalIgnoreCase)) return true;
            map.PolicyNextHop = remove ? "" : value;
            map.PolicyNextHopTrack = 0;
            map.TrackedPolicyNextHops.Clear();
        }
        ConfigurationChanged?.Invoke();
        return true;
    }

    private bool ExecuteIpv6Policy(string[] tokens, out string response)
    {
        response = "";
        if (_device.Kind != "Router" || IsNxos) return false;
        if (_mode == 1 && tokens is ["show", "ipv6", "policy"])
        {
            response = string.Join("\n", _state.Running.Where(pair => pair.Value.Ipv6PolicyRouteMap.Length != 0)
                .OrderBy(pair => pair.Key)
                .Select(pair => $"{pair.Key,-22} {pair.Value.Ipv6PolicyRouteMap}")
                .DefaultIfEmpty("No IPv6 policy route maps applied."));
            return true;
        }

        bool remove = tokens[0] == "no";
        var words = remove ? tokens[1..] : tokens;
        if (_mode == 3 && words is ["ipv6", "policy", "route-map", ..])
        {
            if (!_state.Running.TryGetValue(_iface, out var port)) return false;
            if (remove && words.Length == 4 && !port.Ipv6PolicyRouteMap.Equals(words[3], StringComparison.OrdinalIgnoreCase))
                return true;
            port.Ipv6PolicyRouteMap = remove ? "" : words[3];
        }
        else if (_mode == 10 && (words is ["match", "ipv6", "address", ..] or ["set", "ipv6", "next-hop", ..])
            && words.Length == (remove ? 3 : 4))
        {
            var entry = _state.RouteMaps.FirstOrDefault(map =>
                map.Name.Equals(_routeMapName, StringComparison.OrdinalIgnoreCase) && map.Sequence == _routeMapSequence);
            if (entry == null) return false;
            if (words[0] == "match") entry.MatchIpv6PacketAcl = remove ? "" : words[3];
            else if (remove) entry.PolicyIpv6NextHop = "";
            else if (TopologyIpv6StaticForwarding.StaticNextHop(words[3], out var address) && !address.IsIPv6LinkLocal)
                entry.PolicyIpv6NextHop = address.ToString();
            else
            {
                response = "% Specify a global IPv6 unicast policy next hop.";
                return true;
            }
        }
        else return false;

        ConfigurationChanged?.Invoke();
        return true;
    }

    private bool ExecuteRedistribution(string[] tokens, string command, out string response)
    {
        response = "";
        if (ExecuteIpv6Policy(tokens, out response) || ExecuteIpv4Policy(tokens, out response)) return true;
        bool removeBgpImport = tokens[0] == "no";
        int isisOffset = removeBgpImport ? 1 : 0;
        if (_mode == 9 && !IsNxos && tokens.Length >= isisOffset + 2 &&
            tokens[isisOffset] == "redistribute" && tokens[isisOffset + 1] == "rip")
        {
            if (removeBgpImport && tokens.Length == 3)
                _state.RoutingFeatures.BgpRipImport = null;
            else if (!removeBgpImport && tokens.Length == 4 && tokens[2] == "route-map")
                _state.RoutingFeatures.BgpRipImport = new() { RouteMap = tokens[3] };
            else { response = "% Use redistribute rip route-map <name> or no redistribute rip."; return true; }
            ConfigurationChanged?.Invoke();
            return true;
        }
        if (_mode == 9 && !IsNxos && tokens.Length >= isisOffset + 2 &&
            tokens[isisOffset] == "redistribute" && tokens[isisOffset + 1] == "isis")
        {
            if (removeBgpImport ? tokens.Length != 4 : tokens.Length != 5 || tokens[3] != "route-map")
            {
                response = "% Use redistribute isis <tag> route-map <name> or no redistribute isis <tag>.";
                return true;
            }
            var features = _state.RoutingFeatures;
            string tag = tokens[isisOffset + 2];
            if (!removeBgpImport)
                features.BgpIsisImport = new() { IsisTag = tag, RouteMap = tokens[4] };
            else if (features.BgpIsisImport?.IsisTag.Equals(tag, StringComparison.OrdinalIgnoreCase) == true)
                features.BgpIsisImport = null;
            ConfigurationChanged?.Invoke();
            return true;
        }
        var args = tokens[0] == "do" ? tokens.Skip(1).ToArray() : tokens;
        if (args.Length >= 5 && string.Join(" ", args.Take(4)) == "show ip ospf database" && args[4] is "external" or "nssa-external")
        {
            response = _topology == null ? "% Topology unavailable." : string.Join("\n", TopologyOspfRouting.External(_device, _topology, database: true)
                .Where(r=>r.LsaType==(args[4]=="nssa-external"?7:5))
                .Where(r => args.Length == 5 || args[5] == TopologyStaticRouting.Format(r.Network) || args[5] == TopologyStaticRouting.Format(r.Network)+"/"+BitOperations.PopCount(r.Mask))
                .Select(r => $"External {TopologyStaticRouting.Format(r.Network)}/{BitOperations.PopCount(r.Mask)} Type {r.Type}, Metric {r.Metric - (r.Type == 1 ? r.InternalCost : 0)}, Tag {r.Tag}, ASBR {r.AsbrId}, LSA {r.LsaType}{(r.LsaType==7?$", Area {r.Area}":"")}, Forward address {r.ForwardAddress}{(r.Translator!=""?$", Translator {r.Translator}":"")}").Distinct());
            if (response.Length == 0) response = "No matching external routes.";
            return true;
        }
        if (_mode == 9 && ((tokens.Length >= 3 && tokens[0] == "redistribute" && tokens[1] == "ospf") ||
            (tokens.Length >= 4 && tokens[0] == "no" && tokens[1] == "redistribute" && tokens[2] == "ospf")))
        {
            bool no = tokens[0] == "no"; int offset = no ? 1 : 0;
            if (!int.TryParse(tokens[offset+2], out int process) || process < 1 || process > 65535)
            { response = "% Invalid OSPF process ID."; return true; }
            if ((!no && _state.OspfEnabled && _state.OspfProcessId != process) || (no && _state.BgpRedistributeOspfProcess != process))
            { response = "% OSPF source process is not configured or redistributed."; return true; }
            var policy = _state.BgpOspfPolicy.Clone();
            int at = offset+3;
            if (no && tokens.Length == at) { _state.BgpRedistributeOspfProcess = 0; _state.BgpOspfPolicy = new(); }
            else
            {
                if (at < tokens.Length && tokens[at] == "match")
                {
                    int bits = 0; at++;
                    while (at < tokens.Length && tokens[at] != "route-map")
                    {
                        if (tokens[at++] == "internal") bits |= 1;
                        else if (at < tokens.Length && (tokens[at] == "1" || tokens[at] == "2")) bits |= tokens[at++] == "1" ? 2 : 4;
                        else bits |= 6;
                    }
                    if (!policy.ExplicitMatch) policy.RouteTypes = 0;
                    policy.RouteTypes = no ? policy.RouteTypes & ~bits : policy.RouteTypes | bits;
                    policy.ExplicitMatch = policy.RouteTypes != 0;
                    if (!policy.ExplicitMatch) policy.RouteTypes = 1;
                }
                if (at < tokens.Length && tokens[at] == "route-map")
                {
                    string name = tokens[at+1];
                    // A not-yet-created reference is accepted and fails closed until defined.
                    if (no && !policy.RouteMap.Equals(name, StringComparison.OrdinalIgnoreCase))
                    { response = "% Route-map is not applied to this redistribution."; return true; }
                    policy.RouteMap = no ? "" : name;
                }
                _state.BgpRedistributeOspfProcess = process; _state.BgpOspfPolicy = policy;
            }
            ConfigurationChanged?.Invoke(); return true;
        }
        if (_mode != 10 || !(tokens[0] == "set" || tokens[0] == "match" && tokens[1] == "tag" ||
            tokens[0] == "no" && (tokens[1] == "set" || tokens[1] == "match" && tokens[2] == "tag"))) return false;
        var map = _state.RouteMaps.FirstOrDefault(m => m.Name.Equals(_routeMapName, StringComparison.OrdinalIgnoreCase) && m.Sequence == _routeMapSequence);
        if (map == null) { response = "% No active route-map sequence."; return true; }
        bool remove = tokens[0] == "no"; int shift = remove ? 1 : 0; string field = tokens[shift+1];
        if (tokens[shift] == "match")
        {
            var values = new List<uint>();
            if (!remove) foreach (string value in tokens.Skip(2))
                if (uint.TryParse(value, out uint tag)) values.Add(tag);
                else { response = "% Tag must be from 0 to 4294967295."; return true; }
            map.MatchTags = values.Distinct().ToList();
        }
        else if (field == "tag")
        {
            if (!remove && !uint.TryParse(tokens[2], out _)) { response = "% Invalid route tag."; return true; }
            map.SetTag = remove ? null : uint.Parse(tokens[2]);
        }
        else if (field == "metric")
        {
            if (!remove && (!int.TryParse(tokens[2], out int metric) || metric < 1 || metric > 16777214))
            { response = "% Metric must be from 1 to 16777214."; return true; }
            map.SetMetric = remove ? null : int.Parse(tokens[2]);
            map.SetEigrpMetric=null;
        }
        else if (field == "metric-type") map.SetMetricType = remove ? null : tokens[2] == "type-1" ? 1 : 2;
        else return false;
        ConfigurationChanged?.Invoke(); return true;
    }
}

