using System;
using System.Collections.Generic;
using System.Linq;
using System.Runtime.CompilerServices;
using System.Text;

namespace CertExamStudio_V2._0;

public sealed record TopologyGatewayGroup
{
    public string Interface { get; init; } = "";
    public string Protocol { get; init; } = "";
    public int Group { get; init; }
    public string Address { get; init; } = "";
    public int Priority { get; init; } = 100;
    public bool? Preempt { get; init; }
    public int Weight { get; init; } = 100;
    public int Lower { get; init; } = 1;
    public int Upper { get; init; } = 100;
    public string LoadBalancing { get; init; } = "round-robin";
    public Dictionary<int, int> Tracks { get; init; } = new();
}

internal static class TopologyFirstHopRedundancy
{
    internal sealed record NextHop(TopologyDevice Device, string Port, string Mac);
    private sealed record Member(TopologyDevice Device, TopologyGatewayGroup Config, uint Address, string Vrf)
    {
        internal (string, string) Id => (Device.Id, Config.Interface);
    }
    private sealed class Segment
    {
        internal HashSet<(string, string)> Members = new();
        internal (string, string) Active;
        internal Dictionary<(string, string), int> Slots = new();
        internal HashSet<(string, string)> EligibleForwarders = new();
        internal Dictionary<string, int> Clients = new(StringComparer.OrdinalIgnoreCase);
        internal int NextClient;
        internal Dictionary<int, int> WeightCredit = new();
    }
    private readonly record struct Domain(string Protocol, int Group, uint VirtualIp, string Vrf);
    private static readonly ConditionalWeakTable<NetworkTopologyData, Dictionary<Domain, List<Segment>>> States = new();

    private static IEnumerable<(Domain Domain, Member Member)> Candidates(NetworkTopologyData topology)
    {
        foreach (var device in topology.Devices)
        foreach (var config in device.Cli.RoutingFeatures.GatewayGroups)
        {
            if (!device.Cli.Running.TryGetValue(config.Interface, out var nic) ||
                device.Cli.IsBooting || device.Kind == "Layer3Switch" && !device.Cli.IpRouting ||
                !TopologyStaticRouting.Up(device, config.Interface, topology) ||
                !TopologyStaticRouting.ParseIp(nic.Address, out uint address) ||
                !TopologyStaticRouting.ParseMask(nic.Mask, out uint mask) ||
                !TopologyDhcpServer.Unicast(config.Address, out uint vip) ||
                (vip & mask) != (address & mask) || mask < 0xfffffffe && (vip & ~mask) == 0 ||
                mask < 0xfffffffe && (vip & ~mask) == ~mask ||
                vip == address && config.Protocol != "vrrp") continue;
            yield return (new(config.Protocol, config.Group, vip, nic.Vrf.ToUpperInvariant()), new(device, config, address, nic.Vrf));
        }
    }

    internal static void Tick(NetworkTopologyData topology)
    {
        // Evaluate unobserved failures as well so a recovered non-preempting
        // router does not regain its old role simply because nobody sent a probe.
        var candidates = Candidates(topology).ToArray();
        foreach (var group in candidates.GroupBy(x => x.Domain))
        {
            var pending = group.Select(x => x.Member).ToList();
            while (pending.Count > 0)
            {
                var first = pending[0];
                var members = pending.Where(m => Reachable(topology, first.Device, first.Config.Interface, m)).ToArray();
                Elect(topology, group.Key, members);
                pending.RemoveAll(m => members.Contains(m));
            }
        }
        if (!States.TryGetValue(topology, out var states)) return;
        var current = candidates.Select(x => x.Domain).ToHashSet();
        foreach (var domain in states.Keys.Where(key => !current.Contains(key)).ToArray()) states.Remove(domain);
    }

    private static bool Reachable(NetworkTopologyData topology, TopologyDevice device, string port, Member member)
        => device.Id == member.Device.Id && port == member.Config.Interface ||
           TopologyPingSimulator.CanReachLayer2(topology, device, port, member.Device, member.Config.Interface);

    private static int TrackedValue(NetworkTopologyData topology, Member member, int configured)
        => (int)Math.Max(0, configured - member.Config.Tracks.Where(track =>
            !TopologyIpSla.TrackState(member.Device, topology, track.Key)).Sum(track => (long)track.Value));

    private static int Priority(NetworkTopologyData topology, Domain domain, Member member)
        => domain.Protocol == "vrrp" && domain.VirtualIp == member.Address ? 255 :
            domain.Protocol == "glbp" ? member.Config.Priority : TrackedValue(topology, member, member.Config.Priority);

    private static Segment Elect(NetworkTopologyData topology, Domain domain, Member[] members)
    {
        var state = States.GetOrCreateValue(topology);
        if (!state.TryGetValue(domain, out var segments)) state[domain] = segments = new();
        var ids = members.Select(m => m.Id).ToHashSet();
        var old = segments.Where(s => s.Members.Overlaps(ids))
            .OrderByDescending(s => s.Members.Count(ids.Contains)).FirstOrDefault();
        var ranked = members.OrderByDescending(m => Priority(topology, domain, m))
            .ThenByDescending(m => m.Address).ThenBy(m => m.Device.Id, StringComparer.Ordinal).ToArray();
        var best = ranked[0];
        var incumbent = old == null ? null : ranked.FirstOrDefault(m => m.Id == old.Active);
        bool preempt = best.Config.Preempt ?? domain.Protocol == "vrrp";
        bool owner = domain.Protocol == "vrrp" && best.Address == domain.VirtualIp;
        var active = incumbent == null || owner ||
            preempt && Priority(topology, domain, best) > Priority(topology, domain, incumbent) ? best : incumbent;

        var segment = old != null && old.Members.SetEquals(ids) ? old : new Segment
        {
            Members = ids,
            Slots = old == null ? new() : new(old.Slots),
            Clients = old == null ? new(StringComparer.OrdinalIgnoreCase) : new(old.Clients, StringComparer.OrdinalIgnoreCase),
            EligibleForwarders = old == null ? new() : new(old.EligibleForwarders),
            NextClient = old?.NextClient ?? 0,
            WeightCredit = old == null ? new() : new(old.WeightCredit)
        };
        if (old != segment)
        {
            // Keep the remaining sides of a partition independent. A later
            // observation on the other side can retain its own host bindings.
            foreach (var previous in segments) previous.Members.ExceptWith(ids);
            segments.RemoveAll(previous => previous.Members.Count == 0);
            segments.Add(segment);
        }
        if (segment.Active != active.Id)
        {
            segment.Active = active.Id;
            ProtocolEventJournal.Record(topology, active.Device, "FHRP",
                $"{(domain.Protocol == "standby" ? "HSRP" : domain.Protocol.ToUpperInvariant())} group {domain.Group} {TopologyStaticRouting.Format(domain.VirtualIp)} active on {active.Config.Interface}");
        }
        if (domain.Protocol == "glbp") RefreshForwarders(topology, domain, segment, ranked);
        return segment;
    }

    private static void RefreshForwarders(NetworkTopologyData topology, Domain domain, Segment segment, Member[] ranked)
    {
        var configured = topology.Devices.SelectMany(device => device.Cli.RoutingFeatures.GatewayGroups
            .Where(group => group.Protocol == domain.Protocol && group.Group == domain.Group &&
                group.Address == TopologyStaticRouting.Format(domain.VirtualIp))
            .Select(group => (device.Id, group.Interface))).ToHashSet();
        foreach (var id in segment.Slots.Keys.Where(id => !configured.Contains(id)).ToArray())
        {
            int slot = segment.Slots[id];
            segment.Slots.Remove(id);
            foreach (string client in segment.Clients.Where(entry => entry.Value == slot).Select(entry => entry.Key).ToArray())
                segment.Clients.Remove(client);
        }
        foreach (var member in ranked)
        {
            if (!segment.Slots.ContainsKey(member.Id) && segment.Slots.Count < 4)
            {
                int slot = Enumerable.Range(1, 4).First(number => !segment.Slots.ContainsValue(number));
                segment.Slots.Add(member.Id, slot);
            }
            int weight = TrackedValue(topology, member, member.Config.Weight);
            if (weight < member.Config.Lower) segment.EligibleForwarders.Remove(member.Id);
            else if (weight >= member.Config.Upper || member.Config.Tracks.Count == 0)
                segment.EligibleForwarders.Add(member.Id);
        }
    }

    private static string Mac(Domain domain) => domain.Protocol == "standby"
        ? $"00:00:0c:07:ac:{domain.Group:x2}" : $"00:00:5e:00:01:{domain.Group:x2}";

    private static string GlbpMac(Domain domain, int slot)
        => $"00:07:b4:{domain.Group >> 8:x2}:{domain.Group & 255:x2}:{slot:x2}";

    private static NextHop? SelectForwarder(NetworkTopologyData topology, Domain domain, Segment segment,
        Member[] members, Member active, string client)
    {
        var eligible = members.Where(m => segment.Slots.ContainsKey(m.Id) && segment.EligibleForwarders.Contains(m.Id))
            .OrderBy(m => segment.Slots[m.Id]).ToArray();
        if (eligible.Length == 0) return null;
        if (!segment.Clients.TryGetValue(client, out int slot))
        {
            if (active.Config.LoadBalancing == "none")
            {
                var primary = eligible.FirstOrDefault(m => m.Id == active.Id) ?? eligible[0];
                slot = segment.Slots[primary.Id];
            }
            else if (active.Config.LoadBalancing == "host-dependent")
            {
                uint hash = 2166136261;
                foreach (char c in client) hash = unchecked((hash ^ c) * 16777619);
                slot = segment.Slots[eligible[hash % (uint)eligible.Length].Id];
            }
            else if (active.Config.LoadBalancing == "weighted")
            {
                var weights = eligible.ToDictionary(m => segment.Slots[m.Id], m => TrackedValue(topology, m, m.Config.Weight));
                foreach (var entry in weights)
                    segment.WeightCredit[entry.Key] = segment.WeightCredit.GetValueOrDefault(entry.Key) + entry.Value;
                slot = weights.Keys.OrderByDescending(number => segment.WeightCredit[number]).ThenBy(number => number).First();
                segment.WeightCredit[slot] -= weights.Values.Sum();
            }
            else
            {
                slot = segment.Slots[eligible[segment.NextClient++ % eligible.Length].Id];
                if (segment.NextClient == int.MaxValue) segment.NextClient = 0;
            }
            if (segment.Clients.Count >= 1024) segment.Clients.Remove(segment.Clients.Keys.First());
            segment.Clients[client] = slot;
        }
        var forwarder = eligible.FirstOrDefault(m => segment.Slots[m.Id] == slot) ?? eligible[0];
        return new(forwarder.Device, forwarder.Config.Interface, GlbpMac(domain, slot));
    }

    internal static (bool Virtual, NextHop? Neighbor) Resolve(NetworkTopologyData topology, TopologyDevice source,
        string port, uint address, string vrf)
    {
        var group = Candidates(topology).Where(x => x.Domain.VirtualIp == address &&
            x.Domain.Vrf.Equals(vrf, StringComparison.OrdinalIgnoreCase) && Reachable(topology, source, port, x.Member))
            .GroupBy(x => x.Domain).ToArray();
        if (group.Length != 1) return (group.Length != 0, null);
        var domain = group[0].Key;
        var members = group[0].Select(x => x.Member).ToArray();
        var segment = Elect(topology, domain, members);
        var active = members.Single(m => m.Id == segment.Active);
        return (true, domain.Protocol == "glbp" ?
            SelectForwarder(topology, domain, segment, members, active, source.MacAddressFor(port)) :
            new(active.Device, active.Config.Interface, Mac(domain)));
    }

    internal static string Show(NetworkTopologyData topology, TopologyDevice device, string protocol)
    {
        var lines = new List<string>();
        foreach (var cfg in device.Cli.RoutingFeatures.GatewayGroups.Where(g => g.Protocol == protocol))
        {
            var candidate = Candidates(topology).FirstOrDefault(x => x.Member.Device == device && x.Member.Config == cfg);
            if (candidate.Member == null) { lines.Add($"{cfg.Interface} group {cfg.Group}: Init, virtual IP {cfg.Address}"); continue; }
            var domain = candidate.Domain;
            var members = Candidates(topology).Where(x => x.Domain == domain && Reachable(topology, device, cfg.Interface, x.Member))
                .Select(x => x.Member).ToArray();
            var segment = Elect(topology, domain, members);
            var active = members.Single(m => m.Id == segment.Active);
            string role = active.Device == device && active.Config.Interface == cfg.Interface ?
                protocol == "vrrp" ? "Master" : protocol == "glbp" ? "Active (AVG)" : "Active" :
                protocol == "vrrp" ? "Backup" : "Standby";
            lines.Add($"{cfg.Interface} group {cfg.Group}: {role}, virtual IP {cfg.Address}, priority {Priority(topology, domain, candidate.Member)}");
            lines.Add($"  {(protocol == "vrrp" ? "Master" : "Active")} router {active.Device.DisplayHostname} ({TopologyStaticRouting.Format(active.Address)})");
            if (protocol != "glbp") { lines.Add($"  Virtual MAC {Mac(domain)}"); continue; }
            var eligible = members.Where(m => segment.Slots.ContainsKey(m.Id) && segment.EligibleForwarders.Contains(m.Id))
                .OrderBy(m => segment.Slots[m.Id]).ToArray();
            lines.Add($"  Load balancing {active.Config.LoadBalancing}, weighting {TrackedValue(topology, candidate.Member, cfg.Weight)}");
            foreach (var slot in segment.Slots.Values.OrderBy(slot => slot))
            {
                var forwarder = eligible.FirstOrDefault(m => segment.Slots[m.Id] == slot) ?? eligible.FirstOrDefault();
                lines.Add($"  Forwarder {slot}: {GlbpMac(domain, slot)}, active {(forwarder?.Device.DisplayHostname ?? "none")}");
            }
        }
        return lines.Count == 0 ? "No matching first-hop redundancy groups." : string.Join("\n", lines);
    }

    internal static void Append(StringBuilder text, IEnumerable<TopologyGatewayGroup> groups)
    {
        foreach (var group in groups)
        {
            string prefix = $"\n {group.Protocol} {group.Group}";
            if (group.Address.Length > 0) text.Append(prefix).Append(" ip ").Append(group.Address);
            if (group.Priority != 100) text.Append(prefix).Append(" priority ").Append(group.Priority);
            if (group.Preempt.HasValue) text.Append("\n ").Append(group.Preempt.Value ? "" : "no ").Append(group.Protocol).Append(' ').Append(group.Group).Append(" preempt");
            if (group.Protocol == "glbp" && (group.Weight != 100 || group.Lower != 1 || group.Upper != 100))
                text.Append(prefix).Append($" weighting {group.Weight} lower {group.Lower} upper {group.Upper}");
            if (group.Protocol == "glbp" && group.LoadBalancing == "none")
                text.Append($"\n no glbp {group.Group} load-balancing");
            else if (group.Protocol == "glbp" && group.LoadBalancing != "round-robin")
                text.Append(prefix).Append(" load-balancing ").Append(group.LoadBalancing);
            foreach (var track in group.Tracks.OrderBy(t => t.Key))
                text.Append(prefix).Append(group.Protocol == "glbp" ? " weighting track " : " track ").Append($"{track.Key} decrement {track.Value}");
        }
    }
}
