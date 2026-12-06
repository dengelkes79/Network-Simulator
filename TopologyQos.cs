using System.Runtime.CompilerServices;
using System.Text;

namespace CertExamStudio_V2._0;

public sealed class TopologyQosSettings
{
    public Dictionary<string, string> OutputPolicies { get; set; } = new();
    public Dictionary<string, Dictionary<string, int>> Marks { get; set; } = new();


    public Dictionary<string, HashSet<string>> PriorityClasses { get; set; } = new();

    internal void AppendClass(StringBuilder output, string policy, string className)
    {
        if (Marks.GetValueOrDefault(policy)?.TryGetValue(className, out int mark) == true)
            output.Append($"\n  set dscp {mark}");
        if (PriorityClasses.GetValueOrDefault(policy)?.Contains(className) == true)
            output.Append("\n  priority level 1");
    }
}

internal static class TopologyQos
{
    private sealed class QueueState
    {
        internal long Last;
        internal double Credit;
        internal long Sent;
        internal long Dropped;
        internal int LastDscp;
        internal int Rate;
    }

    private static readonly ConditionalWeakTable<TopologyDevice, Dictionary<(string Port, string Policy, string Class), QueueState>> Stats = new();
    internal static void Reset(TopologyDevice device) => Stats.Remove(device);

    internal static bool Egress(TopologyDevice device, string port, ref TopologyAccessLists.Packet packet,
        bool count, int packetBytes)
    {
        var features = device.Cli.RoutingFeatures;
        var qos = features.Qos;
        if (!qos.OutputPolicies.TryGetValue(port, out var policy) ||
            !features.ControlPlane.Policies.TryGetValue(policy, out var classes)) return true;
        foreach (var (className, policer) in classes.OrderBy(item => item.Key == "CLASS-DEFAULT"))
        {
            if (!Matches(device, features.ControlPlane, className, packet)) continue;

            if (qos.Marks.GetValueOrDefault(policy)?.TryGetValue(className, out var mark) == true)
                packet = packet with { Dscp = mark };
            if (!count) return true;

            int bitsPerSecond = policer?.BitsPerSecond ?? 0;
            double burst = policer?.BurstBytes ?? Math.Max(1500, bitsPerSecond / 8.0 / 5);
            var metrics = Stats.GetOrCreateValue(device);
            lock (metrics)
            {
                var key = (port, policy, className);
                long now = Environment.TickCount64;
                if (!metrics.TryGetValue(key, out var state) || state.Rate != bitsPerSecond)
                    metrics[key] = state = new() { Last = now, Credit = burst, Rate = bitsPerSecond };
                state.LastDscp = packet.Dscp;
                if (bitsPerSecond > 0)
                {
                    state.Credit = Math.Min(burst, state.Credit + (now - state.Last) * (bitsPerSecond / 8000.0));
                    state.Last = now;
                    if (state.Credit < packetBytes) { state.Dropped++; return false; }
                    state.Credit -= packetBytes;
                }
                state.Sent++;
                return true;
            }
        }
        return true;
    }

    private sealed record Probe(string Kind, TopologyAccessLists.Packet Packet);
    private static bool Matches(TopologyDevice device, TopologyControlPlaneSettings settings, string className,
        TopologyAccessLists.Packet packet) => className == "CLASS-DEFAULT" ||
        (settings.Classes.TryGetValue(className, out var acl) && TopologyAccessLists.MatchesPolicy(device, acl, packet));

    internal static string Burst(NetworkTopologyData? topology, TopologyDevice device, string port,
        string target, int perClass, int capacity)
    {
        if (topology == null || !TopologyGre.Address(target, out uint destination) ||
            TopologyStaticRouting.FirstHop(device, topology, target) is not { } hop ||
            hop.SourcePort != port || !TopologyGre.Address(hop.Address, out uint source))
            return "% Target must resolve to a route through that output interface.";
        var features = device.Cli.RoutingFeatures;
        var policy = features.Qos.OutputPolicies.GetValueOrDefault(port);
        var classes = policy == null ? null : features.ControlPlane.Policies.GetValueOrDefault(policy);
        var priorities = policy == null ? null : features.Qos.PriorityClasses.GetValueOrDefault(policy);
        var priority = new Queue<Probe>();
        var fifo = new Queue<Probe>();
        for (int i = 0; i < perClass; i++)
        {
            Enqueue("best-effort", 9000, 49000 + i);
            Enqueue("voice", 16384, 49152 + i);
        }

        var delivered = new List<string>();
        var denied = new List<string>();
        int remainingSlots = capacity;
        while (remainingSlots > 0 && priority.Count + fifo.Count > 0)
        {
            remainingSlots--;
            var probe = priority.Count > 0 ? priority.Dequeue() : fifo.Dequeue();
            bool sent = TopologyStaticRouting.CanFlow(device, topology, target, probe.Packet.Protocol,
                probe.Packet.SourcePort, probe.Packet.DestinationPort, count: true, sourceInterface: port,
                captureLabel: "QoS controlled burst " + probe.Kind);
            (sent ? delivered : denied).Add(probe.Kind);
        }
        var excess = priority.Concat(fifo).Select(probe => probe.Kind);
        static string Display(IEnumerable<string> values) => string.Join(", ", values.DefaultIfEmpty("none"));
        return $"Offered: {perClass} voice, {perClass} best-effort / {capacity} egress slots\n" +
            $"Delivered order: {Display(delivered)}\n" +
            $"Congestion drops: {Display(excess)}\n" +
            $"Policy or path drops: {Display(denied)}";

        void Enqueue(string kind, int portNumber, int sourcePort)
        {
            var packet = new TopologyAccessLists.Packet(source, destination, "udp", sourcePort, portNumber);
            string? match = classes?.Keys.OrderBy(name => name == "CLASS-DEFAULT")
                .FirstOrDefault(name => Matches(device, features.ControlPlane, name, packet));
            var queue = match != null && priorities?.Contains(match) == true ? priority : fifo;
            queue.Enqueue(new(kind, packet));
        }
    }

    internal static string Show(TopologyDevice device, string port)
    {
        var qos = device.Cli.RoutingFeatures.Qos;
        if (!qos.OutputPolicies.TryGetValue(port, out var policy) ||
            !device.Cli.RoutingFeatures.ControlPlane.Policies.TryGetValue(policy, out var classes))
            return "No output service policy.";
        var metrics = Stats.GetOrCreateValue(device);
        lock (metrics)
        {
            var rows = classes.Keys.Select(c =>
            {
                var state = metrics.GetValueOrDefault((port, policy, c));
                int? mark = qos.Marks.GetValueOrDefault(policy)?.GetValueOrDefault(c, -1);
                return $" Class-map: {c}\n  forwarded {state?.Sent ?? 0} packets, dropped {state?.Dropped ?? 0} packets" +
                    (state == null ? "" : $", last DSCP {state.LastDscp}") + (mark is >= 0 ? $", set DSCP {mark}" : "");
            });
            return $"{port}\n Service-policy output: {policy}\n" + string.Join("\n", rows);
        }
    }
}

