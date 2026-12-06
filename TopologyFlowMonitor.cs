using System.Runtime.CompilerServices;
using System.Text;

namespace CertExamStudio_V2._0;

public sealed class TopologyFlowMonitorSettings
{
    public HashSet<string> Monitors { get; set; } = new(StringComparer.OrdinalIgnoreCase);
    public HashSet<string> OriginalRecord { get; set; } = new(StringComparer.OrdinalIgnoreCase);
    public Dictionary<string, string> Input { get; set; } = new();
    public Dictionary<string, string> Output { get; set; } = new();

    internal void Append(StringBuilder config)
    {
        foreach (string monitor in Monitors.OrderBy(name => name))
        {
            config.Append("\nflow monitor ").Append(monitor);
            if (OriginalRecord.Contains(monitor)) config.Append("\n record netflow-original");
            config.Append("\n!");
        }
    }

    internal void AppendInterface(StringBuilder config, string port)
    {
        if (Input.TryGetValue(port, out var input)) config.Append("\n ip flow monitor ").Append(input).Append(" input");
        if (Output.TryGetValue(port, out var output)) config.Append("\n ip flow monitor ").Append(output).Append(" output");
    }
}

internal static class TopologyFlowMonitor
{
    private const int MaxFlows = 1024;
    private const long InactiveMilliseconds = 15_000;
    private sealed record Key(string Monitor, string Interface, string Direction, uint Source, uint Destination,
        string Protocol, int SourcePort, int DestinationPort);
    private sealed record Entry(int Packets, long LastSeen);
    private static readonly ConditionalWeakTable<TopologyDevice, Dictionary<Key, Entry>> Caches = new();

    internal static void Record(TopologyDevice device, string port, bool input, TopologyAccessLists.Packet packet)
    {
        var config = device.Cli.RoutingFeatures.FlowMonitors;
        if (!(input ? config.Input : config.Output).TryGetValue(port, out var monitor) ||
            !config.OriginalRecord.Contains(monitor)) return;
        var key = new Key(monitor, port, input ? "input" : "output", packet.Source, packet.Destination,
            packet.Protocol, packet.SourcePort, packet.DestinationPort);
        var cache = Caches.GetOrCreateValue(device);
        lock (cache)
        {
            long now = Environment.TickCount64;
            if (cache.TryGetValue(key, out var entry) && Alive(entry, now))
                cache[key] = new(entry.Packets + 1, now);
            else
            {
                if (cache.Count >= MaxFlows && !cache.ContainsKey(key))
                    cache.Remove(cache.MinBy(pair => pair.Value.LastSeen).Key);
                cache[key] = new(1, now);
            }
        }
    }

    private static bool Alive(Entry entry, long now) =>
        now - entry.LastSeen < InactiveMilliseconds;

    internal static string ShowCache(TopologyDevice device, string monitor)
    {
        var cache = Caches.GetOrCreateValue(device);
        lock (cache)
        {
            long now = Environment.TickCount64;
            var rows = cache.Where(kv => kv.Key.Monitor == monitor && Alive(kv.Value, now))
                .OrderBy(kv => kv.Key.Source).ThenBy(kv => kv.Key.Destination)
                .Select(kv => $"{TopologyStaticRouting.Format(kv.Key.Source),-16} {TopologyStaticRouting.Format(kv.Key.Destination),-16} " +
                    $"{kv.Key.Protocol,-8} {kv.Key.SourcePort,5} {kv.Key.DestinationPort,5} " +
                    $"{kv.Key.Interface,-24} {kv.Key.Direction,-6} {kv.Value.Packets,7}");
            return "Source           Destination      Protocol SPort DPort Interface                Dir    Packets\n" + string.Join("\n", rows);
        }
    }

    internal static void Reset(TopologyDevice device) => Caches.Remove(device);

    internal static void Clear(TopologyDevice device, string monitor)
    {
        if (!Caches.TryGetValue(device, out var cache)) return;
        lock (cache)
            foreach (var key in cache.Keys.Where(key => key.Monitor == monitor).ToArray())
                cache.Remove(key);
    }
}

public sealed partial class TopologyCliEngine
{
    private const int FlowMonitorMode = 71;
    private string _flowMonitor = "";

    private IEnumerable<string[]> FlowMonitorGrammar(int mode)
    {
        if (IsNxos || _device.Kind is not ("Router" or "Layer3Switch")) yield break;
        if (mode == 1)
        {
            yield return ["show", "flow", "monitor"];
            yield return ["show", "flow", "monitor", "<name>", "cache"];
            yield return ["show", "flow", "monitor", "name", "<name>", "cache"];
        }
        if (mode == 2)
        {
            yield return ["flow", "monitor", "<name>"];
            yield return ["no", "flow", "monitor", "<name>"];
        }
        if (mode == FlowMonitorMode)
        {
            yield return ["record", "netflow-original"];
            yield return ["no", "record", "netflow-original"];
        }
        if (mode == 3)
            foreach (var direction in new[] { "input", "output" })
            {
                yield return ["ip", "flow", "monitor", "<name>", direction];
                yield return ["no", "ip", "flow", "monitor", "<name>", direction];
            }
    }

    private bool TryFlowMonitor(string[] tokens, out string result)
    {
        var words = tokens[0] == "do" ? tokens[1..] : tokens;
        var config = _state.RoutingFeatures.FlowMonitors;
        result = "";
        if (words is ["show", "flow", "monitor"])
        {
            result = string.Join("\n", config.Monitors.OrderBy(name => name)
                .Select(name => $"{name}  Record: {(config.OriginalRecord.Contains(name) ? "netflow-original" : "(unset)")}"));
            if (result.Length == 0) result = "No IPv4 flow monitors configured.";
            return true;
        }
        if (words is ["show", "flow", "monitor", .., "cache"])
        {
            string name = words[^2].ToUpperInvariant();
            result = config.Monitors.Contains(name) ? TopologyFlowMonitor.ShowCache(_device, name) : "% Flow monitor not found.";
            return true;
        }
        bool remove = words[0] == "no";
        if (remove) words = words[1..];
        if (_mode == 2 && words is ["flow", "monitor", var raw])
        {
            string name = raw.ToUpperInvariant();
            if (remove)
            {
                if (config.Input.ContainsValue(name) || config.Output.ContainsValue(name))
                { result = "% Detach the monitor from its interfaces first."; return true; }
                config.Monitors.Remove(name);
                config.OriginalRecord.Remove(name);
                TopologyFlowMonitor.Clear(_device, name);
            }
            else
            {
                config.Monitors.Add(name);
                _flowMonitor = name;
                _mode = FlowMonitorMode;
            }
        }
        else if (_mode == FlowMonitorMode && words is ["record", "netflow-original"])
        {
            if (remove && (config.Input.ContainsValue(_flowMonitor) || config.Output.ContainsValue(_flowMonitor)))
            { result = "% Detach the monitor from its interfaces first."; return true; }
            if (remove)
            {
                config.OriginalRecord.Remove(_flowMonitor);
                TopologyFlowMonitor.Clear(_device, _flowMonitor);
            }
            else config.OriginalRecord.Add(_flowMonitor);
        }
        else if (_mode == 3 && words is ["ip", "flow", "monitor", var rawName, var direction])
        {
            string name = rawName.ToUpperInvariant();
            var bindings = direction == "input" ? config.Input : config.Output;
            if (remove && bindings.GetValueOrDefault(_iface) == name) bindings.Remove(_iface);
            if (!remove)
            {
                if (!config.OriginalRecord.Contains(name))
                { result = "% Configure a record for this flow monitor first."; return true; }
                bindings[_iface] = name;
            }
        }
        else return false;
        ConfigurationChanged?.Invoke();
        return true;
    }
}

