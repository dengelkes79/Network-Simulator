using System.Runtime.CompilerServices;
using System.Text;

namespace CertExamStudio_V2._0;

public sealed record TopologyControlPlaneRate(int BitsPerSecond, int BurstBytes);

public sealed class TopologyControlPlaneSettings
{
    public Dictionary<string, string> Classes { get; set; } = new();
    public Dictionary<string, Dictionary<string, TopologyControlPlaneRate?>> Policies { get; set; } = new();
    public string Policy { get; set; } = "";
    internal bool Configured => Classes.Count > 0 || Policies.Count > 0 || Policy.Length > 0;

    internal void Append(StringBuilder config, TopologyQosSettings qos)
    {
        foreach (var (name, acl) in Classes)
        {
            config.Append("\nclass-map match-all ").Append(name);
            if (acl.Length > 0) config.Append("\n match access-group name ").Append(acl);
            config.Append("\n!");
        }
        foreach (var (name, classes) in Policies)
        {
            config.Append("\npolicy-map ").Append(name);
            foreach (var (className, rate) in classes)
            {
                config.Append("\n class ").Append(className);
                qos.AppendClass(config, name, className);
                if (rate != null) config.Append($"\n  police {rate.BitsPerSecond} {rate.BurstBytes} conform-action transmit exceed-action drop");
            }
            config.Append("\n!");
        }
        if (Policy.Length > 0) config.Append("\ncontrol-plane\n service-policy input ").Append(Policy).Append("\n!");
    }
}

internal static class TopologyControlPlane
{
    private sealed class Bucket(TopologyControlPlaneRate rate)
    {
        internal TopologyControlPlaneRate Rate = rate;
        internal double Bytes = rate.BurstBytes;
        internal long Last = Environment.TickCount64;
        internal long Conformed;
        internal long Dropped;
    }

    private static readonly ConditionalWeakTable<TopologyDevice, Dictionary<(string Policy, string Class), Bucket>> Runtime = new();
    internal static void Reset(TopologyDevice device) => Runtime.Remove(device);

    internal static bool Permit(TopologyDevice device, TopologyAccessLists.Packet packet, bool count)
    {
        var config = device.Cli.RoutingFeatures.ControlPlane;
        if (!count || config.Policy.Length == 0 || !config.Policies.TryGetValue(config.Policy, out var classes)) return true;
        foreach (var (className, rate) in classes)
        {
            if (!config.Classes.TryGetValue(className, out var acl) || !TopologyAccessLists.MatchesPolicy(device, acl, packet)) continue;
            if (rate == null) return true;
            var buckets = Runtime.GetOrCreateValue(device);
            lock (buckets)
            {
                var key = (config.Policy, className);
                if (!buckets.TryGetValue(key, out var bucket) || bucket.Rate != rate)
                    buckets[key] = bucket = new Bucket(rate);
                long now = Environment.TickCount64;
                bucket.Bytes = Math.Min(rate.BurstBytes, bucket.Bytes + (now - bucket.Last) * (rate.BitsPerSecond / 8000.0));
                bucket.Last = now;
                // Generic simulator flows do not carry complete on-wire sizes.
                const int simulatedPacketBytes = 64;
                if (bucket.Bytes < simulatedPacketBytes)
                {
                    bucket.Dropped++;
                    return false;
                }
                bucket.Bytes -= simulatedPacketBytes;
                bucket.Conformed++;
                return true;
            }
        }
        return true;
    }

    internal static string Show(TopologyDevice device)
    {
        var config = device.Cli.RoutingFeatures.ControlPlane;
        if (!config.Policies.TryGetValue(config.Policy, out var classes)) return "No input control-plane service policy.";
        var buckets = Runtime.GetOrCreateValue(device);
        lock (buckets)
        {
            return $"Control Plane\n Service-policy input: {config.Policy}\n" + string.Join("\n", classes.Select(pair =>
            {
                var bucket = buckets.GetValueOrDefault((config.Policy, pair.Key));
                return $" Class-map: {pair.Key}\n  conformed {bucket?.Conformed ?? 0} packets, exceeded {bucket?.Dropped ?? 0} packets";
            }));
        }
    }
}

public sealed partial class TopologyCliEngine
{
    private const int CoppClassMode = 72, CoppPolicyMode = 73, CoppPolicyClassMode = 74, CoppInterfaceMode = 75;
    private string _coppClass = "", _coppPolicy = "";

    private IEnumerable<string[]> CoppGrammar(int mode)
    {
        if (IsNxos || _device.Kind is not ("Router" or "Layer3Switch")) yield break;
        string[] commands = mode switch
        {
            1 => ["show policy-map control-plane", "show policy-map interface <interface>", "test qos interface <interface> <ipv4> <value> <value>"],
            2 => ["class-map match-all <name>", "policy-map <name>", "control-plane"],
            CoppClassMode => ["match access-group name <name>"],
            CoppPolicyMode => ["class <name>"],
            3 => ["service-policy output <name>", "no service-policy output <name>"], CoppPolicyClassMode => ["set dscp <value>", "no set dscp", "priority level 1", "no priority", "police <value> <value> conform-action transmit exceed-action drop", "no police", "class <name>"],
            CoppInterfaceMode => ["service-policy input <name>", "no service-policy input <name>"],
            _ => []
        };
        foreach (var command in commands) yield return command.Split(' ');
    }

    private bool TryCopp(string[] tokens, out string result)
    {
        var words = tokens[0] == "do" ? tokens[1..] : tokens;
        var config = _state.RoutingFeatures.ControlPlane;
        result = "";
        var qos = _state.RoutingFeatures.Qos;
        if (words is ["test", "qos", "interface", var outputInterface, var target, var offered, var slots])
        {
            result = InterfaceOptions(outputInterface) is [var port] &&
                int.TryParse(offered, out int perClass) && perClass is >= 1 and <= 32 &&
                int.TryParse(slots, out int capacity) && capacity is >= 1 and <= 64
                ? TopologyQos.Burst(_topology, _device, port, target, perClass, capacity)
                : "% Specify an interface, destination, 1–32 packets per class, and 1–64 egress slots.";
            return true;
        }
        if (words is ["show", "policy-map", "interface", var selected])
        {
            result = InterfaceOptions(selected) is [var port] ? TopologyQos.Show(_device, port) : "% Unknown interface.";
            return true;
        }
        if (words is ["show", "policy-map", "control-plane"])
        { result = TopologyControlPlane.Show(_device); return true; }
        if (words is ["exit"] && _mode is CoppClassMode or CoppPolicyMode or CoppPolicyClassMode or CoppInterfaceMode)
        {
            _mode = _mode == CoppPolicyClassMode ? CoppPolicyMode : 2;
            return true;
        }
        if (_mode == 2 && words is ["class-map", "match-all", var name])
        {
            _coppClass = name.ToUpperInvariant();
            config.Classes.TryAdd(_coppClass, "");
            _mode = CoppClassMode;
        }
        else if (_mode == CoppClassMode && words is ["match", "access-group", "name", var acl])
            config.Classes[_coppClass] = acl;
        else if (_mode == 2 && words is ["policy-map", var policy])
        {
            _coppPolicy = policy.ToUpperInvariant();
            config.Policies.TryAdd(_coppPolicy, new());
            _mode = CoppPolicyMode;
        }
        else if (_mode is CoppPolicyMode or CoppPolicyClassMode && words is ["class", var className])
        {
            string normalized = className.ToUpperInvariant();
            if (normalized != "CLASS-DEFAULT" && !config.Classes.ContainsKey(normalized)) { result = "% Configure this class-map first."; return true; }
            _coppClass = normalized;
            config.Policies[_coppPolicy].TryAdd(_coppClass, null);
            _mode = CoppPolicyClassMode;
        }
        else if (_mode == 3 && (words is ["service-policy", "output", _] or ["no", "service-policy", "output", _]))
        {
            string outputPolicy = words[^1].ToUpperInvariant();
            if (words[0] == "no")
            {
                if (qos.OutputPolicies.GetValueOrDefault(_iface) == outputPolicy) qos.OutputPolicies.Remove(_iface);
            }
            else
            {
                if (!config.Policies.ContainsKey(outputPolicy)) { result = "% Configure this policy-map first."; return true; }
                qos.OutputPolicies[_iface] = outputPolicy;
            }
            TopologyQos.Reset(_device);
        }
        else if (_mode == CoppPolicyClassMode && (words is ["priority", "level", "1"] or ["no", "priority"]))
        {
            if (!qos.PriorityClasses.TryGetValue(_coppPolicy, out var classes))
                qos.PriorityClasses[_coppPolicy] = classes = new();
            if (words[0] == "no") classes.Remove(_coppClass); else classes.Add(_coppClass);
        }
        else if (_mode == CoppPolicyClassMode && (words is ["set", "dscp", _] or ["no", "set", "dscp"]))
        {

            var settings = qos.Marks;
            if (words[0] == "no")
            {
                if (settings.TryGetValue(_coppPolicy, out var existing)) existing.Remove(_coppClass);
            }
            else
            {
                int value;
                if (words[^1].Equals("ef", StringComparison.OrdinalIgnoreCase)) value = 46;
                else if (!int.TryParse(words[^1], out value) || value is < 0 or > 63)
                { result = "% Specify DSCP 0–63 or ef."; return true; }
                if (!settings.TryGetValue(_coppPolicy, out var values)) settings[_coppPolicy] = values = new();
                values[_coppClass] = value;
            }
            TopologyQos.Reset(_device);
        }
        else if (_mode == CoppPolicyClassMode && words is ["police", var rate, var burst, ..])
        {
            if (!int.TryParse(rate, out int bits) || bits <= 0 || !int.TryParse(burst, out int bytes) || bytes < 64)
            { result = "% Specify a positive bit rate and at least 64 burst bytes."; return true; }
            config.Policies[_coppPolicy][_coppClass] = new(bits, bytes);
            TopologyControlPlane.Reset(_device);
        }
        else if (_mode == CoppPolicyClassMode && words is ["no", "police"])
        {
            config.Policies[_coppPolicy][_coppClass] = null;
            TopologyControlPlane.Reset(_device);
        }
        else if (_mode == 2 && words is ["control-plane"]) _mode = CoppInterfaceMode;
        else if (_mode == CoppInterfaceMode && words is ["service-policy", "input", var attach])
        {
            string normalized = attach.ToUpperInvariant();
            if (!config.Policies.ContainsKey(normalized)) { result = "% Configure this policy-map first."; return true; }
            config.Policy = normalized;
            TopologyControlPlane.Reset(_device);
        }
        else if (_mode == CoppInterfaceMode && words is ["no", "service-policy", "input", var detach])
        {
            if (config.Policy.Equals(detach, StringComparison.OrdinalIgnoreCase))
            {
                config.Policy = "";
                TopologyControlPlane.Reset(_device);
            }
        }
        else return false;
        ConfigurationChanged?.Invoke();
        return true;
    }
}

