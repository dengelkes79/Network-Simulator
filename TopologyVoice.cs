using System.Runtime.CompilerServices;

namespace CertExamStudio_V2._0;

public sealed class TopologyVoiceSettings
{
    public string ManagerAddress { get; set; } = "";
    public bool UsePoe { get; set; }
    public bool ServiceEnabled { get; set; }
    public Dictionary<string, string> Extensions { get; set; } = new();
}

internal static class TopologyVoice
{
    internal const string Port = "Ethernet0";
    internal const string MediaLabel = "Simulated RTP (voice, recommended DSCP EF 46)";
    internal const string SignalingLabel = "Simulated call signaling";
    internal sealed record Registration(TopologyDevice Manager, string Extension);
    internal sealed record Call(string Caller, string Callee, string CallerExtension, string CalleeExtension,
        string Manager, long Started, bool Connected = false);
    private static readonly ConditionalWeakTable<NetworkTopologyData, Dictionary<string, Call>> Calls = new();

    internal static bool Supported(TopologyDevice d) => d.Kind is "IPPhone" or "CallManager";
    internal static bool ValidExtension(string number) =>
        number.Length is >= 2 and <= 8 && number.All(char.IsAsciiDigit);

    internal static (TopologyDevice Switch, string Port, TopologyCliInterface? Config)? AccessSwitch(NetworkTopologyData topology, TopologyDevice phone)
    {
        foreach (var cable in topology.Links)
        {
            bool from = cable.FromId == phone.Id && cable.FromInterface == Port;
            if (!from && (cable.ToId != phone.Id || cable.ToInterface != Port)) continue;
            var peer = topology.Devices.FirstOrDefault(d => d.Id == (from ? cable.ToId : cable.FromId));
            string port = from ? cable.ToInterface : cable.FromInterface;
            if (peer != null && TopologyVlans.Switch(peer) && TopologyDevicePower.Ready(peer) &&
                TopologyLinkRuntime.IsCableOperational(cable, phone, Port, peer, port))
                return (peer, port, peer.Cli.Running.GetValueOrDefault(port));
        }
        return null;
    }

    internal static int VoiceTag(NetworkTopologyData topology, TopologyDevice phone) =>
        AccessSwitch(topology, phone) is { Config: { RoutedPort: false, Trunk: false, VoiceVlan: > 0 } port } ? port.VoiceVlan : 0;

    internal static bool PoeCapable(TopologyDevice device) =>
        device.ComponentModel == "Cisco3650" || device.Kind == "Catalyst3650";

    private static bool HasPower(NetworkTopologyData topology, TopologyDevice device) =>
        TopologyDevicePower.Ready(device) && (device.Kind != "IPPhone" || !device.Cli.Voice.UsePoe ||
            AccessSwitch(topology, device) is { } link && PoeCapable(link.Switch) && link.Config?.PoeDisabled != true);

    private static bool Online(NetworkTopologyData topology, TopologyDevice device) =>
        HasPower(topology, device) && topology.Devices.Contains(device) &&
        TopologyLinkRuntime.IsOperational(topology, device, Port) &&
        TopologyGre.Address(device.Cli.Running.GetValueOrDefault(Port)?.Address ?? "", out _);

    private static bool Reaches(NetworkTopologyData topology, TopologyDevice from, TopologyDevice to,
        int port, string label, bool observe) =>
        Online(topology, from) && Online(topology, to) &&
        TopologyStaticRouting.CanFlow(from, topology, to.Cli.Running[Port].Address, "udp", 49152, port,
            count: observe, sourceInterface: Port, captureLabel: observe ? label : null,
            accepts: (device, _) => device == to);

    internal static Registration? Register(NetworkTopologyData topology, TopologyDevice phone)
    {
        if (phone.Kind != "IPPhone" || !Online(topology, phone) ||
            !TopologyGre.Address(phone.Cli.Voice.ManagerAddress, out uint managerAddress)) return null;
        var candidates = topology.Devices.Where(manager => manager.Kind == "CallManager" &&
            manager.Cli.Voice.ServiceEnabled && manager.Cli.Voice.Extensions.TryGetValue(phone.Id, out var ext) &&
            ValidExtension(ext) && TopologyGre.Address(manager.Cli.Running.GetValueOrDefault(Port)?.Address ?? "", out uint ip) &&
            ip == managerAddress).Take(2).ToArray();
        if (candidates.Length != 1) return null;
        var selected = candidates[0];
        var number = selected.Cli.Voice.Extensions[phone.Id];
        return selected.Cli.Voice.Extensions.Values.Count(x => x == number) == 1 &&
            Reaches(topology, phone, selected, 5060, SignalingLabel, false) ? new(selected, number) : null;
    }

    internal static string Status(NetworkTopologyData topology, TopologyDevice phone, Registration? registration)
    {
        if (!TopologyDevicePower.Ready(phone)) return "Powered off";
        if (!HasPower(topology, phone)) return "Waiting for PoE from the access switch";
        if (!TopologyLinkRuntime.IsOperational(topology, phone, Port)) return "Network cable disconnected or port down";
        if (!TopologyGre.Address(phone.Cli.Running.GetValueOrDefault(Port)?.Address ?? "", out _)) return "Configure an IPv4 address";
        if (phone.Cli.Voice.ManagerAddress.Length == 0) return "Configure the call manager address";
        return registration == null ? "Unregistered. Check reachability, service and extension assignment." :
            $"Registered as {registration.Extension}";
    }

    internal static string? Dial(NetworkTopologyData topology, TopologyDevice caller, string number)
    {
        if (!ValidExtension(number)) return "Enter a valid extension.";
        if (Register(topology, caller) is not { } origin) return "This phone is unregistered.";
        if (origin.Extension == number) return "Choose another extension.";
        var callee = topology.Devices.FirstOrDefault(d => origin.Manager.Cli.Voice.Extensions.GetValueOrDefault(d.Id) == number);
        if (callee == null || Register(topology, callee)?.Manager != origin.Manager) return "The destination is unregistered or unknown.";
        var calls = Calls.GetOrCreateValue(topology);
        lock (calls)
        {
            if (Current(topology, caller) != null || Current(topology, callee) != null) return "The line is busy.";
            if (!Reaches(topology, caller, origin.Manager, 5060, SignalingLabel, true) ||
                !Reaches(topology, callee, origin.Manager, 5060, SignalingLabel, true)) return "Call signaling failed.";
            calls[caller.Id] = new(caller.Id, callee.Id, origin.Extension, number, origin.Manager.Id, Environment.TickCount64);
            return null;
        }
    }

    internal static Call? Current(NetworkTopologyData topology, TopologyDevice phone)
    {
        if (!Calls.TryGetValue(topology, out var calls)) return null;
        lock (calls)
        {
            var call = calls.Values.FirstOrDefault(c => c.Caller == phone.Id || c.Callee == phone.Id);
            if (call == null) return null;
            var caller = topology.Devices.FirstOrDefault(d => d.Id == call.Caller);
            var callee = topology.Devices.FirstOrDefault(d => d.Id == call.Callee);
            if ((!call.Connected && Environment.TickCount64 - call.Started >= 30000) ||
                caller == null || callee == null ||
                Register(topology, caller) is not { } a || Register(topology, callee) is not { } b ||
                a.Manager.Id != call.Manager || b.Manager != a.Manager ||
                a.Extension != call.CallerExtension || b.Extension != call.CalleeExtension)
            {
                calls.Remove(call.Caller);
                return null;
            }
            return call;
        }
    }

    internal static string? Answer(NetworkTopologyData topology, TopologyDevice phone)
    {
        var calls = Calls.GetOrCreateValue(topology);
        lock (calls)
        {
            if (Current(topology, phone) is not { Connected: false } call || call.Callee != phone.Id)
                return "There is no incoming call to answer.";
            var caller = topology.Devices.Single(d => d.Id == call.Caller);
            if (!Reaches(topology, caller, phone, 16384, MediaLabel, true) ||
                !Reaches(topology, phone, caller, 16384, MediaLabel, true))
            {
                calls.Remove(call.Caller);
                return "The call could not establish a two-way media path.";
            }
            calls[call.Caller] = call with { Connected = true };
            return null;
        }
    }

    internal static void HangUp(NetworkTopologyData topology, TopologyDevice phone)
    {
        if (!Calls.TryGetValue(topology, out var calls)) return;
        lock (calls)
            foreach (var call in calls.Values.Where(c => c.Caller == phone.Id || c.Callee == phone.Id).ToArray())
                calls.Remove(call.Caller);
    }

    internal static void Reset(NetworkTopologyData topology) => Calls.Remove(topology);
}

