using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;

namespace CertExamStudio_V2._0;

internal static class TopologySerial
{
    private static readonly int[] ClockRates =
    {
        1200, 2400, 4800, 9600, 19200, 38400, 56000, 64000, 72000, 125000,
        148000, 250000, 500000, 800000, 1000000, 1300000, 2000000, 4000000, 8000000
    };

    internal static bool ValidRate(int rate) => Array.BinarySearch(ClockRates, rate) >= 0;

    internal static TopologyLink? Cable(NetworkTopologyData? topology, TopologyDevice device, string port) =>
        topology?.Links.FirstOrDefault(link =>
            (link.FromId == device.Id && link.FromInterface.Equals(port, StringComparison.OrdinalIgnoreCase)) ||
            (link.ToId == device.Id && link.ToInterface.Equals(port, StringComparison.OrdinalIgnoreCase)));

    internal static bool? IsDce(TopologyLink? link, TopologyDevice device) =>
        link?.SerialDceAtFrom is bool atFrom ? atFrom == (link.FromId == device.Id) : null;

    internal static string RoleSuffix(TopologyLink link, bool from) =>
        link.SerialDceAtFrom is bool atFrom ? atFrom == from ? " (DCE)" : " (DTE)" : "";

    internal static int? CableClock(TopologyLink link, TopologyDevice first, TopologyDevice second)
    {
        if (link.SerialDceAtFrom is not bool atFrom) return null;
        string providerId = atFrom ? link.FromId : link.ToId;
        string port = atFrom ? link.FromInterface : link.ToInterface;
        var provider = first.Id == providerId ? first : second;
        return provider.Cli.Running.GetValueOrDefault(port)?.SerialClockRate;
    }

    internal static bool Carrier(NetworkTopologyData? topology, TopologyDevice device, string port)
    {
        if (Cable(topology, device, port) is not { } link) return false;
        bool from = link.FromId == device.Id;
        string remoteId = from ? link.ToId : link.FromId;
        string remotePort = from ? link.ToInterface : link.FromInterface;
        var peer = topology!.Devices.FirstOrDefault(candidate => candidate.Id == remoteId);
        return peer != null && TopologyLinkRuntime.IsUp(device, port, peer, remotePort);
    }
}

public sealed partial class TopologyCliEngine
{
    private IEnumerable<string[]> SerialGrammar(int mode)
    {
        if (_device.Kind != "Router" || IsNxos || !_device.Interfaces.Any(TopologyConnectionRules.IsSerial)) yield break;
        if (mode == 1)
        {
            yield return new[] { "show", "controllers", "serial", "<port-number>" };
            yield return new[] { "show", "interfaces", "serial" };
            yield return new[] { "show", "interfaces", "serial", "<port-number>" };
        }
        if (mode == 3 && TopologyConnectionRules.IsSerial(_iface))
        {
            yield return new[] { "clock", "rate", "<bps>" };
            yield return new[] { "no", "clock", "rate" };
        }
    }

    private bool TrySerial(string[] tokens, out string output)
    {
        output = "";
        var words = tokens[0] == "do" ? tokens[1..] : tokens;
        if (words.Length >= 3 && words[0] == "show" && words[2] == "serial" &&
            words[1] is "controllers" or "interfaces")
        {
            var ports = _device.Interfaces.Where(TopologyConnectionRules.IsSerial);
            if (words.Length == 4)
                ports = ports.Where(port => InterfaceNameMatches(port, "Serial" + words[3]));
            var rows = ports.Select(port => ShowSerialPort(port, words[1] == "controllers")).ToArray();
            output = rows.Length == 0 ? "% Unknown serial interface." : string.Join("\n", rows);
            return true;
        }

        if (_mode != 3 || !TopologyConnectionRules.IsSerial(_iface) ||
            !_state.Running.TryGetValue(_iface, out var config))
            return false;
        if (words is ["no", "clock", "rate"])
            config.SerialClockRate = null;
        else if (words is ["clock", "rate", var requested])
        {
            if (!int.TryParse(requested, NumberStyles.None, CultureInfo.InvariantCulture, out int rate) ||
                !TopologySerial.ValidRate(rate))
                output = "% Unsupported serial clock rate (bits per second).";
            else if (TopologySerial.IsDce(TopologySerial.Cable(_topology, _device, _iface), _device) == false)
                output = "% Clock rate is configured on the DCE end of the serial cable.";
            else config.SerialClockRate = rate;
        }
        else return false;

        if (output.Length == 0) ConfigurationChanged?.Invoke();
        return true;
    }

    private string ShowSerialPort(string port, bool controller)
    {
        var cable = TopologySerial.Cable(_topology, _device, port);
        if (controller)
        {
            if (cable == null) return $"{port}\n  No serial cable attached";
            if (TopologySerial.IsDce(cable, _device) is not bool dce)
                return $"{port}\n  Legacy serial cable (implicit clocking)";
            string remoteId = cable.FromId == _device.Id ? cable.ToId : cable.FromId;
            var peer = _topology!.Devices.FirstOrDefault(candidate => candidate.Id == remoteId);
            int? clock = peer == null ? null : TopologySerial.CableClock(cable, _device, peer);
            string signal = clock is int rate && TopologySerial.ValidRate(rate)
                ? $"{rate} bps" : "not configured";
            return $"{port}\n  {(dce ? "DCE, clock rate" : "DTE, receive clock")}: {signal}";
        }
        bool admin = TopologyLinkRuntime.AdministrativeUp(_device, port);
        bool carrier = TopologySerial.Carrier(_topology, _device, port);
        bool protocol = _topology != null && TopologyLinkRuntime.IsOperational(_topology, _device, port);
        string status = !admin ? "administratively down" : carrier ? "up" : "down";
        var config = _state.Running.GetValueOrDefault(port);
        return $"{port} is {status}, line protocol is {(protocol ? "up" : "down")}\n" +
            $"  Hardware is Serial, Encapsulation HDLC\n  Internet address is {config?.Address ?? "unassigned"}";
    }
}
