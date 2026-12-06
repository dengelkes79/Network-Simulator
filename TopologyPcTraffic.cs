using System;
using System.Net;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;

namespace CertExamStudio_V2._0;

internal sealed record TopologyPcTraffic(IPAddress Destination, int Count, int IntervalMilliseconds)
{
    internal const string CaptureLabel = "Traffic Generator";
    internal readonly record struct Probe(int Sequence, DateTimeOffset Time, bool Replied);

    internal static bool Supported(TopologyDevice device) =>
        device.Kind is "PC" or "Workstation" or "Laptop" or "ThinClient";

    internal static string? Parse(string destination, string count, string interval, out TopologyPcTraffic? options)
    {
        options = null;
        destination = destination.Trim();
        if (!IPAddress.TryParse(destination, out var address) ||
            (address.AddressFamily == AddressFamily.InterNetwork
                ? !TopologyDhcpServer.Unicast(destination, out _)
                : address.IsIPv4MappedToIPv6 || !TopologyIpv6StaticForwarding.Unicast(destination, out _)))
            return "Enter a unicast IPv4 or IPv6 address.";
        if (!int.TryParse(count, out int probes) || probes is < 1 or > 1000)
            return "Probe count must be between 1 and 1,000.";
        if (!int.TryParse(interval, out int milliseconds) || milliseconds is < 100 or > 60000)
            return "Interval must be between 100 and 60,000 milliseconds.";
        options = new(address, probes, milliseconds);
        return null;
    }

    internal async Task RunAsync(NetworkTopologyData topology, TopologyDevice device,
        Action<Probe> report, CancellationToken cancellation)
    {
        for (int sequence = 1; sequence <= Count; sequence++)
        {
            cancellation.ThrowIfCancellationRequested();
            if (!topology.Devices.Contains(device) || !TopologyDevicePower.Ready(device))
                throw new InvalidOperationException("The source PC is unavailable.");

            DateTimeOffset time = DateTimeOffset.Now;
            bool replied = Destination.AddressFamily == AddressFamily.InterNetworkV6
                ? TopologyIpv6StaticForwarding.Ping(topology, device, Destination, CaptureLabel)
                : TopologyStaticRouting.CanFlow(device, topology, Destination.ToString(), "icmp", 0, 0,
                    count: true, captureLabel: CaptureLabel);
            TopologyHostDiagnostics.ObservePing(topology, device, replied);
            report(new(sequence, time, replied));
            if (sequence < Count)
                await Task.Delay(IntervalMilliseconds, cancellation);
        }
    }
}
