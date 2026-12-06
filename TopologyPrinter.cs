using System;
using System.Collections.Generic;
using System.Runtime.CompilerServices;

namespace CertExamStudio_V2._0;

internal static class TopologyPrinter
{
    internal const int Port = 9100;
    internal sealed record Page(long Number, string Source, string Printer, string Address, DateTimeOffset PrintedAt);

    private sealed class Tray
    {
        internal long LastNumber;
        internal readonly List<Page> Pages = new();
    }

    private static readonly ConditionalWeakTable<NetworkTopologyData, ConditionalWeakTable<TopologyDevice, Tray>> Trays = new();

    internal static bool CanPrint(TopologyDevice device) => device.Kind is "PC" or "Workstation" or "Laptop" or "ThinClient";

    internal static IReadOnlyList<Page> Output(NetworkTopologyData topology, TopologyDevice printer) =>
        Trays.TryGetValue(topology, out var printers) && printers.TryGetValue(printer, out var tray)
            ? tray.Pages.ToArray() : Array.Empty<Page>();

    internal static Page? PrintTestPage(NetworkTopologyData topology, TopologyDevice source, string address, out string error)
    {
        error = "";
        if (!TopologyStaticRouting.ParseIp(address, out uint ip) || ip == 0 || ip >> 24 >= 224)
        {
            error = "Enter a unicast IPv4 address.";
            return null;
        }

        if (!CanPrint(source) || !topology.Devices.Contains(source) || !source.PoweredOn || source.Cli.IsBooting ||
            !TopologyStaticRouting.ServiceFlow(source, topology, address, "tcp", 49152, Port,
                device => device.Kind == "Printer" && device.PoweredOn && !device.Cli.IsBooting,
                out var printer, "Print test page") || printer == null)
        {
            error = $"Printer at {address} is unreachable. Check its address, network path, and TCP port {Port}.";
            return null;
        }

        var tray = Trays.GetOrCreateValue(topology).GetOrCreateValue(printer);
        var page = new Page(++tray.LastNumber, source.DisplayHostname, printer.DisplayHostname, address, DateTimeOffset.Now);
        tray.Pages.Add(page);
        if (tray.Pages.Count > 50) tray.Pages.RemoveAt(0);
        return page;
    }
}
