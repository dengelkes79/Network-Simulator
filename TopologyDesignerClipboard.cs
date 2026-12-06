using System;
using System.Collections.Generic;
using System.Linq;

namespace CertExamStudio_V2._0;

// One detached snapshot per application process, shared by Designer windows.
internal static class TopologyDesignerClipboard
{
    private static NetworkTopologyData? _snapshot;

    internal static int Copy(NetworkTopologyData source, HashSet<string> deviceIds,
        HashSet<string> labelIds, HashSet<string> shapeIds)
    {
        var devices = source.Devices.Where(d => deviceIds.Contains(d.Id)).ToList();
        var endpoints = devices.Select(d => d.Id).ToHashSet();
        var selection = new NetworkTopologyData
        {
            Devices = devices,
            Links = source.Links.Where(l => endpoints.Contains(l.FromId) && endpoints.Contains(l.ToId)).ToList(),
            CanvasLabels = (source.CanvasLabels ?? new()).Where(l => labelIds.Contains(l.Id)).ToList(),
            DrawingShapes = (source.DrawingShapes ?? new()).Where(s => shapeIds.Contains(s.Id)).ToList()
        };
        int count = selection.Devices.Count + selection.CanvasLabels.Count + selection.DrawingShapes.Count;
        if (count > 0) _snapshot = selection.Clone();
        return count;
    }

    internal static NetworkTopologyData? PreparePaste(NetworkTopologyData destination)
    {
        if (_snapshot == null) return null;
        var copy = _snapshot.Clone();
        var ids = new Dictionary<string, string>();
        var names = destination.Devices.Select(d => d.Name).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var ospfIds = destination.Devices.Where(d => d.Cli != null)
            .Select(TopologyOspfRouting.RouterId).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var bgpIds = destination.Devices.Where(d => d.Cli?.BgpEnabled == true)
            .Select(BgpRoutingR82.RouterId).ToHashSet(StringComparer.OrdinalIgnoreCase);

        var reservedIds = ospfIds.Concat(bgpIds)
            .Concat(copy.Devices.Select(TopologyOspfRouting.RouterId))
            .Concat(copy.Devices.Select(BgpRoutingR82.RouterId))
            .ToHashSet(StringComparer.OrdinalIgnoreCase);

        // Apply one translation to the group so spacing and cable geometry survive.
        var dx = copy.Devices.Select(d => 1500 - d.X)
            .Concat(copy.DrawingShapes.Select(s => 20000 - Math.Max(s.X1, s.X2))).Append(55).Min();
        var dy = copy.Devices.Select(d => 1000 - d.Y)
            .Concat(copy.DrawingShapes.Select(s => 20000 - Math.Max(s.Y1, s.Y2))).Append(55).Min();

        foreach (var device in copy.Devices)
        {
            string ospfId = TopologyOspfRouting.RouterId(device);
            string bgpId = BgpRoutingR82.RouterId(device);
            string newId = Guid.NewGuid().ToString("N");
            ids.Add(device.Id, newId);
            device.Id = newId;
            device.X += dx;
            device.Y += dy;

            string originalName = device.Name;
            int suffix = 2;
            while (!names.Add(device.Name)) device.Name = originalName + "-Copy" + suffix++;

            if (device.Kind is "Router" or "Layer3Switch" && !ospfIds.Add(ospfId))
                device.Cli.OspfRouterId = device.Cli.StartupOspfRouterId = ReserveRouterId(reservedIds);
            if (device.Cli.BgpEnabled && !bgpIds.Add(bgpId))
                device.Cli.BgpRouterId = device.Cli.StartupBgpRouterId = ReserveRouterId(reservedIds);
            TopologyDevicePower.Off(device, null);
        }

        foreach (var link in copy.Links)
        {
            link.Id = Guid.NewGuid().ToString("N");
            link.FromId = ids[link.FromId];
            link.ToId = ids[link.ToId];
        }
        foreach (var label in copy.CanvasLabels)
        {
            label.Id = Guid.NewGuid().ToString("N");
            label.X += dx;
            label.Y += dy;
        }
        foreach (var shape in copy.DrawingShapes)
        {
            shape.Id = Guid.NewGuid().ToString("N");
            shape.TranslateFrom(shape, dx, dy);
        }
        return copy;
    }

    private static string ReserveRouterId(HashSet<string> reserved)
    {
        string candidate;
        do
        {
            int value = Random.Shared.Next(1, 65536);
            candidate = $"198.19.{value >> 8}.{value & 255}";
        } while (!reserved.Add(candidate));
        return candidate;
    }
}
