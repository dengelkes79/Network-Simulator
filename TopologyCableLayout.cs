using System;
using System.Collections.Generic;
using System.Linq;

namespace CertExamStudio_V2._0;

internal readonly record struct TopologyCablePoint(double X, double Y);

internal sealed record TopologyCablePath(TopologyCablePoint[] Points)
{
    // Fractions follow the authored source-to-destination direction, including reversed cables.
    internal TopologyCablePoint At(double fraction)
    {
        fraction = Math.Clamp(fraction, 0, 1);
        int segment = Points.Length == 2 ? 0 : fraction < .16 ? 0 : fraction <= .84 ? 1 : 2;
        double start = Points.Length == 2 || segment == 0 ? 0 : segment == 1 ? .16 : .84;
        double end = Points.Length == 2 || segment == 2 ? 1 : segment == 0 ? .16 : .84;
        double t = (fraction - start) / (end - start);
        var a = Points[segment]; var b = Points[segment + 1];
        return new(a.X + (b.X - a.X) * t, a.Y + (b.Y - a.Y) * t);
    }
}

// Shared by Designer, student topology views and PDF snapshots. No persisted schema changes.
internal static class TopologyCableLayout
{
    internal static Dictionary<string, double> Lanes(IEnumerable<TopologyLink> links)
    {
        var result = new Dictionary<string, double>();
        foreach (var group in links.GroupBy(link => string.CompareOrdinal(link.FromId, link.ToId) <= 0
            ? (link.FromId, link.ToId) : (link.ToId, link.FromId)))
        {
            var cables = group.OrderBy(link => link.Id, StringComparer.Ordinal).ToArray();
            for (int i = 0; i < cables.Length; i++) result[cables[i].Id] = (i - (cables.Length - 1) / 2d) * 56;
        }
        return result;
    }

    internal static TopologyCablePath Build(TopologyDevice from, TopologyDevice to, double lane)
    {
        var a = new TopologyCablePoint(from.X + 48, from.Y + 24);
        var b = new TopologyCablePoint(to.X + 48, to.Y + 24);
        if (lane == 0) return new(new[] { a, b });
        double dx = b.X - a.X, dy = b.Y - a.Y;
        double length = Math.Sqrt(dx * dx + dy * dy);
        double direction = string.CompareOrdinal(from.Id, to.Id) <= 0 ? 1 : -1;
        // Canonical device order keeps opposite-direction links in distinct lanes.
        double nx = length > .001 ? -dy / length * direction : 0;
        double ny = length > .001 ? dx / length * direction : 1;
        return new(new[] { a,
            new TopologyCablePoint(a.X + dx * .16 + nx * lane, a.Y + dy * .16 + ny * lane),
            new TopologyCablePoint(a.X + dx * .84 + nx * lane, a.Y + dy * .84 + ny * lane), b });
    }
}
