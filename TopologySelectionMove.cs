using System;
using System.Collections.Generic;

namespace CertExamStudio_V2._0;

internal sealed class TopologySelectionMove
{
    private readonly List<Action<double, double>> translations = new();
    private double minX = double.NegativeInfinity, minY = double.NegativeInfinity;
    private double maxX = double.PositiveInfinity, maxY = double.PositiveInfinity;

    public TopologySelectionMove(IEnumerable<TopologyDevice> devices, IEnumerable<TopologyCanvasLabel> labels,
        IEnumerable<TopologyDrawingShape> shapes)
    {
        void Add(double x, double y, Action<double, double> translate)
        {
            minX = Math.Max(minX, Math.Min(0, -x));
            minY = Math.Max(minY, Math.Min(0, -y));
            translations.Add(translate);
        }
        foreach (var device in devices)
        {
            double x = device.X, y = device.Y;
            Add(x, y, (dx, dy) => { device.X = x + dx; device.Y = y + dy; });
        }
        foreach (var label in labels)
        {
            double x = label.X, y = label.Y;
            Add(x, y, (dx, dy) => { label.X = x + dx; label.Y = y + dy; });
        }
        foreach (var shape in shapes)
        {
            var origin = shape.Copy();
            maxX = Math.Min(maxX, Math.Max(0, 20000 - Math.Max(origin.X1, origin.X2)));
            maxY = Math.Min(maxY, Math.Max(0, 20000 - Math.Max(origin.Y1, origin.Y2)));
            Add(origin.Left, origin.Top, (dx, dy) =>
            {
                shape.X1 = origin.X1 + dx; shape.X2 = origin.X2 + dx;
                shape.Y1 = origin.Y1 + dy; shape.Y2 = origin.Y2 + dy;
            });
        }
    }

    public bool Apply(double dx, double dy)
    {
        dx = Math.Clamp(dx, minX, maxX);
        dy = Math.Clamp(dy, minY, maxY);
        foreach (var translate in translations) translate(dx, dy);
        return dx != 0 || dy != 0;
    }
}
