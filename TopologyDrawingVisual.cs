using System;
using System.Windows;
using System.Windows.Media;
using System.Windows.Shapes;

namespace CertExamStudio_V2._0;

internal static class TopologyDrawingVisual
{
    internal static SolidColorBrush Brush(string? value, string fallback, double opacity = 1)
    {
        Color color;
        try { color = (Color)ColorConverter.ConvertFromString(value ?? fallback); }
        catch (Exception ex) when (ex is FormatException or NotSupportedException or ArgumentException)
        { color = (Color)ColorConverter.ConvertFromString(fallback); }
        var brush = new SolidColorBrush(color) { Opacity = double.IsFinite(opacity) ? Math.Clamp(opacity, 0, 1) : .25 };
        brush.Freeze(); return brush;
    }
    internal static Geometry Geometry(TopologyDrawingShape shape)
    {
        double x1 = TopologyDrawingShape.Coordinate(shape.X1), y1 = TopologyDrawingShape.Coordinate(shape.Y1);
        double x2 = TopologyDrawingShape.Coordinate(shape.X2), y2 = TopologyDrawingShape.Coordinate(shape.Y2);
        if (shape.IsLine) return new LineGeometry(new Point(x1, y1), new Point(x2, y2));
        var rect = new Rect(new Point(x1, y1), new Point(x2, y2));
        return shape.IsEllipse ? new EllipseGeometry(rect) : new RectangleGeometry(rect);
    }
    internal static Pen Pen(TopologyDrawingShape shape)
    {
        var pen = new Pen(Brush(shape.Stroke, "#FF475569"), double.IsFinite(shape.StrokeWidth) ? Math.Clamp(shape.StrokeWidth, 1, 12) : 2);
        if (shape.Dashed) pen.DashStyle = DashStyles.Dash;
        return pen;
    }
    internal static Path Make(TopologyDrawingShape shape, bool editable)
    {
        var pen = Pen(shape);
        return new Path { Data = Geometry(shape), Stroke = pen.Brush, StrokeThickness = pen.Thickness,
            StrokeDashArray = shape.Dashed ? new DoubleCollection { 2, 2 } : null,
            Fill = shape.IsLine ? null : Brush(shape.Fill, "#FFDBEAFE", shape.FillOpacity),
            Tag = shape, IsHitTestVisible = editable, SnapsToDevicePixels = true };
    }
    internal static void Draw(DrawingContext dc, TopologyDrawingShape shape) =>
        dc.DrawGeometry(shape.IsLine ? null : Brush(shape.Fill, "#FFDBEAFE", shape.FillOpacity), Pen(shape), Geometry(shape));
}
