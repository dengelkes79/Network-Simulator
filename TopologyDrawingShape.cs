using System;
using System.Text.Json.Serialization;

namespace CertExamStudio_V2._0;

// Diagram annotations only: these never participate in routing or cable discovery.
public sealed class TopologyDrawingShape
{
    public string Id { get; set; } = Guid.NewGuid().ToString("N");
    public string Kind { get; set; } = "Rectangle";
    public double X1 { get; set; }
    public double Y1 { get; set; }
    public double X2 { get; set; } = 160;
    public double Y2 { get; set; } = 100;
    public string Stroke { get; set; } = "#FF475569";
    public string Fill { get; set; } = "#FFDBEAFE";
    public double StrokeWidth { get; set; } = 2;
    public double FillOpacity { get; set; } = .25;
    public bool Dashed { get; set; }
    [JsonIgnore] public double Left => Math.Min(X1, X2);
    [JsonIgnore] public double Top => Math.Min(Y1, Y2);
    [JsonIgnore] public double Width => Math.Abs(X2 - X1);
    [JsonIgnore] public double Height => Math.Abs(Y2 - Y1);
    [JsonIgnore] public bool IsLine => Kind == "Line";
    [JsonIgnore] public bool IsEllipse => Kind is "Ellipse" or "Circle";
    public TopologyDrawingShape Copy() => (TopologyDrawingShape)MemberwiseClone();
    public static bool Supported(string? kind) => kind is "Rectangle" or "Square" or "Ellipse" or "Circle" or "Line";
    public static double Coordinate(double value) => double.IsFinite(value) ? Math.Clamp(value, 0, 20000) : 0;
    public void SetEnd(double x, double y)
    {
        x = Coordinate(x); y = Coordinate(y);
        if (Kind is "Square" or "Circle")
        {
            double side = Math.Max(Math.Abs(x - X1), Math.Abs(y - Y1));
            double sx = x < X1 ? -1 : 1, sy = y < Y1 ? -1 : 1;
            side = Math.Min(side, Math.Min(sx < 0 ? X1 : 20000 - X1, sy < 0 ? Y1 : 20000 - Y1));
            x = X1 + sx * side; y = Y1 + sy * side;
        }
        X2 = x; Y2 = y;
    }
    public void TranslateFrom(TopologyDrawingShape source, double dx, double dy)
    {
        dx = Math.Clamp(double.IsFinite(dx) ? dx : 0, -source.Left, 20000 - Math.Max(source.X1, source.X2));
        dy = Math.Clamp(double.IsFinite(dy) ? dy : 0, -source.Top, 20000 - Math.Max(source.Y1, source.Y2));
        X1 = source.X1 + dx; X2 = source.X2 + dx; Y1 = source.Y1 + dy; Y2 = source.Y2 + dy;
    }
    public bool HasSize => IsLine ? Math.Sqrt(Width * Width + Height * Height) >= 4 : Width >= 4 && Height >= 4;
}
