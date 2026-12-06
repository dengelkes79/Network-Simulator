using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Media;

namespace CertExamStudio_V2._0;

public sealed partial class NetworkTopologyEditor
{
    private Action? _leaveDrawingTextTool;
    private string? _drawingKind;
    private string? _selectionShapeId;
    private readonly TopologyDrawingShape _drawingStyle = new();
    private readonly Dictionary<string, ToggleButton> _drawingButtons = new();
    private Expander? _drawingPalette;
    private ComboBox? _drawingFill, _drawingStroke;
    private Slider? _drawingOpacity;
    private ComboBox? _drawingWidth;
    private CheckBox? _drawingDashed;
    private TopologyDrawingShape DrawingTemplate()
    { var shape = _drawingStyle.Copy(); shape.Kind = _drawingKind ?? "Rectangle"; return shape; }
    private FrameworkElement BuildDrawingPalette()
    {
        var panel = new StackPanel { Margin = new Thickness(3) };
        _drawingPalette = new Expander { Header = "Drawing palette", Content = panel, Margin = new Thickness(0, 3, 0, 8) };
        var tools = new WrapPanel(); panel.Children.Add(tools);
        foreach (var kind in new[] { "Pointer", "Square", "Rectangle", "Line", "Circle", "Ellipse" })
        {
            var button = new ToggleButton { Content = kind, MinWidth = 67, Padding = new Thickness(5, 4, 5, 4),
                Margin = new Thickness(2), ToolTip = kind == "Pointer" ? "Select, move or resize shapes" : "Click and drag to draw a " + kind.ToLowerInvariant() };
            System.Windows.Automation.AutomationProperties.SetName(button, "Drawing " + kind);
            _drawingButtons[kind] = button; tools.Children.Add(button);
            button.Click += (_, _) =>
            {
                if (kind != "Pointer" && !ReadDrawingStyle()) { UpdateDrawingPalette(); return; }
                SetDrawingTool(kind == "Pointer" || _drawingKind == kind ? null : kind);
            };
        }
        ComboBox ColorField(string title, string value)
        {
            panel.Children.Add(new TextBlock { Text = title, Margin = new Thickness(0, 4, 0, 2) });
            var box = new ComboBox { IsEditable = false, MaxDropDownHeight = 320,
                HorizontalContentAlignment = HorizontalAlignment.Stretch,
                ToolTip = "Choose a color by its swatch and name" };
            if (title == "Fill color") box.Items.Add(DrawingColorItem("No fill", "#00FFFFFF"));
            foreach (var color in new[] {
                ("White", "#FFFFFFFF"), ("Black", "#FF000000"),
                ("Light gray", "#FFE2E8F0"), ("Gray", "#FF808080"), ("Dark slate", "#FF475569"),
                ("Light blue", "#FFDBEAFE"), ("Blue", "#FF0070C0"), ("Dark blue", "#FF203864"),
                ("Pale teal", "#FFCCFBF1"), ("Teal", "#FF0F766E"), ("Cyan", "#FF00B0F0"),
                ("Mint", "#FFD1FAE5"), ("Light green", "#FFE2F0D9"), ("Lime", "#FF92D050"),
                ("Green", "#FF00B050"), ("Dark green", "#FF375623"),
                ("Pale yellow", "#FFFEF3C7"), ("Yellow", "#FFFFFF00"), ("Gold", "#FFFFC000"),
                ("Peach", "#FFFCE4D6"), ("Orange", "#FFED7D31"), ("Dark orange", "#FFC65911"),
                ("Light red", "#FFFECACA"), ("Red", "#FFFF0000"), ("Dark red", "#FFC00000"),
                ("Pink", "#FFFBCFE8"), ("Rose", "#FFDB2777"),
                ("Lavender", "#FFE9D5FF"), ("Purple", "#FF7030A0"), ("Dark purple", "#FF4C1D95"),
                ("Tan", "#FFE7D3B0"), ("Brown", "#FF843C0C") })
                box.Items.Add(DrawingColorItem(color.Item1, color.Item2));
            SelectDrawingColor(box, value);
            panel.Children.Add(box); return box;
        }
        _drawingFill = ColorField("Fill color", _drawingStyle.Fill);
        _drawingStroke = ColorField("Outline color", _drawingStyle.Stroke);
        panel.Children.Add(new TextBlock { Text = "Fill opacity (0% = no shading)", Margin = new Thickness(0, 5, 0, 0) });
        _drawingOpacity = new Slider { Minimum = 0, Maximum = 100, Value = 25, TickFrequency = 5, IsSnapToTickEnabled = true };
        var percent = new TextBlock { Text = "25%", HorizontalAlignment = HorizontalAlignment.Right };
        _drawingOpacity.ValueChanged += (_, _) => percent.Text = ((int)_drawingOpacity.Value) + "%";
        panel.Children.Add(_drawingOpacity); panel.Children.Add(percent);
        panel.Children.Add(new TextBlock { Text = "Outline width", Margin = new Thickness(0, 4, 0, 2) });
        _drawingWidth = new ComboBox { ItemsSource = new[] { 1d, 2d, 3d, 4d, 6d, 8d, 12d }, SelectedItem = 2d };
        panel.Children.Add(_drawingWidth);
        _drawingDashed = new CheckBox { Content = "Dashed outline", Margin = new Thickness(0, 5, 0, 2) }; panel.Children.Add(_drawingDashed);
        MakeButton(panel, "Apply style / use for new shapes", () =>
        {
            if (_itemsLocked || !ReadDrawingStyle()) return;
            var selected = _data.DrawingShapes.FirstOrDefault(s => s.Id == _selectionShapeId);
            if (selected != null)
            {
                var before = _data.Clone(); selected.Fill = _drawingStyle.Fill; selected.Stroke = _drawingStyle.Stroke;
                selected.FillOpacity = _drawingStyle.FillOpacity; selected.StrokeWidth = _drawingStyle.StrokeWidth; selected.Dashed = _drawingStyle.Dashed;
                Record(before);
            }
            Refresh();
        });
        panel.Children.Add(new TextBlock { Text = "Drag to draw. Pointer: drag a shape or its corner handles. Esc returns to Pointer. Shapes stay behind devices and cables.",
            TextWrapping = TextWrapping.Wrap, Foreground = Brushes.DimGray, Margin = new Thickness(0, 4, 0, 0) });
        UpdateDrawingPalette(); return _drawingPalette;
    }
    private static ComboBoxItem DrawingColorItem(string name, string color)
    {
        var brush = TopologyDrawingVisual.Brush(color, "#FF475569");
        var row = new StackPanel { Orientation = Orientation.Horizontal };
        row.Children.Add(new Border { Width = 30, Height = 18, Background = brush,
            BorderBrush = Brushes.Gray, BorderThickness = new Thickness(1),
            Margin = new Thickness(0, 1, 9, 1), VerticalAlignment = VerticalAlignment.Center,
            Child = brush.Color.A == 0 ? new TextBlock { Text = "×", TextAlignment = TextAlignment.Center,
                Foreground = Brushes.Firebrick, FontWeight = FontWeights.Bold } : null });
        row.Children.Add(new TextBlock { Text = name, VerticalAlignment = VerticalAlignment.Center });
        var item = new ComboBoxItem { Content = row, Tag = color, ToolTip = name };
        System.Windows.Automation.AutomationProperties.SetName(item, name);
        return item;
    }
    private static void SelectDrawingColor(ComboBox box, string color)
    {
        // Older exams may contain any custom shade. Keep its actual color even when
        // it is outside the named palette; selecting a shape must not replace it.
        var wanted = TopologyDrawingVisual.Brush(color, "#FF475569").Color;
        var item = box.Items.OfType<ComboBoxItem>().FirstOrDefault(i =>
            i.Tag is string value && TopologyDrawingVisual.Brush(value, "#FF475569").Color == wanted);
        if (item == null)
        {
            item = DrawingColorItem("Saved custom color", color); box.Items.Add(item);
        }
        box.SelectedItem = item;
    }
    private bool ReadDrawingStyle()
    {
        if (_drawingFill?.SelectedItem is not ComboBoxItem { Tag: string fill } ||
            _drawingStroke?.SelectedItem is not ComboBoxItem { Tag: string stroke }) return false;
        _drawingStyle.Fill = fill; _drawingStyle.Stroke = stroke;
        _drawingStyle.FillOpacity = (_drawingOpacity?.Value ?? 25) / 100;
        _drawingStyle.StrokeWidth = _drawingWidth?.SelectedItem is double width ? width : 2;
        _drawingStyle.Dashed = _drawingDashed?.IsChecked == true; return true;
    }
    private void UpdateDrawingPalette()
    {
        if (_drawingPalette != null) _drawingPalette.IsEnabled = !_itemsLocked && !_deleteMode;
        foreach (var pair in _drawingButtons) pair.Value.IsChecked = pair.Key == (_drawingKind ?? "Pointer");
    }
    private void SetDrawingTool(string? kind)
    {
        if (_itemsLocked || _deleteMode || kind != null && !TopologyDrawingShape.Supported(kind)) return;
        ClearClipboardAnnotationSelection();
        _drawingKind = kind; _textToolActive = false; _leaveDrawingTextTool?.Invoke();
        _selectedDevices.Clear(); _selectionDeviceId = null; _selectionLinkId = null;
        SetConnectionMode(false); Refresh();
        _toolStatus.Text = kind == null ? "Pointer: select and drag shapes; drag corner handles to resize." :
            "Draw " + kind.ToLowerInvariant() + ": click and drag on the canvas. Esc returns to Pointer.";
    }
    private void SelectDrawingShape(TopologyDrawingShape shape)
    {
        ClearClipboardAnnotationSelection();
        _selectionShapeId = shape.Id; _selectionDeviceId = null; _selectionLinkId = null; _selectedDevices.Clear();
        if (_drawingFill != null) SelectDrawingColor(_drawingFill, shape.Fill);
        if (_drawingStroke != null) SelectDrawingColor(_drawingStroke, shape.Stroke);
        if (_drawingOpacity != null) _drawingOpacity.Value = Math.Clamp(shape.FillOpacity * 100, 0, 100);
        if (_drawingWidth != null) _drawingWidth.SelectedItem = shape.StrokeWidth;
        if (_drawingDashed != null) _drawingDashed.IsChecked = shape.Dashed;
        RefreshProperties();
    }
    private void DeleteDrawingShape()
    {
        if (_itemsLocked) return;
        var shape = _data.DrawingShapes.FirstOrDefault(s => s.Id == _selectionShapeId);
        if (shape == null) return;
        var before = _data.Clone(); _data.DrawingShapes.Remove(shape); _selectionShapeId = null;
        Record(before); Refresh();
    }
    private bool ShowDrawingProperties()
    {
        var shape = _data.DrawingShapes?.FirstOrDefault(s => s.Id == _selectionShapeId);
        if (shape == null) { _selectionShapeId = null; return false; }
        _properties.Children.Add(new TextBlock { Text = shape.Kind + " annotation", FontSize = 16, FontWeight = FontWeights.SemiBold });
        _properties.Children.Add(new TextBlock { Text = "Select Pointer to move or resize. Change shading in the Drawing palette, then Apply style.",
            TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 5, 0, 6) });
        var fields = new List<TextBox>();
        foreach (var entry in new[] { ("Start X", shape.X1), ("Start Y", shape.Y1), ("End X", shape.X2), ("End Y", shape.Y2) })
        {
            _properties.Children.Add(new TextBlock { Text = entry.Item1 });
            var box = new TextBox { Text = entry.Item2.ToString("0.##", CultureInfo.InvariantCulture), IsReadOnly = _itemsLocked, Margin = new Thickness(0, 2, 0, 4) };
            _properties.Children.Add(box); fields.Add(box);
        }
        if (!_itemsLocked)
        {
            MakeButton(_properties, "Apply geometry", () =>
            {
                var values = new List<double>();
                foreach (var field in fields)
                {
                    if (!double.TryParse(field.Text, NumberStyles.Float, CultureInfo.InvariantCulture, out double value) || !double.IsFinite(value) || value < 0 || value > 20000)
                    { MessageBox.Show(this, "Coordinates must be between 0 and 20000."); return; }
                    values.Add(value);
                }
                var candidate = shape.Copy(); candidate.X1 = values[0]; candidate.Y1 = values[1]; candidate.SetEnd(values[2], values[3]);
                if (!candidate.HasSize) { MessageBox.Show(this, "Draw a shape at least 4 units wide and high, or a line at least 4 units long."); return; }
                var before = _data.Clone(); shape.X1 = candidate.X1; shape.Y1 = candidate.Y1; shape.X2 = candidate.X2; shape.Y2 = candidate.Y2;
                Record(before); Refresh();
            });
            MakeButton(_properties, "Delete shape", DeleteDrawingShape);
        }
        return true;
    }
}
