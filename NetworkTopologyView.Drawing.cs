using System;
using System.Collections.Generic;
using System.Linq;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Shapes;

namespace CertExamStudio_V2._0;

public sealed partial class NetworkTopologyView
{
    private readonly TopologyDrawingShape? _drawingTool;
    private string? _selectedShapeId;
    private readonly Action<TopologyDrawingShape>? _selectedShape;
    private readonly Dictionary<string, Path> _shapeViews = new();
    private readonly List<FrameworkElement> _shapeHandles = new();
    private Action? _cancelDrawingGesture;
    public void CancelDrawingGesture() => _cancelDrawingGesture?.Invoke();
    public void ClearDrawingSelection()
    {
        _selectedShapeId = null;
        foreach (var handle in _shapeHandles) _canvas.Children.Remove(handle);
        _shapeHandles.Clear();
    }
    private TopologyDrawingShape? FindDrawingAt(Point point) => _navigationData?.DrawingShapes?.AsEnumerable().Reverse().FirstOrDefault(shape =>
    {
        var geometry = TopologyDrawingVisual.Geometry(shape);
        var pen = TopologyDrawingVisual.Pen(shape); pen.Thickness = Math.Max(10, pen.Thickness);
        return (!shape.IsLine && geometry.FillContains(point)) || geometry.StrokeContains(pen, point);
    });
    private bool DrawingEditable => !_itemsLocked && _annotationsChanged != null && _selectedShape != null;
    private static double DrawingRight(NetworkTopologyData? data) => Math.Max(
        data?.DrawingShapes?.Select(s => Math.Max(TopologyDrawingShape.Coordinate(s.X1), TopologyDrawingShape.Coordinate(s.X2)) + 24).DefaultIfEmpty(0).Max() ?? 0,
        data?.CanvasLabels?.Select(s => s.X + 400).DefaultIfEmpty(0).Max() ?? 0);
    private static double DrawingBottom(NetworkTopologyData? data) => Math.Max(
        data?.DrawingShapes?.Select(s => Math.Max(TopologyDrawingShape.Coordinate(s.Y1), TopologyDrawingShape.Coordinate(s.Y2)) + 24).DefaultIfEmpty(0).Max() ?? 0,
        data?.CanvasLabels?.Select(s => s.Y + s.FontSize * 3 + 24).DefaultIfEmpty(0).Max() ?? 0);
    private Point DrawingPoint(MouseEventArgs e)
    {
        var point = e.GetPosition(_canvas);
        return new Point(TopologyDrawingShape.Coordinate(_snapToGrid ? Snap(point.X) : point.X),
            TopologyDrawingShape.Coordinate(_snapToGrid ? Snap(point.Y) : point.Y));
    }
    private void RenderDrawingShapes(NetworkTopologyData data)
    {
        _shapeViews.Clear(); _shapeHandles.Clear();
        foreach (var shape in data.DrawingShapes ?? new())
        {
            var view = TopologyDrawingVisual.Make(shape, DrawingEditable || _deleteObject != null);
            Panel.SetZIndex(view, -10); _canvas.Children.Add(view); _shapeViews[shape.Id] = view;
            if (!DrawingEditable) continue;
            view.Cursor = Cursors.SizeAll;
            view.MouseLeftButtonDown += (_, e) =>
            {
                if (_drawingTool != null || _connecting || _deleteObject != null || _textToolActive) return;
                BeginShapeBodyDrag(data, shape, e);
            };
            var menu = new ContextMenu();
            void Item(string title, Action action)
            { var item = new MenuItem { Header = title }; item.Click += (_, _) => action(); menu.Items.Add(item); }
            Item("Select shape / edit shading", () => { _selectedShapeId = shape.Id; _selectedShape?.Invoke(shape); ShowShapeHandles(data, shape); });
            Item("Bring shape forward", () => ReorderShape(data, shape, true));
            Item("Send shape backward", () => ReorderShape(data, shape, false));
            Item("Delete shape", () => { var before = data.Clone(); data.DrawingShapes!.Remove(shape); _annotationsChanged?.Invoke(before); });
            view.ContextMenu = menu;
        }
        if (DrawingEditable && _deleteObject == null && _drawingTool == null && !_textToolActive)
        {
            var selected = data.DrawingShapes?.FirstOrDefault(s => s.Id == _selectedShapeId);
            if (selected != null) ShowShapeHandles(data, selected);
        }
    }
    private void BeginShapeBodyDrag(NetworkTopologyData data, TopologyDrawingShape shape, MouseButtonEventArgs e)
    {
        if (_clipboardShapes?.Contains(shape.Id) == true &&
            _selection.Count + (_clipboardLabels?.Count ?? 0) + _clipboardShapes.Count > 1)
        {
            ClearDrawingSelection();
            BeginSelectionMove(data, e);
            return;
        }
        _selectedShapeId = shape.Id;
        _selectedShape?.Invoke(shape);
        ShowShapeHandles(data, shape);
        BeginShapeDrag(data, shape, e, 0);
        e.Handled = true;
    }
    private void ReorderShape(NetworkTopologyData data, TopologyDrawingShape shape, bool forward)
    {
        if (!DrawingEditable) return;
        int index = data.DrawingShapes.IndexOf(shape), next = index + (forward ? 1 : -1);
        if (index < 0 || next < 0 || next >= data.DrawingShapes.Count) return;
        var before = data.Clone(); data.DrawingShapes.RemoveAt(index); data.DrawingShapes.Insert(next, shape);
        _annotationsChanged?.Invoke(before);
    }
    private void UpdateShapeVisual(TopologyDrawingShape shape)
    {
        if (_shapeViews.TryGetValue(shape.Id, out var view)) view.Data = TopologyDrawingVisual.Geometry(shape);
        if (_shapeHandles.Count == 2)
        {
            Canvas.SetLeft(_shapeHandles[0], shape.X1 - 5); Canvas.SetTop(_shapeHandles[0], shape.Y1 - 5);
            Canvas.SetLeft(_shapeHandles[1], shape.X2 - 5); Canvas.SetTop(_shapeHandles[1], shape.Y2 - 5);
        }
        UpdateNavigationExtent(true);
    }
    private void ShowShapeHandles(NetworkTopologyData data, TopologyDrawingShape shape)
    {
        foreach (var old in _shapeHandles) _canvas.Children.Remove(old);
        _shapeHandles.Clear();
        for (int end = 1; end <= 2; end++)
        {
            int endpoint = end;
            var handle = new Rectangle { Width = 10, Height = 10, Fill = Brushes.White,
                Stroke = Brushes.DodgerBlue, StrokeThickness = 2, Cursor = Cursors.SizeNWSE,
                Tag = shape, ToolTip = shape.IsLine ? "Drag endpoint" : "Drag corner to resize" };
            Panel.SetZIndex(handle, 9); _canvas.Children.Add(handle); _shapeHandles.Add(handle);
            Canvas.SetLeft(handle, (end == 1 ? shape.X1 : shape.X2) - 5);
            Canvas.SetTop(handle, (end == 1 ? shape.Y1 : shape.Y2) - 5);
            handle.MouseLeftButtonDown += (_, e) => { BeginShapeDrag(data, shape, e, endpoint); e.Handled = true; };
        }
    }
    private void BeginShapeDrag(NetworkTopologyData data, TopologyDrawingShape shape, MouseButtonEventArgs e, int endpoint)
    {
        if (!DrawingEditable || _drawingTool != null || _connecting || _deleteObject != null || _textToolActive) return;
        var before = data.Clone(); var original = shape.Copy(); var start = DrawingPoint(e);
        _canvas.Focus();
        if (!_canvas.CaptureMouse()) return;
        bool active = true;
        void Restore() { shape.X1 = original.X1; shape.Y1 = original.Y1; shape.X2 = original.X2; shape.Y2 = original.Y2; UpdateShapeVisual(shape); }
        void Cleanup()
        {
            _canvas.MouseMove -= Move; _canvas.MouseLeftButtonUp -= Up;
            _canvas.LostMouseCapture -= Lost; Unloaded -= Unload;
        }
        void Finish(bool commit)
        {
            if (!active) return; active = false; _cancelDrawingGesture = null; Cleanup();
            if (!commit || !shape.HasSize) Restore();
            _canvas.ReleaseMouseCapture();
            UpdateNavigationExtent();
            if (commit && (shape.X1 != original.X1 || shape.Y1 != original.Y1 || shape.X2 != original.X2 || shape.Y2 != original.Y2))
                _annotationsChanged?.Invoke(before);
        }
        void Move(object sender, MouseEventArgs args)
        {
            if (args.LeftButton != MouseButtonState.Pressed) { Finish(false); return; }
            var at = DrawingPoint(args);
            if (endpoint == 0) shape.TranslateFrom(original, at.X - start.X, at.Y - start.Y);
            else if (endpoint == 2) shape.SetEnd(at.X, at.Y);
            else
            {
                // Anchor the opposite corner even for a reversed circle/square.
                shape.X1 = original.X2; shape.Y1 = original.Y2; shape.SetEnd(at.X, at.Y);
                (shape.X1, shape.X2) = (shape.X2, shape.X1); (shape.Y1, shape.Y2) = (shape.Y2, shape.Y1);
            }
            UpdateShapeVisual(shape); args.Handled = true;
        }
        void Up(object sender, MouseButtonEventArgs args) { Finish(true); args.Handled = true; }
        void Lost(object sender, MouseEventArgs args) => Finish(false);
        void Unload(object sender, RoutedEventArgs args) => Finish(false);
        _cancelDrawingGesture = () => Finish(false);
        _canvas.MouseMove += Move; _canvas.MouseLeftButtonUp += Up; _canvas.LostMouseCapture += Lost; Unloaded += Unload;
    }
    private void ConfigureDrawing(NetworkTopologyData data)
    {
        if (DrawingEditable) _canvas.Focusable = true;
        if (_drawingTool == null && DrawingEditable && _deleteObject == null)
        {
            _canvas.MouseLeftButtonDown += (_, e) =>
            {
                if (!ReferenceEquals(e.OriginalSource, _canvas) || _connecting || _textToolActive) return;
                var shape = FindDrawingAt(e.GetPosition(_canvas));
                if (shape == null) return;
                BeginShapeBodyDrag(data, shape, e);
            };
        }
        if (_drawingTool == null || !DrawingEditable || _deleteObject != null) return;
        _canvas.Cursor = Cursors.Cross; _canvas.ForceCursor = true;
        _canvas.PreviewMouseLeftButtonDown += (_, e) =>
        {
            if (e.ClickCount != 1) { e.Handled = true; return; }
            var start = DrawingPoint(e); var shape = _drawingTool.Copy(); shape.Id = Guid.NewGuid().ToString("N");
            shape.X1 = shape.X2 = start.X; shape.Y1 = shape.Y2 = start.Y;
            var preview = TopologyDrawingVisual.Make(shape, false); Panel.SetZIndex(preview, -9);
            _canvas.Focus();
            if (!_canvas.CaptureMouse()) return;
            _canvas.Children.Add(preview); e.Handled = true; bool active = true;
            void Cleanup()
            {
                _canvas.PreviewMouseMove -= Move; _canvas.PreviewMouseLeftButtonUp -= Up;
                _canvas.LostMouseCapture -= Lost; Unloaded -= Unload;
            }
            void Finish(bool commit)
            {
                if (!active) return; active = false; _cancelDrawingGesture = null; Cleanup(); _canvas.Children.Remove(preview); _canvas.ReleaseMouseCapture();
                if (commit && shape.HasSize)
                {
                    var before = data.Clone(); (data.DrawingShapes ??= new()).Add(shape);
                    _selectedShape?.Invoke(shape); _annotationsChanged?.Invoke(before);
                }
                UpdateNavigationExtent();
            }
            void Move(object sender, MouseEventArgs args)
            {
                if (args.LeftButton != MouseButtonState.Pressed) { Finish(false); return; }
                var at = DrawingPoint(args); shape.SetEnd(at.X, at.Y); preview.Data = TopologyDrawingVisual.Geometry(shape);
                args.Handled = true;
            }
            void Up(object sender, MouseButtonEventArgs args)
            { var at = DrawingPoint(args); shape.SetEnd(at.X, at.Y); Finish(true); args.Handled = true; }
            void Lost(object sender, MouseEventArgs args) => Finish(false);
            void Unload(object sender, RoutedEventArgs args) => Finish(false);
            _cancelDrawingGesture = () => Finish(false);
            _canvas.PreviewMouseMove += Move; _canvas.PreviewMouseLeftButtonUp += Up; _canvas.LostMouseCapture += Lost; Unloaded += Unload;
        };
    }
}
