// CERTEXAM_R84D_DESIGNER_HOSTNAME_LABELS
// CERTEXAM_R76D_DYNAMIC_HOSTNAME_IDENTITY
// CERTEXAM_PBQ_GRADING_PHASE1
// CERTEXAM_R53_CLOSE_ALL_CONSOLES
// CERTEXAM_R52_OFFLINE_OSPF_TICK
// CERTEXAM_R47_OSPF_ECMP_OPEN_ALL
// CERTEXAM_R42_INDEPENDENT_WINDOWS
// CERTEXAM_R41_CABLE_SYSLOG
// CERTEXAM_R40_IPMAP_LINK_SYSLOG
// PHASE3C_R31_RIP_IPMAP
// PHASE3B_R30_TEXT_TOOL
// PHASE3B_R27_DIRECT_TEXT_DRAG
// PHASE3B_R26_LOOPBACK_CANVAS_TEXT
// CERTEXAM_PHASE3A_R15_CONSOLE_CONTEXT
// PHASE3A_R12_LOOPBACK_INTERFACE_STATUS
// PHASE2_INFRA_ICONS_CONNECT_BOLT_20261021
// v2.6.6.0: re-anchor custom labels after movement R2 (2026-10-20)
// v2.6.6.0: draggable device and connection labels
// v2.6.6.0: drag palette + interface-click link tool
// v2.6.6.0 dedicated three-panel layout (revision 2)
// v2.6.6.0 interface endpoint / properties update
// v2.6.6.0: draggable topology devices with live links and movement history.
// CertExam Studio v2.6.6.0 — Network Topology PBQ foundation.
// Authoring-only physical/logical diagram. Routing and ACL simulation are deliberately deferred.
using System;
using System.Collections.Generic;
using System.IO;
using Microsoft.Win32;
using System.Linq;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Security.Cryptography;
using System.Text;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Shapes;
using System.Windows.Input;
using System.Windows.Media.Imaging;

namespace CertExamStudio_V2._0
{
    public sealed class TopologyDevice
    {
        [JsonIgnore] public bool PoweredOn { get; set; } = true;
        [JsonIgnore] public int PowerGeneration { get; set; }
        // R76d: stable hardware identity derives from Id, never from hostname.
        [JsonIgnore] public string SerialNumber => "CES-" + (Kind == "Router" ? "R" : "D") + "-" + Id.Replace("-", "").ToUpperInvariant();
        public bool UseDisplayName { get; set; }
        [JsonIgnore] public string DisplayLabel => Name;
        [JsonIgnore] public string DisplayHostname =>
            !string.IsNullOrWhiteSpace(Cli?.Hostname) ? Cli.Hostname : Name;
        [JsonIgnore] public string BaseMacAddress => MacAddressFor("base");
        public string MacAddressFor(string port)
        {
            var bytes = SHA256.HashData(Encoding.UTF8.GetBytes(Id + ":" + port.ToUpperInvariant()));
            // 02 = locally administered, unicast. Derivation is repeatable across reloads.
            return $"02:{bytes[0]:X2}:{bytes[1]:X2}:{bytes[2]:X2}:{bytes[3]:X2}:{bytes[4]:X2}";
        }
        public override string ToString() => DisplayHostname;

        public string Id { get; set; } = Guid.NewGuid().ToString("N");
        public string Name { get; set; } = "Router1";
        public string Kind { get; set; } = "Router";
        public string ComponentModel { get; set; } = "";
        public Dictionary<int,string> SerialCards { get; set; } = new();
        [JsonIgnore] public string ComponentKind => ComponentModel == "CiscoNexus" && Kind == "Layer3Switch" ? "NexusSwitch" :
            ComponentModel == "Cisco3650" && Kind == "Layer3Switch" ? "Catalyst3650" :
            ComponentModel == "Cisco2960" && Kind == "Switch" ? "Catalyst2960" :
            Kind == "Router" && TopologyConnectionRules.ModularRouter(ComponentModel) ? ComponentModel : Kind;
        public double X { get; set; } = 100;
        public double Y { get; set; } = 100;
        public List<string> Interfaces { get; set; } = new();
        // CERTEXAM_PHASE3A_CLI_20261022
        public TopologyCliState Cli { get; set; } = new();
        public double NameOffsetX { get; set; }
        public double NameOffsetY { get; set; }
    }

    public sealed class TopologyLink
    {
        public string Id { get; set; } = Guid.NewGuid().ToString("N");
        public string FromId { get; set; } = "";
        public string ToId { get; set; } = "";
        public string Label { get; set; } = "Ethernet";
        public string FromInterface { get; set; } = "";
        public string ToInterface { get; set; } = "";
        // Null preserves implicit clocking for older topologies.
        public bool? SerialDceAtFrom { get; set; }
        public double LabelOffsetX { get; set; }
        public double LabelOffsetY { get; set; }
        public double FromOffsetX { get; set; }
        public double FromOffsetY { get; set; }
        public double ToOffsetX { get; set; }
        public double ToOffsetY { get; set; }
    }

    public sealed class TopologyCanvasLabel
    {
        public string Id { get; set; } = Guid.NewGuid().ToString("N");
        public string Text { get; set; } = "New label";
        public double X { get; set; }
        public double Y { get; set; }
        public double FontSize { get; set; } = 16;
    }
    public sealed class NetworkTopologyData
    {
        public List<PbqGradingRule> GradingRules { get; set; } = new();
        public List<TopologyCanvasLabel> CanvasLabels { get; set; } = new();
        public List<TopologyDrawingShape> DrawingShapes { get; set; } = new();
        public List<TopologyDevice> Devices { get; set; } = new();
        public List<TopologyLink> Links { get; set; } = new();
        public NetworkTopologyData Clone() => JsonSerializer.Deserialize<NetworkTopologyData>(JsonSerializer.Serialize(this))!;
    }

    public sealed partial class NetworkTopologyView : Grid
    {
        // STAGE1_NAVIGATION_20261021 - view-only navigation; persisted topology is unchanged.
        private readonly Canvas _canvas = new() { Background = Brushes.WhiteSmoke, Width = 340, Height = 350 };
        private readonly Action<NetworkTopologyData>? _annotationsChanged;
        private readonly Action<object>? _deleteObject;
        private readonly List<(TopologyLink Link, Polyline Cable)> _linkHitTargets = new();
        private readonly Line _connectionPreview = new() { Stroke = Brushes.DodgerBlue,
            StrokeDashArray = new DoubleCollection { 4, 3 }, IsHitTestVisible = false,
            Visibility = Visibility.Collapsed };
        private bool _connecting;
        private TopologyDevice? _connectionPreviewFrom;
        private static readonly Lazy<Cursor> DeleteCursor = new(CreateDeleteCursor);
        private bool _textToolActive;
        private Point _lastCanvasContextPoint;
        private ScrollViewer? _navigationScroll;
        private (string Text, double Size, double X, double Y)? PromptCanvasText(string caption, string current, double size, double x, double y)
        {
            var dialog = new Window { Title=caption, Width=390, Height=290,
                WindowStartupLocation=WindowStartupLocation.CenterOwner, ResizeMode=ResizeMode.NoResize };
            if (Window.GetWindow(this) is Window owner) dialog.Owner=owner;
            var stack=new StackPanel { Margin=new Thickness(12) };
            dialog.Content=stack;
            stack.Children.Add(new TextBlock { Text="Text" });
            var text=new TextBox { Text=current, AcceptsReturn=true, Height=76,
                TextWrapping=TextWrapping.Wrap };
            stack.Children.Add(text);
            stack.Children.Add(new TextBlock { Text="Font size / X / Y" });
            var fields=new StackPanel { Orientation=Orientation.Horizontal };
            TextBox Field(double number) { var f=new TextBox { Text=number.ToString(System.Globalization.CultureInfo.InvariantCulture), Width=90, Margin=new Thickness(0,4,7,4) };fields.Children.Add(f);return f; }
            var font=Field(size);var left=Field(x);var top=Field(y);
            stack.Children.Add(fields);
            var ok=new Button { Content="Save label", Width=120, HorizontalAlignment=HorizontalAlignment.Right, Margin=new Thickness(0,10,0,0) };
            ok.Click += (_, _) => dialog.DialogResult=true;
            stack.Children.Add(ok);
            if (dialog.ShowDialog()!=true || string.IsNullOrWhiteSpace(text.Text)) return null;
            if (!double.TryParse(font.Text,System.Globalization.NumberStyles.Float,System.Globalization.CultureInfo.InvariantCulture,out double sz) ||
                !double.TryParse(left.Text,System.Globalization.NumberStyles.Float,System.Globalization.CultureInfo.InvariantCulture,out double px) ||
                !double.TryParse(top.Text,System.Globalization.NumberStyles.Float,System.Globalization.CultureInfo.InvariantCulture,out double py) ||
                sz<8 || sz>72 || px<0 || py<0) { MessageBox.Show("Invalid label size or coordinates.");return null; }
            return (text.Text,sz,px,py);
        }
        private NetworkTopologyData? _navigationData;
        private double _zoom = 1.0;
        private bool _showGrid;
        private bool _snapToGrid;
        public bool SnapToGrid => _snapToGrid;
        public static double Snap(double n) => Math.Max(0, Math.Round(n / 20.0) * 20.0);
        private static Brush MakeGridBrush()
        {
            var pen = new Pen(new SolidColorBrush(Color.FromRgb(222, 229, 238)), 0.6);
            var drawing = new GeometryDrawing(null, pen, new RectangleGeometry(new Rect(0, 0, 20, 20)));
            var brush = new DrawingBrush(drawing) { TileMode = TileMode.Tile,
                Viewport = new Rect(0, 0, 20, 20), ViewportUnits = BrushMappingMode.Absolute,
                Stretch = Stretch.None };
            if (brush.CanFreeze) brush.Freeze();
            return brush;
        }
        public void SetNavigation(double zoom, bool grid, bool snap)
        {
            _zoom = Math.Clamp(zoom, .25, 3.0);
            _showGrid = grid; _snapToGrid = snap;
            _canvas.Background = grid ? MakeGridBrush() : Brushes.WhiteSmoke;
            _canvas.LayoutTransform = new ScaleTransform(_zoom, _zoom);
            UpdateConnectionPreview();
            // STAGE1_ZOOM_SCROLL_SYNC_20261021: recalculate extent after the zoom layout pass.
            UpdateNavigationExtent();
            Dispatcher.BeginInvoke(new Action(() =>
            {
                if (_navigationScroll == null) return;
                _navigationScroll.UpdateLayout();
                UpdateNavigationExtent();
                Dispatcher.BeginInvoke(new Action(() =>
                {
                    UpdateNavigationExtent();
                    _navigationScroll?.InvalidateMeasure();
                    UpdateConnectionPreview();
                }), System.Windows.Threading.DispatcherPriority.Background);
            }), System.Windows.Threading.DispatcherPriority.Loaded);
        }
        public double CalculateFitZoom()
        {
            if (_navigationScroll == null || _navigationData == null) return 1;
            double width = Math.Max(250, _navigationData.Devices.Select(d => d.X + 150).DefaultIfEmpty(340).Max());
            double height = Math.Max(220, _navigationData.Devices.Select(d => d.Y + 120).DefaultIfEmpty(350).Max());
            width = Math.Max(width, DrawingRight(_navigationData)); height = Math.Max(height, DrawingBottom(_navigationData));
            return Math.Clamp(Math.Min((_navigationScroll.ActualWidth - 20) / width,
                (_navigationScroll.ActualHeight - 20) / height), .25, 3.0);
        }
        // STAGE1_DYNAMIC_EXTENT_FIX_20261021: virtual extent fits viewport until content approaches its edge.
        private void UpdateNavigationExtent(bool duringDrag = false)
        {
            if (_navigationScroll == null || _navigationScroll.ActualWidth < 1 || _navigationScroll.ActualHeight < 1) return;
            // ScrollViewer reserves no space for bars when content fits. Avoid rounding-triggered bars.
            double viewportW = Math.Max(340, (_navigationScroll.ActualWidth - 3) / _zoom);
            double viewportH = Math.Max(350, (_navigationScroll.ActualHeight - 3) / _zoom);
            double usedW = (_navigationData?.Devices.Select(d => d.X + DeviceWidth + 18).DefaultIfEmpty(0).Max()) ?? 0;
            double usedH = (_navigationData?.Devices.Select(d => d.Y + DeviceHeight + 18).DefaultIfEmpty(0).Max()) ?? 0;
            usedW = Math.Max(usedW, DrawingRight(_navigationData)); usedH = Math.Max(usedH, DrawingBottom(_navigationData));
            // When a device nears the right/bottom edge, enlarge before the pointer hits the boundary.
            // Keep the extra space only for the duration of the drag.
            if (duringDrag)
            {
                double thresholdX = _canvas.Width - 95;
                double thresholdY = _canvas.Height - 95;
                if (usedW > thresholdX) usedW = Math.Max(usedW + 260, _canvas.Width + 260);
                else usedW = Math.Max(usedW, _canvas.Width);
                if (usedH > thresholdY) usedH = Math.Max(usedH + 260, _canvas.Height + 260);
                else usedH = Math.Max(usedH, _canvas.Height);
            }
            _canvas.Width = Math.Max(viewportW, usedW);
            _canvas.Height = Math.Max(viewportH, usedH);
        }
        private readonly Action<TopologyDevice, double, double, double, double>? _moved;
        private readonly Action<TopologyDevice>? _selected;
        private readonly Action<TopologyLink>? _selectedLink;
        private readonly Action<TopologyDevice>? _editDevice;
        private readonly Action<TopologyDevice>? _consoleDevice;
        private readonly Action<TopologyDevice>? _deleteDevice;
        private readonly Action<TopologyLink>? _editLink;
        private readonly Action<TopologyLink>? _deleteLink;
        private readonly Func<TopologyDevice, bool>? _connectionClick;
        private readonly Action<string, double, double>? _paletteDrop;
        private readonly Action<string, string, double, double, double, double>? _labelMoved;
        private readonly HashSet<string> _selection;
        private readonly Action<HashSet<string>>? _selectionChanged;
        private readonly HashSet<string>? _clipboardLabels;
        private readonly HashSet<string>? _clipboardShapes;
        private readonly HashSet<string>? _selectedCables;
        private readonly Dictionary<string, TextBlock> _canvasLabelViews = new();
        private readonly List<Rectangle> _annotationSelectionOutlines = new();
        private readonly Action<TopologyCanvasLabel>? _copyCanvasLabel;
        private readonly Action<NetworkTopologyData>? _groupMoved;
        // STAGE2_VIEW_CONTROLS_20261021: view-only display and editor lock states.
        private bool _interfaceLabelsVisible;
        private bool _objectNamesVisible;
        private bool _cliHostnamesVisible;
        private readonly List<TextBlock> _interfaceLabelViews = new();
        private readonly List<Shape> _linkIndicators = new();
        private readonly List<Action> _linkStatusUpdates = new();

        private static bool SerialCable(TopologyLink link) =>
            TopologyConnectionRules.IsSerial(link.FromInterface) || TopologyConnectionRules.IsSerial(link.ToInterface);

        internal void UpdateLinkIndicators()
        {
            foreach (var update in _linkStatusUpdates) update();
        }
        private readonly List<(Polyline Cable, TextBlock Caption, string Ports, string Status)> _cableTooltips = new();
        private bool _interfaceLabelsOnHover;
        private bool _linkIndicatorsVisible;
        private bool _cableTypeLabelsVisible;
        private readonly bool _itemsLocked;
        private readonly Dictionary<string, TextBlock> _nameViews = new();
        internal bool PlacePaletteDevice(string kind, bool atPointer)
        {
            if (_paletteDrop == null || _itemsLocked || _deleteObject != null || _navigationScroll == null)
                return false;

            Point position;
            if (atPointer)
            {
                var hit = InputHitTest(Mouse.GetPosition(this)) as DependencyObject;
                while (hit != null && !ReferenceEquals(hit, _canvas))
                    hit = hit is Visual ? VisualTreeHelper.GetParent(hit) : LogicalTreeHelper.GetParent(hit);
                if (hit == null) return false;
                position = Mouse.GetPosition(_canvas);
            }
            else
            {
                var center = new Point(_navigationScroll.ViewportWidth / 2, _navigationScroll.ViewportHeight / 2);
                position = _navigationScroll.TranslatePoint(center, _canvas);
            }
            _paletteDrop(kind, Math.Max(0, position.X - DeviceWidth / 2), Math.Max(0, position.Y - DeviceHeight / 2));
            return true;
        }
        private const double DeviceWidth = 110;
        private const double DeviceHeight = 76;
        public NetworkTopologyView(NetworkTopologyData? data,
            Action<TopologyDevice, double, double, double, double>? moved = null,
            Action<TopologyDevice>? selected = null,
            Action<TopologyLink>? selectedLink = null,
            Action<TopologyDevice>? editDevice = null,
            Action<TopologyDevice>? deleteDevice = null,
            Action<TopologyLink>? editLink = null,
            Action<TopologyLink>? deleteLink = null,
            Func<TopologyDevice, bool>? connectionClick = null,
            Action<string, double, double>? paletteDrop = null,
            Action<string, string, double, double, double, double>? labelMoved = null,
            HashSet<string>? selection = null,
            Action<HashSet<string>>? selectionChanged = null,
            Action<NetworkTopologyData>? groupMoved = null,
            bool interfaceLabelsVisible = true,
            bool itemsLocked = false,
            Action<TopologyDevice>? consoleDevice = null,
            Action<NetworkTopologyData>? annotationsChanged = null,
            bool textToolActive = false,
            Action<object>? deleteObject = null,
            TopologyDrawingShape? drawingTool = null, string? selectedShapeId = null,
            Action<TopologyDrawingShape>? selectedShape = null,
            HashSet<string>? clipboardLabels = null, HashSet<string>? clipboardShapes = null,
            Action<TopologyCanvasLabel>? copyCanvasLabel = null,
            HashSet<string>? selectedCables = null, Action<object>? toggleSelection = null,
            bool objectNamesVisible = true, bool cliHostnamesVisible = true,
            bool interfaceLabelsOnHover = false, bool linkIndicatorsVisible = true, bool cableTypeLabelsVisible = true)
        {
            _annotationsChanged = annotationsChanged;
            _clipboardLabels = clipboardLabels;
            _clipboardShapes = clipboardShapes;
            _selectedCables = selectedCables;
            _copyCanvasLabel = copyCanvasLabel;
            _deleteObject = deleteObject;
            _textToolActive = textToolActive;
            _drawingTool = drawingTool; _selectedShapeId = selectedShapeId; _selectedShape = selectedShape;
            _moved = moved;
            _selected = selected;
            _selectedLink = selectedLink;
            _editDevice = editDevice; _deleteDevice = deleteDevice; _consoleDevice = consoleDevice;
            _editLink = editLink; _deleteLink = deleteLink;
            _connectionClick = connectionClick; _paletteDrop = paletteDrop; _labelMoved = labelMoved;
            _selection = selection ?? new HashSet<string>();
            _selectionChanged = selectionChanged;
            _groupMoved = groupMoved;
            _interfaceLabelsVisible = interfaceLabelsVisible;
            _objectNamesVisible = objectNamesVisible;
            _cliHostnamesVisible = cliHostnamesVisible;
            _interfaceLabelsOnHover = interfaceLabelsOnHover;
            _linkIndicatorsVisible = linkIndicatorsVisible;
            _cableTypeLabelsVisible = cableTypeLabelsVisible;
            _itemsLocked = itemsLocked;
            _canvas.Focusable = selection != null;
            _canvas.PreviewMouseLeftButtonDown += (_, _) =>
            {
                if (_canvas.Focusable && !_canvas.IsKeyboardFocusWithin) _canvas.Focus();
            };
            _canvas.PreviewMouseLeftButtonDown += (_, e) =>
            {
                if (!_connecting || _itemsLocked) return;
                // A connection click must not also drag a device/name, edit text or start a marquee.
                e.Handled = true;
                var hit = e.OriginalSource as DependencyObject;
                while (hit != null && !ReferenceEquals(hit, _canvas))
                {
                    if (hit is FrameworkElement { Tag: TopologyDevice device })
                    {
                        _connectionClick?.Invoke(device);
                        return;
                    }
                    hit = hit is Visual ? VisualTreeHelper.GetParent(hit) : LogicalTreeHelper.GetParent(hit);
                }
            };
            _canvas.PreviewMouseLeftButtonDown += (_, e) =>
            {
                if (toggleSelection == null || _itemsLocked || _connecting || _deleteObject != null ||
                    _textToolActive || _drawingTool != null) return;
                if ((Keyboard.Modifiers & ModifierKeys.Control) == 0)
                {
                    if (_selectedCables?.Count > 0)
                    {
                        _selectedCables.Clear();
                        UpdateCableSelection();
                    }
                    return;
                }

                object? target = null;
                var hit = e.OriginalSource as DependencyObject;
                while (hit != null && !ReferenceEquals(hit, _canvas))
                {
                    if (hit is FrameworkElement { Tag: TopologyDevice or TopologyLink or TopologyCanvasLabel or TopologyDrawingShape } element)
                    {
                        target = element.Tag;
                        break;
                    }
                    hit = hit is Visual ? VisualTreeHelper.GetParent(hit) : LogicalTreeHelper.GetParent(hit);
                }
                var point = e.GetPosition(_canvas);
                target ??= (object?)FindDrawingAt(point) ?? FindLinkAt(point);
                if (target == null) return;
                e.Handled = true;
                toggleSelection(target);
            };
            _canvas.PreviewMouseMove += (_, _) => UpdateConnectionPreview();
            _canvas.MouseEnter += (_, _) => UpdateConnectionPreview();
            _canvas.MouseLeave += (_, _) => _connectionPreview.Visibility = Visibility.Collapsed;
            Loaded += (_, _) => UpdateConnectionPreview();
            if (_deleteObject != null)
            {
                // Scope the X to the canvas, including children with drag/hand cursors.
                _canvas.Cursor = _itemsLocked ? Cursors.No : DeleteCursor.Value;
                _canvas.ForceCursor = true;
                _canvas.PreviewMouseLeftButtonDown += (_, e) =>
                {
                    // Handle the preview event before selection, dragging or double-click actions.
                    // Blank-canvas clicks are consumed too, without leaving delete mode.
                    e.Handled = true;
                    if (_itemsLocked) return;
                    var hit = e.OriginalSource as DependencyObject;
                    while (hit != null && !ReferenceEquals(hit, _canvas))
                    {
                        if (hit is FrameworkElement { Tag: TopologyDevice or TopologyLink or TopologyCanvasLabel or TopologyDrawingShape } target)
                        {
                            _deleteObject(target.Tag);
                            return;
                        }
                        hit = hit is Visual ? VisualTreeHelper.GetParent(hit) : LogicalTreeHelper.GetParent(hit);
                    }
                    // A cable's painted stroke is a much smaller target than a device.
                    // Resolve near-line clicks against the actual rendered segments too.
                    var cable = FindLinkAt(e.GetPosition(_canvas));
                    if (cable != null) _deleteObject(cable);
                    else if (FindDrawingAt(e.GetPosition(_canvas)) is { } drawing) _deleteObject(drawing);
                };
            }
            var scroll = new ScrollViewer
            {
                HorizontalScrollBarVisibility = ScrollBarVisibility.Auto,
                VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
                CanContentScroll = false,
                Content = _canvas
            };
            _navigationScroll = scroll;
            scroll.ScrollChanged += (_, _) => UpdateConnectionPreview();
            scroll.SizeChanged += (_, _) => UpdateNavigationExtent();
            Children.Add(new Border { BorderBrush = Brushes.LightGray, BorderThickness = new Thickness(1), Child = scroll });
            var topology = data ?? new NetworkTopologyData();
            _navigationData = topology;
            var canvasMenu = new ContextMenu();
            var addLabel = new MenuItem { Header = "Add text label..." };
            addLabel.Click += (_, _) =>
            {
                if (_itemsLocked) return;
                var point = _lastCanvasContextPoint;
                var value = PromptCanvasText("Add canvas label", "", 16, point.X, point.Y);
                if (value == null) return;
                var before = topology.Clone();
                topology.CanvasLabels ??= new();
                topology.CanvasLabels.Add(new TopologyCanvasLabel { Text=value.Value.Text,
                    FontSize=value.Value.Size, X=value.Value.X, Y=value.Value.Y });
                _annotationsChanged?.Invoke(before);
            };
            canvasMenu.Items.Add(addLabel);
            _canvas.ContextMenu = canvasMenu;
            _canvas.PreviewMouseRightButtonDown += (_, e) =>
                _lastCanvasContextPoint = e.GetPosition(_canvas);
            // Double-click the blank canvas to type a new text annotation in place.
            _canvas.MouseLeftButtonDown += (_, e) =>
            {
                if (_itemsLocked || !ReferenceEquals(e.OriginalSource, _canvas)) return;
                if (_textToolActive ? e.ClickCount != 1 : e.ClickCount != 2) return;
                BeginInlineLabel(topology, e.GetPosition(_canvas));
                e.Handled = true;
            };
            Render(topology);
            ConfigureDrawing(topology);
            UpdateCableSelection();
            // View-only feedback: never add the unfinished cable to the topology or undo history.
            Panel.SetZIndex(_connectionPreview, 2);
            _canvas.Children.Add(_connectionPreview);
            _canvas.AddHandler(UIElement.PreviewMouseLeftButtonUpEvent,
            new MouseButtonEventHandler((_, _) =>
            Dispatcher.BeginInvoke(
            new Action(() => UpdateNavigationExtent()),
            System.Windows.Threading.DispatcherPriority.Background)), true);

            UpdateNavigationExtent();
            if (_moved != null) ConfigureMarquee(topology);
        }
        public void SetConnectionPreview(bool enabled, TopologyDevice? from)
        {
            _connecting = enabled && !_itemsLocked && _deleteObject == null;
            _connectionPreviewFrom = _connecting ? from : null;
            if (_deleteObject == null)
            {
                _canvas.Cursor = _connecting || _drawingTool != null ? Cursors.Cross : null;
                _canvas.ForceCursor = _connecting || _drawingTool != null;
            }
            UpdateConnectionPreview();
        }

        private void UpdateConnectionPreview()
        {
            var from = _connectionPreviewFrom;
            if (from == null || !_canvas.IsMouseOver)
            {
                _connectionPreview.Visibility = Visibility.Collapsed;
                return;
            }
            // GetPosition returns canvas coordinates, including scrolling and the current zoom.
            var point = Mouse.GetPosition(_canvas);
            _connectionPreview.X1 = from.X + 48;
            _connectionPreview.Y1 = from.Y + 24;
            _connectionPreview.X2 = point.X;
            _connectionPreview.Y2 = point.Y;
            _connectionPreview.StrokeThickness = 2 / _zoom;
            _connectionPreview.Visibility = Visibility.Visible;
        }

        private TopologyLink? FindLinkAt(Point point)
        {
            // Keep an eight-DIP click allowance on screen at every canvas zoom level.
            double tolerance = 8 / _zoom;
            double closest = tolerance * tolerance;
            TopologyLink? result = null;
            foreach (var (link, cable) in _linkHitTargets)
            {
                for (int i = 1; i < cable.Points.Count; i++)
                {
                    var a = cable.Points[i - 1]; var b = cable.Points[i];
                    double distance = DistanceToSegmentSquared(point.X, point.Y, a.X, a.Y, b.X, b.Y);
                    if (distance > closest) continue;
                    closest = distance;
                    result = link; // Equal distances follow the last-painted cable.
                }
            }
            return result;
        }
        private static double DistanceToSegmentSquared(double x, double y,
            double x1, double y1, double x2, double y2)
        {
            double dx = x2 - x1, dy = y2 - y1;
            double lengthSquared = dx * dx + dy * dy;
            double fraction = lengthSquared > 0
                ? Math.Clamp(((x - x1) * dx + (y - y1) * dy) / lengthSquared, 0, 1) : 0;
            double offsetX = x - (x1 + fraction * dx);
            double offsetY = y - (y1 + fraction * dy);
            return offsetX * offsetX + offsetY * offsetY;
        }
        private static Cursor CreateDeleteCursor()
        {
            // A 32px red X with a white outline and a central hotspot, in Windows CUR format.
            // Cache one cursor for all refreshes; no global Mouse.OverrideCursor is needed.
            const int size = 32, maskStride = 4, bitmapBytes = 40 + size * size * 4 + size * maskStride;
            using var stream = new System.IO.MemoryStream();
            using var writer = new System.IO.BinaryWriter(stream, Encoding.UTF8, leaveOpen: true);
            writer.Write((ushort)0); writer.Write((ushort)2); writer.Write((ushort)1);
            writer.Write((byte)size); writer.Write((byte)size); writer.Write((byte)0); writer.Write((byte)0);
            writer.Write((ushort)16); writer.Write((ushort)16); // Hotspot at the X intersection.
            writer.Write(bitmapBytes); writer.Write(22); // Image length and offset.
            writer.Write(40); writer.Write(size); writer.Write(size * 2);
            writer.Write((ushort)1); writer.Write((ushort)32);
            writer.Write(0); writer.Write(size * size * 4 + size * maskStride);
            writer.Write(0); writer.Write(0); writer.Write(0); writer.Write(0);
            int Pixel(int x, int y)
            {
                if (x < 5 || x > 26 || y < 5 || y > 26) return 0;
                int distance = Math.Min(Math.Abs(x - y), Math.Abs(x + y - 31));
                return distance <= 1 ? 2 : distance <= 3 ? 1 : 0;
            }
            for (int y = size - 1; y >= 0; y--)
                for (int x = 0; x < size; x++)
                {
                    int pixel = Pixel(x, y);
                    writer.Write(pixel == 2 ? 0xFFDC3232u : pixel == 1 ? 0xFFFFFFFFu : 0u);
                }
            for (int y = size - 1; y >= 0; y--)
                for (int column = 0; column < maskStride; column++)
                {
                    byte mask = 0;
                    for (int bit = 0; bit < 8; bit++)
                        if (Pixel(column * 8 + bit, y) == 0) mask |= (byte)(0x80 >> bit);
                    writer.Write(mask);
                }
            writer.Flush(); stream.Position = 0;
            return new Cursor(stream, scaleWithDpi: true);
        }
        private void ConfigureMarquee(NetworkTopologyData data)
        {
            var selectionBox = new Rectangle { Stroke = Brushes.DodgerBlue, StrokeDashArray = new DoubleCollection { 4, 3 },
                Fill = new SolidColorBrush(Color.FromArgb(35, 30, 144, 255)), IsHitTestVisible = false,
                Visibility = Visibility.Collapsed };
            _canvas.Children.Add(selectionBox);
            bool selecting = false;
            Point start = default;
            _canvas.MouseLeftButtonDown += (_, e) =>
            {
                if (!ReferenceEquals(e.OriginalSource, _canvas) || _connectionClick == null) return;
                start = e.GetPosition(_canvas);
                selecting = _canvas.CaptureMouse();
                selectionBox.Visibility = Visibility.Visible;
                Canvas.SetLeft(selectionBox, start.X); Canvas.SetTop(selectionBox, start.Y);
                selectionBox.Width = 0; selectionBox.Height = 0;
                e.Handled = true;
            };
            _canvas.MouseMove += (_, e) =>
            {
                if (!selecting) return;
                var current = e.GetPosition(_canvas);
                Canvas.SetLeft(selectionBox, Math.Min(start.X, current.X));
                Canvas.SetTop(selectionBox, Math.Min(start.Y, current.Y));
                selectionBox.Width = Math.Abs(current.X - start.X);
                selectionBox.Height = Math.Abs(current.Y - start.Y);
                e.Handled = true;
            };
            _canvas.MouseLeftButtonUp += (_, e) =>
            {
                if (!selecting) return;
                selecting = false;
                var end = e.GetPosition(_canvas);
                _canvas.ReleaseMouseCapture();
                selectionBox.Visibility = Visibility.Collapsed;
                var rect = new Rect(start, end);
                if ((Keyboard.Modifiers & ModifierKeys.Shift) == 0)
                {
                    _selection.Clear();
                    _clipboardLabels?.Clear();
                    _clipboardShapes?.Clear();
                }
                if (_clipboardLabels != null)
                    foreach (var pair in _canvasLabelViews)
                        if (rect.Contains(LabelBounds(pair.Value))) _clipboardLabels.Add(pair.Key);
                if (_clipboardShapes != null)
                    foreach (var shape in data.DrawingShapes ?? new())
                        if (rect.Contains(new Rect(shape.Left, shape.Top, shape.Width, shape.Height)))
                            _clipboardShapes.Add(shape.Id);
                foreach (var d in data.Devices)
                {
                    if (rect.IntersectsWith(new Rect(d.X, d.Y, DeviceWidth, DeviceHeight))) _selection.Add(d.Id);
                }
                UpdateSelectionBorders();
                ClearDrawingSelection();
                UpdateAnnotationSelection();
                _selectionChanged?.Invoke(_selection);
                e.Handled = true;
            };
            _canvas.LostMouseCapture += (_, _) => { selecting = false; selectionBox.Visibility = Visibility.Collapsed; };
        }
        private readonly Dictionary<string, Border> _deviceBorders = new();
        private static Rect LabelBounds(TextBlock label) =>
            new(Canvas.GetLeft(label), Canvas.GetTop(label), label.ActualWidth, label.ActualHeight);

        private void AttachTextDrag(NetworkTopologyData data, TopologyCanvasLabel item, TextBlock label)
        {
            label.MouseLeftButtonDown += (_, e) =>
            {
                if (_itemsLocked || _annotationsChanged == null || _textToolActive || e.ClickCount != 1) return;
                if (_clipboardLabels?.Contains(item.Id) != true)
                {
                    _selection.Clear();
                    _clipboardShapes?.Clear();
                    _clipboardLabels?.Clear();
                    _clipboardLabels?.Add(item.Id);
                }
                UpdateCanvasSelection();
                _selectionChanged?.Invoke(_selection);
                BeginSelectionMove(data, e, item);
            };
        }

        internal bool HasCapturedGesture => _canvas.IsMouseCaptureWithin;
        private Action<HashSet<string>>? _moveCableViews;

        private void BeginSelectionMove(NetworkTopologyData data, MouseButtonEventArgs e, TopologyCanvasLabel? clickedLabel = null)
        {
            var devices = data.Devices.Where(d => _selection.Contains(d.Id)).ToArray();
            var labels = (data.CanvasLabels ?? new()).Where(l => _clipboardLabels?.Contains(l.Id) == true || l == clickedLabel).ToArray();
            var shapes = (data.DrawingShapes ?? new()).Where(s => _clipboardShapes?.Contains(s.Id) == true).ToArray();
            var start = e.GetPosition(_canvas);
            if (!_canvas.CaptureMouse()) return;
            NetworkTopologyData? before = null;
            var move = new TopologySelectionMove(devices, labels, shapes);
            var movedDeviceIds = devices.Select(device => device.Id).ToHashSet();
            bool changed = false;
            void Position(Vector delta)
            {
                if (before == null)
                {
                    if (Math.Abs(delta.X) < SystemParameters.MinimumHorizontalDragDistance &&
                        Math.Abs(delta.Y) < SystemParameters.MinimumVerticalDragDistance) return;
                    before = data.Clone();
                }
                changed = move.Apply(delta.X, delta.Y);
                foreach (var device in devices)
                {
                    Canvas.SetLeft(_deviceBorders[device.Id], device.X);
                    Canvas.SetTop(_deviceBorders[device.Id], device.Y);
                    Canvas.SetLeft(_nameViews[device.Id], device.X + device.NameOffsetX);
                    Canvas.SetTop(_nameViews[device.Id], device.Y + 55 + device.NameOffsetY);
                }
                foreach (var label in labels)
                {
                    Canvas.SetLeft(_canvasLabelViews[label.Id], label.X);
                    Canvas.SetTop(_canvasLabelViews[label.Id], label.Y);
                }
                foreach (var shape in shapes)
                    _shapeViews[shape.Id].Data = TopologyDrawingVisual.Geometry(shape);
                if (movedDeviceIds.Count > 0) _moveCableViews?.Invoke(movedDeviceIds);
                UpdateAnnotationSelection();
                UpdateNavigationExtent(duringDrag: true);
            }
            void Finish(bool commit)
            {
                _canvas.MouseMove -= Move;
                _canvas.MouseLeftButtonUp -= Up;
                _canvas.LostMouseCapture -= Lost;
                Unloaded -= Unload;
                _cancelDrawingGesture = null;
                if (!commit && changed) Position(default);
                if (_canvas.IsMouseCaptured) _canvas.ReleaseMouseCapture();
                UpdateNavigationExtent();
                if (commit && changed && before != null) (_groupMoved ?? _annotationsChanged)?.Invoke(before);
            }
            void Move(object sender, MouseEventArgs args)
            {
                if (args.LeftButton == MouseButtonState.Pressed) Position(args.GetPosition(_canvas) - start);
                else Finish(false);
                args.Handled = true;
            }
            void Up(object sender, MouseButtonEventArgs args)
            {
                Position(args.GetPosition(_canvas) - start);
                Finish(true);
                args.Handled = true;
            }
            void Lost(object sender, MouseEventArgs args) => Finish(false);
            void Unload(object sender, RoutedEventArgs args) => Finish(false);
            _cancelDrawingGesture = () => Finish(false);
            _canvas.MouseMove += Move;
            _canvas.MouseLeftButtonUp += Up;
            _canvas.LostMouseCapture += Lost;
            Unloaded += Unload;
            e.Handled = true;
        }

        internal void UpdateAnnotationSelection()
        {
            foreach (var outline in _annotationSelectionOutlines) _canvas.Children.Remove(outline);
            _annotationSelectionOutlines.Clear();
            void Outline(Rect bounds)
            {
                var outline = new Rectangle { Width = bounds.Width + 6, Height = bounds.Height + 6,
                    Stroke = Brushes.DodgerBlue, StrokeDashArray = new DoubleCollection { 4, 3 },
                    IsHitTestVisible = false };
                Canvas.SetLeft(outline, bounds.X - 3); Canvas.SetTop(outline, bounds.Y - 3);
                Panel.SetZIndex(outline, 20);
                _canvas.Children.Add(outline);
                _annotationSelectionOutlines.Add(outline);
            }
            foreach (var id in _clipboardLabels ?? Enumerable.Empty<string>())
                if (_canvasLabelViews.TryGetValue(id, out var label))
                    Outline(LabelBounds(label));
            foreach (var shape in _navigationData?.DrawingShapes ?? new())
                if (_clipboardShapes?.Contains(shape.Id) == true)
                    Outline(new Rect(shape.Left, shape.Top, shape.Width, shape.Height));
        }

        internal void UpdateCanvasSelection()
        {
            ClearDrawingSelection();
            UpdateSelectionBorders();
            UpdateCableSelection();
            UpdateAnnotationSelection();
        }

        private void UpdateCableSelection()
        {
            if (_selectedCables == null) return;
            foreach (var (link, line) in _linkHitTargets)
            {
                bool selected = _selectedCables.Contains(link.Id);
                line.StrokeThickness = selected ? 7 : 5;
                if (SerialCable(link)) line.StrokeDashArray = new DoubleCollection { 4, 2 };
                else if (selected) line.StrokeDashArray = new DoubleCollection { 2, 1 };
                else line.ClearValue(Shape.StrokeDashArrayProperty);
            }
        }

        private void UpdateSelectionBorders()
        {
            foreach (var pair in _deviceBorders)
            {
                pair.Value.BorderBrush = _selection.Contains(pair.Key) ? Brushes.DodgerBlue : Brushes.Transparent;
                pair.Value.BorderThickness = new Thickness(_selection.Contains(pair.Key) ? 2 : 1);
            }
        }
        // STAGE2_VECTOR_ICONS_COLLAPSIBLE_SUMMARY_20261021
        // Original device silhouettes drawn with built-in WPF vector primitives; no third-party artwork.
        public static FrameworkElement CreateDeviceIcon(string kind, double size = 40)
        {
            var board = new Grid { Width = size, Height = size, IsHitTestVisible = false };
            var blue = new SolidColorBrush(Color.FromRgb(43, 97, 162));
            var light = new SolidColorBrush(Color.FromRgb(213, 232, 250));
            var slate = new SolidColorBrush(Color.FromRgb(56, 79, 110));
            void Shape(string geometry, Brush fill, Brush stroke, double thickness = 1.3)
            {
                board.Children.Add(new System.Windows.Shapes.Path
                {
                    Data = Geometry.Parse(geometry), Fill = fill, Stroke = stroke,
                    StrokeThickness = thickness, Stretch = Stretch.Fill,
                    Margin = new Thickness(size * .07)
                });
            }
            if (kind == "Router")
            {
                Shape("M 4,13 C 4,7 10,3 20,3 C 30,3 36,7 36,13 L 36,24 C 36,31 29,35 20,35 C 11,35 4,31 4,24 Z", light, blue, 2);
                Shape("M 20,8 L 20,29 M 20,8 L 16,13 M 20,8 L 24,13 M 20,29 L 16,24 M 20,29 L 24,24 M 9,18 L 31,18 M 9,18 L 13,14 M 9,18 L 13,22 M 31,18 L 27,14 M 31,18 L 27,22", Brushes.Transparent, blue, 1.8);
            }
            else if (kind == "Switch")
            {
                Shape("M 3,10 L 37,10 L 37,29 L 3,29 Z", light, blue, 2);
                Shape("M 7,16 L 13,16 L 13,21 L 7,21 Z M 17,16 L 23,16 L 23,21 L 17,21 Z M 27,16 L 33,16 L 33,21 L 27,21 Z M 7,25 L 33,25", blue, blue, 1);
            }
            else if (kind == "Workstation" || kind == "PC")
            {
                Shape("M 5,5 L 35,5 L 35,26 L 5,26 Z M 20,26 L 20,32 M 11,33 L 29,33", light, slate, 2);
                Shape("M 9,9 L 31,9 L 31,22 L 9,22 Z", Brushes.White, blue, 1);
            }
            else if (kind == "Firewall")
                Shape("M 20,3 L 35,10 L 33,26 L 20,36 L 7,26 L 5,10 Z M 11,16 L 29,16 M 11,23 L 29,23", light, blue, 2);
            else
                Shape("M 8,4 L 32,4 L 32,36 L 8,36 Z M 12,12 L 28,12 M 12,21 L 28,21 M 12,30 L 28,30", light, slate, 2);
            return board;
        }
        internal static string CompactInterface(string name) => name
            .Replace("GigabitEthernet", "Gi", StringComparison.OrdinalIgnoreCase)
            .Replace("FastEthernet", "Fa", StringComparison.OrdinalIgnoreCase)
            .Replace("Ethernet", "Eth", StringComparison.OrdinalIgnoreCase);

        // Drag labels independently. Offsets are relative to their device/link anchor,
        // so subsequent device moves preserve the author's positioning.
        private void ConfigureDraggableLabel(TextBlock view, string kind, string id,
            Func<(double X, double Y)> currentOffset, Action<double, double> setOffset)
        {
            if (_labelMoved == null || _itemsLocked) return; // Read-only preview / locked canvas.
            view.Cursor = Cursors.SizeAll;
            bool dragging = false;
            double pointerX = 0, pointerY = 0, startX = 0, startY = 0;
            view.MouseLeftButtonDown += (_, e) =>
            {
                if (e.ClickCount != 1) return;
                var p = e.GetPosition(_canvas);
                pointerX = p.X; pointerY = p.Y;
                (startX, startY) = currentOffset();
                dragging = view.CaptureMouse();
                e.Handled = true;
            };
            view.MouseMove += (_, e) =>
            {
                if (!dragging || e.LeftButton != MouseButtonState.Pressed) return;
                var p = e.GetPosition(_canvas);
                // Persist each incremental mouse movement, matching the canvas position.
                double dx = p.X - pointerX, dy = p.Y - pointerY;
                var (currentX, currentY) = currentOffset();
                setOffset(currentX + dx, currentY + dy);
                Canvas.SetLeft(view, Canvas.GetLeft(view) + dx);
                Canvas.SetTop(view, Canvas.GetTop(view) + dy);
                pointerX = p.X; pointerY = p.Y;
                e.Handled = true;
            };
            view.MouseLeftButtonUp += (_, e) =>
            {
                if (!dragging) return;
                dragging = false; view.ReleaseMouseCapture();
                var (x, y) = currentOffset();
                if (Math.Abs(x - startX) > 0.1 || Math.Abs(y - startY) > 0.1)
                    _labelMoved?.Invoke(kind, id, startX, startY, x, y);
                e.Handled = true;
            };
            view.LostMouseCapture += (_, _) =>
            {
                if (!dragging) return;
                dragging = false;
                setOffset(startX, startY);
                // Cancelled gesture re-renders on the next editor interaction.
            };
        }

        private void BeginInlineLabel(NetworkTopologyData data, Point location, TopologyCanvasLabel? existing = null)
        {
            var editor = new TextBox { Width = 225, MinHeight = 28, FontSize = existing?.FontSize ?? 16,
                Text = existing?.Text ?? "", AcceptsReturn = true, TextWrapping = TextWrapping.Wrap, MaxHeight = 240,
                VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
                Background = Brushes.White, BorderBrush = Brushes.DodgerBlue,
                BorderThickness = new Thickness(1), Padding = new Thickness(3) };
            Canvas.SetLeft(editor, Math.Max(0, location.X));
            Canvas.SetTop(editor, Math.Max(0, location.Y));
            Panel.SetZIndex(editor, 500);
            _canvas.Children.Add(editor);
            bool done = false;
            void SaveOnCanvasClick(object sender, MouseButtonEventArgs args)
            {
                if (editor.IsMouseOver) return;
                Finish(true);
                args.Handled = true;
            }
            _canvas.PreviewMouseLeftButtonDown += SaveOnCanvasClick;
            void Finish(bool save)
            {
                if (done) return;
                done = true;
                _canvas.PreviewMouseLeftButtonDown -= SaveOnCanvasClick;
                var text = editor.Text.Trim();
                _canvas.Children.Remove(editor);
                if (!save || text.Length == 0) return;
                if (existing != null && existing.Text == text) return;
                var before = data.Clone();
                if (existing != null) existing.Text = text;
                else
                {
                    data.CanvasLabels ??= new List<TopologyCanvasLabel>();
                    data.CanvasLabels.Add(new TopologyCanvasLabel {
                        Text = text, FontSize = 16,
                        X = Math.Max(0, location.X), Y = Math.Max(0, location.Y) });
                }
                _annotationsChanged?.Invoke(before);
            }
            editor.KeyDown += (_, e) =>
            {
                if (e.Key == Key.Enter && Keyboard.Modifiers.HasFlag(ModifierKeys.Control)) { Finish(true); e.Handled = true; }
                else if (e.Key == Key.Escape) { Finish(false); e.Handled = true; }
            };
            editor.LostKeyboardFocus += (_, _) => Finish(true);
            editor.Focus();
            editor.CaretIndex = editor.Text.Length;
            if (existing != null) editor.SelectAll();
        }

        private void UpdateDeviceCaption(TextBlock label, TopologyDevice device)
        {
            string name = _objectNamesVisible ? device.Name : "";
            string hostname = _cliHostnamesVisible ? device.Cli.Hostname : "";
            label.Text = string.IsNullOrWhiteSpace(name) ? hostname :
                string.IsNullOrWhiteSpace(hostname) || name == hostname ? name : $"{name}\n{hostname}";
            label.Visibility = string.IsNullOrWhiteSpace(label.Text) ? Visibility.Collapsed : Visibility.Visible;
        }

        private void UpdateCableTooltip(Polyline cable, TextBlock caption, string ports, string status)
        {
            string? hover = _interfaceLabelsOnHover ? ports : null;
            cable.ToolTip = status.Length == 0 ? hover : hover == null ? status : $"{hover}\n{status}";
            caption.ToolTip = hover;
        }

        private void UpdateCableCaptionVisibility(TextBlock caption)
        {
            string text = caption.Text.Trim();
            bool isCableType = text.Equals("Ethernet", StringComparison.OrdinalIgnoreCase) ||
                text.Equals("Serial", StringComparison.OrdinalIgnoreCase);
            caption.Visibility = isCableType && !_cableTypeLabelsVisible ? Visibility.Collapsed : Visibility.Visible;
        }

        internal void SetLabelVisibility(bool showObjectNames, bool showCliHostnames, bool showInterfaceLabels,
            bool showInterfaceLabelsOnHover, bool showLinkIndicators, bool showCableTypeLabels)
        {
            _objectNamesVisible = showObjectNames;
            _cliHostnamesVisible = showCliHostnames;
            _interfaceLabelsVisible = showInterfaceLabels;
            _interfaceLabelsOnHover = showInterfaceLabelsOnHover;
            _linkIndicatorsVisible = showLinkIndicators;
            _cableTypeLabelsVisible = showCableTypeLabels;
            foreach (var indicator in _linkIndicators)
                indicator.Visibility = showLinkIndicators ? Visibility.Visible : Visibility.Collapsed;
            foreach (var (cable, caption, ports, status) in _cableTooltips)
            {
                UpdateCableCaptionVisibility(caption);
                UpdateCableTooltip(cable, caption, ports, status);
            }
            foreach (var label in _nameViews.Values)
                UpdateDeviceCaption(label, (TopologyDevice)label.Tag);
            foreach (var label in _interfaceLabelViews)
                label.Visibility = showInterfaceLabels ? Visibility.Visible : Visibility.Collapsed;
        }

        private void Render(NetworkTopologyData data)
        {
            _canvas.Children.Clear();
            _linkHitTargets.Clear();
            _interfaceLabelViews.Clear();
            _linkIndicators.Clear();
            _linkStatusUpdates.Clear();
            _cableTooltips.Clear();
            _deviceBorders.Clear(); _nameViews.Clear(); _canvasLabelViews.Clear();
            RenderDrawingShapes(data);
            foreach (var item in data.CanvasLabels ?? new List<TopologyCanvasLabel>())
            {
                var label=new TextBlock { Text=item.Text, FontSize=item.FontSize, Tag=item,
                    Foreground=Brushes.DarkSlateGray, Background=Brushes.Transparent,
                    TextWrapping=TextWrapping.Wrap, MaxWidth=400 };
                _canvasLabelViews[item.Id] = label;
                Canvas.SetLeft(label,item.X); Canvas.SetTop(label,item.Y);
                Panel.SetZIndex(label,3);
                var menu=new ContextMenu();
                var edit=new MenuItem { Header="Edit text label..." };
                edit.Click += (_, _) =>
                {
                    if (_itemsLocked) return;
                    var result=PromptCanvasText("Edit canvas label",item.Text,item.FontSize,item.X,item.Y);
                    if (result==null)return;
                    var before=data.Clone();
                    item.Text=result.Value.Text;item.FontSize=result.Value.Size;
                    item.X=result.Value.X;item.Y=result.Value.Y;
                    _annotationsChanged?.Invoke(before);
                };
                var delete=new MenuItem { Header="Delete text label" };
                delete.Click += (_, _) =>
                {
                    if (_itemsLocked)return;
                    var before=data.Clone();data.CanvasLabels?.Remove(item);
                    _annotationsChanged?.Invoke(before);
                };
                if (_copyCanvasLabel is { } copyLabel)
                {
                    var copy = new MenuItem { Header = "Copy text label" };
                    copy.Click += (_, _) => copyLabel(item);
                    menu.Items.Add(copy);
                }
                menu.Items.Add(edit);menu.Items.Add(delete);label.ContextMenu=menu;
                label.MouseLeftButtonDown += (_,e) =>
                {
                    if (_itemsLocked || (_textToolActive ? e.ClickCount != 1 : e.ClickCount != 2)) return;
                    BeginInlineLabel(data, new Point(item.X, item.Y), item);
                    e.Handled = true;
                };
                AttachTextDrag(data, item, label);
                _canvas.Children.Add(label);
            }
            var lookup = data.Devices.ToDictionary(d => d.Id);
            // CERTEXAM_PHASE3A_R6_CANVAS_REFERENCES: retain actual controls; never index child collection by position.
            var lanes = TopologyCableLayout.Lanes(data.Links);
            var lineViews = new Dictionary<string, Polyline>();
            var labelViews = new Dictionary<string, TextBlock>();
            var fromViews = new Dictionary<string, TextBlock>();
            var toViews = new Dictionary<string, TextBlock>();
            var spanningTree = TopologySpanningTree.Compute(data);
            var endpointViews = new Dictionary<string, (Shape From, Shape To)>();
            static void PlaceEndpoint(Shape dot, TopologyCablePath cable, bool from)
            {
                // Walk out from the icon along the cable, including parallel lanes.
                var points = cable.Points;
                int start = from ? 0 : points.Length - 1;
                int direction = from ? 1 : -1;
                var origin = points[start];
                var middle = cable.At(.5);
                double available = Math.Sqrt(Math.Pow(middle.X - origin.X, 2) + Math.Pow(middle.Y - origin.Y, 2));
                double distance = Math.Min(42, available * .78);
                var point = origin;
                for (int i = start; i + direction >= 0 && i + direction < points.Length; i += direction)
                {
                    var a = points[i];
                    var b = points[i + direction];
                    double dx = b.X - a.X, dy = b.Y - a.Y;
                    double length = Math.Sqrt(dx * dx + dy * dy);
                    if (length == 0) continue;
                    if (distance <= length)
                    {
                        point = new TopologyCablePoint(a.X + dx * distance / length, a.Y + dy * distance / length);
                        break;
                    }
                    distance -= length;
                }
                Canvas.SetLeft(dot, point.X - dot.Width / 2);
                Canvas.SetTop(dot, point.Y - dot.Height / 2);
            }
            foreach (var link in data.Links)
            {
                if (!lookup.TryGetValue(link.FromId, out var start) || !lookup.TryGetValue(link.ToId, out var end)) continue;
                var path = TopologyCableLayout.Build(start, end, lanes[link.Id]);
                string fromStatus = spanningTree.PortStatus(start, link.FromInterface);
                string toStatus = spanningTree.PortStatus(end, link.ToInterface);
                bool fromDiscards = fromStatus.Length > 0;
                bool toDiscards = toStatus.Length > 0;
                var line = new Polyline { Tag = link,
                    Points = new PointCollection(path.Points.Select(p => new Point(p.X, p.Y))),
                    StrokeLineJoin = PenLineJoin.Round,
                    Stroke = SerialCable(link) ? Brushes.RoyalBlue : Brushes.DarkSlateGray, StrokeThickness = 2 };
                if (SerialCable(link)) line.StrokeDashArray = new DoubleCollection { 4, 2 };
                string status = string.Join("\n", new[]{
                        fromDiscards ? $"{start.Name}/{link.FromInterface} · {fromStatus}" : "",
                        toDiscards ? $"{end.Name}/{link.ToInterface} · {toStatus}" : ""
                    }.Where(message=>message.Length>0));
                _canvas.Children.Add(line);
                _linkHitTargets.Add((link, line));
                lineViews[link.Id] = line;
                Shape AddEndpoint(bool discards, bool from)
                {
                    Shape marker = discards
                        ? new Polygon { Points = new PointCollection { new Point(7, 0), new Point(14, 12), new Point(0, 12) },
                            Width = 14, Height = 12, Fill = Brushes.DarkOrange }
                        : new Ellipse { Width = 11, Height = 11 };
                    marker.Stroke = Brushes.White;
                    marker.StrokeThickness = 1.5;
                    marker.IsHitTestVisible = false;
                    marker.Visibility = _linkIndicatorsVisible ? Visibility.Visible : Visibility.Collapsed;
                    _linkIndicators.Add(marker);
                    PlaceEndpoint(marker, path, from);
                    Panel.SetZIndex(marker, 4);
                    _canvas.Children.Add(marker);
                    return marker;
                }
                var lights = (From: AddEndpoint(fromDiscards, true), To: AddEndpoint(toDiscards, false));
                endpointViews[link.Id] = lights;
                void UpdateStatus()
                {
                    bool up = TopologyLinkRuntime.IsCableOperational(link, start, link.FromInterface, end, link.ToInterface);
                    lights.From.Fill = !up ? Brushes.Firebrick : fromDiscards ? Brushes.DarkOrange : Brushes.ForestGreen;
                    lights.To.Fill = !up ? Brushes.Firebrick : toDiscards ? Brushes.DarkOrange : Brushes.ForestGreen;
                }
                UpdateStatus();
                _linkStatusUpdates.Add(UpdateStatus);
                if (_selectedLink != null)
                {
                    line.StrokeThickness = 5;
                    line.Cursor = Cursors.Hand;
                    line.MouseLeftButtonDown += (_, e) => { _selectedLink(link); e.Handled = true; };
                    line.ContextMenu = new ContextMenu();
                    var edit = new MenuItem { Header = "Edit connection" };
                    edit.Click += (_, _) => _editLink?.Invoke(link);
                    var delete = new MenuItem { Header = "Delete connection" };
                    delete.Click += (_, _) => _deleteLink?.Invoke(link);
                    line.ContextMenu.Items.Add(edit); line.ContextMenu.Items.Add(delete);
                    line.PreviewMouseRightButtonDown += (_, _) => _selectedLink(link);
                }
                var label = new TextBlock { Tag = link, Text = link.Label, FontSize = 11, Background = Brushes.White };
                UpdateCableCaptionVisibility(label);
                var middle = path.At(.5);
                Canvas.SetLeft(label, middle.X + link.LabelOffsetX); Canvas.SetTop(label, middle.Y + link.LabelOffsetY);
                ConfigureDraggableLabel(label, "caption", link.Id, () => (link.LabelOffsetX, link.LabelOffsetY),
                    (x, y) => { link.LabelOffsetX = x; link.LabelOffsetY = y; });
                _canvas.Children.Add(label);
                labelViews[link.Id] = label;
                string ports = (SerialCable(link) ? "Serial" : "Ethernet") +
                    $"\n{start.Name} / {link.FromInterface}{TopologySerial.RoleSuffix(link, true)}" +
                    $"\n{end.Name} / {link.ToInterface}{TopologySerial.RoleSuffix(link, false)}";
                _cableTooltips.Add((line, label, ports, status));
                UpdateCableTooltip(line, label, ports, status);
                if (_selectedLink != null)
                {
                    label.Cursor = Cursors.Hand;
                    label.MouseLeftButtonDown += (_, e) => { _selectedLink(link); e.Handled = true; };
                    label.ContextMenu = line.ContextMenu;
                    label.PreviewMouseRightButtonDown += (_, _) => _selectedLink(link);
                }
                // Show each endpoint interface beside its device, not in the link caption.
                var fromId = new TextBlock { Tag = link, Text = CompactInterface(link.FromInterface) + TopologySerial.RoleSuffix(link, true), FontSize = 10, Background = Brushes.WhiteSmoke,
                    Visibility = _interfaceLabelsVisible ? Visibility.Visible : Visibility.Collapsed };
                var toId = new TextBlock { Tag = link, Text = CompactInterface(link.ToInterface) + TopologySerial.RoleSuffix(link, false), FontSize = 10, Background = Brushes.WhiteSmoke,
                    Visibility = _interfaceLabelsVisible ? Visibility.Visible : Visibility.Collapsed };
                var sourceLabel = path.At(.26); var targetLabel = path.At(.74);
                Canvas.SetLeft(fromId, sourceLabel.X + link.FromOffsetX);
                Canvas.SetTop(fromId, sourceLabel.Y - 19 + link.FromOffsetY);
                Canvas.SetLeft(toId, targetLabel.X + link.ToOffsetX);
                Canvas.SetTop(toId, targetLabel.Y - 19 + link.ToOffsetY);
                ConfigureDraggableLabel(fromId, "from", link.Id, () => (link.FromOffsetX, link.FromOffsetY),
                    (x, y) => { link.FromOffsetX = x; link.FromOffsetY = y; });
                _canvas.Children.Add(fromId); _canvas.Children.Add(toId);
                _interfaceLabelViews.Add(fromId); _interfaceLabelViews.Add(toId);
                fromViews[link.Id] = fromId;
                toViews[link.Id] = toId;
ConfigureDraggableLabel(toId, "to", link.Id, () => (link.ToOffsetX, link.ToOffsetY),
                    (x, y) => { link.ToOffsetX = x; link.ToOffsetY = y; });
                // ENDPOINT_LABEL_INSERTED
            }
            var nodes = new Dictionary<string, Border>();
            // References were captured as each visual was created above.
            void MoveLinks(HashSet<string> moved)
            {
                foreach (var link in data.Links)
                {
                    if (!moved.Contains(link.FromId) && !moved.Contains(link.ToId)) continue;
                    if (!lineViews.TryGetValue(link.Id, out var line) || !labelViews.TryGetValue(link.Id, out var caption) ||
                        !lookup.TryGetValue(link.FromId, out var from) || !lookup.TryGetValue(link.ToId, out var to)) continue;
                    var path = TopologyCableLayout.Build(from, to, lanes[link.Id]);
                    line.Points = new PointCollection(path.Points.Select(p => new Point(p.X, p.Y)));
                    if (endpointViews.TryGetValue(link.Id, out var dots))
                    {
                        PlaceEndpoint(dots.From, path, true);
                        PlaceEndpoint(dots.To, path, false);
                    }
                    var middle = path.At(.5);
                    Canvas.SetLeft(caption, middle.X + link.LabelOffsetX);
                    Canvas.SetTop(caption, middle.Y + link.LabelOffsetY);
                    var fi = fromViews[link.Id]; var ti = toViews[link.Id];
                    var sourceLabel = path.At(.26); var targetLabel = path.At(.74);
                    Canvas.SetLeft(fi, sourceLabel.X + link.FromOffsetX);
                    Canvas.SetTop(fi, sourceLabel.Y - 19 + link.FromOffsetY);
                    Canvas.SetLeft(ti, targetLabel.X + link.ToOffsetX);
                    Canvas.SetTop(ti, targetLabel.Y - 19 + link.ToOffsetY);
                }
            }
            _moveCableViews = MoveLinks;
            foreach (var device in data.Devices)
            {
                var panel = new StackPanel { Width = 100 };
                var drawing = TopologyIconLibrary.Make(device.ComponentKind, 52);
                drawing.HorizontalAlignment = HorizontalAlignment.Center;
                panel.Children.Add(drawing);
                if(TopologyDevicePower.Supported(device))panel.Children.Add(new TextBlock { Text=device.PoweredOn?(device.Cli.IsBooting?"BOOTING":"ON"):"OFF", FontSize=10, HorizontalAlignment=HorizontalAlignment.Center, Foreground=device.PoweredOn?Brushes.ForestGreen:Brushes.DimGray });
                // The name is a separate canvas object so dragging it does not drag the device.
                // PHASE1_BORDERLESS_ICON_MANAGER_20261021: transparent hit target; blue outline only on selection.
                var border = new Border { Tag = device, Child = panel, Padding = new Thickness(1), BorderBrush = Brushes.Transparent, BorderThickness = new Thickness(1), Background = Brushes.Transparent, CornerRadius = new CornerRadius(4) };
                Canvas.SetLeft(border, device.X); Canvas.SetTop(border, device.Y);
                _canvas.Children.Add(border);
                nodes[device.Id] = border;
                _deviceBorders[device.Id] = border;
                // The canvas identity is independent of the configured CLI hostname.
                var topologyCaption = $"{device.Name}\n{device.DisplayHostname}";
                var deviceName = new TextBlock { Tag = device, Width = 110, TextAlignment = TextAlignment.Center,
                    TextWrapping = TextWrapping.Wrap, FontSize = 12, Background = Brushes.WhiteSmoke };
                UpdateDeviceCaption(deviceName, device);
                void PlaceName() { Canvas.SetLeft(deviceName, device.X + device.NameOffsetX); Canvas.SetTop(deviceName, device.Y + (TopologyDevicePower.Supported(device)?74:55) + device.NameOffsetY); }
                PlaceName();
                _canvas.Children.Add(deviceName);
                _nameViews[device.Id] = deviceName;
                deviceName.ToolTip = "Display Name: " + device.Name + "\nCLI Hostname: " + device.DisplayHostname +
                    (_editDevice != null && !_itemsLocked ? "\nDouble-click to edit device properties." : "");
                border.ToolTip = topologyCaption;
                deviceName.MouseLeftButtonDown += (_, e) =>
                {
                    if (e.ClickCount != 2 || _itemsLocked || _editDevice == null) return;
                    _selected?.Invoke(device);
                    _editDevice(device);
                    e.Handled = true;
                };
                ConfigureDraggableLabel(deviceName, "device", device.Id,
                    () => (device.NameOffsetX, device.NameOffsetY),
                    (x, y) => { device.NameOffsetX = x; device.NameOffsetY = y; });
                if (_selected != null || _consoleDevice != null)
                {
                    border.ContextMenu = new ContextMenu();
                    var properties = new MenuItem { Header = "Edit device properties" };
                    properties.Click += (_, _) => _editDevice?.Invoke(device);
                    var remove = new MenuItem { Header = "Delete device" };
                    remove.Click += (_, _) => _deleteDevice?.Invoke(device);
                    if (_editDevice != null) border.ContextMenu.Items.Add(properties);
                    if (_consoleDevice != null && (TopologyRemoteAccess.Managed(device) || device.Kind=="Firewall" || device.Kind=="Cloud" || TopologyEndDevice.Supported(device) || TopologyWireless.AccessPoint(device) || TopologyWirelessController.Supported(device)))
                    {
                        var console = new MenuItem { Header = device.Kind=="Cloud" ? "Configure Cloud" : device.Kind=="Printer" ? "Configure Printer" : TopologyWireless.AccessPoint(device) ? "Configure Wireless AP" : TopologyWirelessController.Supported(device) ? "Configure Wireless Controller" : TopologyEndDevice.Supported(device) ? "Open device desktop" : "Open CLI Console (simulated)" };
                        console.Click += (_, _) => _consoleDevice(device);
                        border.ContextMenu.Items.Add(console);
                    }
                    if (_deleteDevice != null) border.ContextMenu.Items.Add(remove);
                    border.PreviewMouseRightButtonDown += (_, _) => {
                        // R82b: preserve a group selection when invoking a context menu on one of its members.
                        if (_selection.Count > 1 && _selection.Contains(device.Id)) return;
                        _selection.Clear(); _selection.Add(device.Id);
                        UpdateSelectionBorders(); _selectionChanged?.Invoke(_selection);
                        _selected?.Invoke(device);
                    };
                    border.MouseLeftButtonDown += (_, e) => { if (e.ClickCount == 2 && (_connectionClick == null || !_connectionClick(device)))
                        {
                            if (_consoleDevice != null && (TopologyRemoteAccess.Managed(device) || device.Kind=="Firewall" || device.Kind=="Cloud" || TopologyEndDevice.Supported(device) || TopologyWireless.AccessPoint(device) || TopologyWirelessController.Supported(device))) _consoleDevice(device);
                            else _editDevice?.Invoke(device);
                            e.Handled = true;
                        } };
                }
                // Capture mouse on the device: no mouse events are sent to the student preview.
                border.Cursor = System.Windows.Input.Cursors.SizeAll;
                border.MouseLeftButtonDown += (_, e) =>
                {
                    if (_moved == null || _itemsLocked) return; // Student preview or locked topology.
                    if (_connectionClick?.Invoke(device) == true)
                    {
                        e.Handled = true; return;
                    }
                    bool shift = (Keyboard.Modifiers & ModifierKeys.Shift) != 0;
                    if (shift)
                    {
                        if (!_selection.Add(device.Id)) _selection.Remove(device.Id);
                        UpdateSelectionBorders(); _selectionChanged?.Invoke(_selection);
                        e.Handled = true; return;
                    }
                    bool preserveAnnotations = _selection.Contains(device.Id) &&
                        (_clipboardLabels?.Count > 0 || _clipboardShapes?.Count > 0);
                    if (!_selection.Contains(device.Id))
                    {
                        _selection.Clear();
                        _selection.Add(device.Id);
                    }
                    if (!preserveAnnotations && _selected != null) _selected(device);
                    else _selectionChanged?.Invoke(_selection);
                    UpdateCanvasSelection();
                    BeginSelectionMove(data, e);
                };
            }
            UpdateSelectionBorders();
        }
    }

    // CERTEXAM_R84G2_LOGGING_UX
    // CERTEXAM_R84G_SESSION_LOGGING
    public sealed partial class NetworkTopologyEditor : Window
    {
        private readonly HashSet<Window> _launchedAnalyzers = new();
        private readonly NetworkTopologyData _data;
        private readonly System.Windows.Threading.DispatcherTimer _topologyViewTimer = new()
        { Interval = TimeSpan.FromSeconds(1) };

        // Coalesce CLI paste bursts instead of queueing a new complete visual tree
        // for every configuration line. The final state is rendered within 200 ms.
        private readonly System.Windows.Threading.DispatcherTimer _configurationRefreshTimer = new(
            System.Windows.Threading.DispatcherPriority.Background) { Interval = TimeSpan.FromMilliseconds(200) };
        private void RequestConfigurationRefresh()
        {
            TopologySimulationScheduler.InvalidateDesignerState(_data);
            TopologyCloudHost.Reconcile(_data);
            if (IsLoaded && IsVisible && !_configurationRefreshTimer.IsEnabled) _configurationRefreshTimer.Start();
        }
        private readonly StackPanel _ipMap = new() { Margin = new Thickness(8) };
        private readonly ListBox _devices = new() { DisplayMemberPath = "Name", MinHeight = 130 };
        private readonly ListBox _links = new() { MinHeight = 85 };
        private readonly ContentControl _preview = new();
        private double _topologyZoom = 1.0;
        private bool _topologyGrid;
        private bool _topologySnap;
        private DesignerLabelPreferences _labelPreferences = LoadLabelPreferences();
        private bool _itemsLocked;
        private bool _textToolActive;
        private bool _deleteMode;
        private Border? _paletteDragTile;
        private Action<bool>? _deleteVisualUpdater;
        private Grid? _workspaceColumns;
        private TextBlock? _zoomLabel;
        private NetworkTopologyView? CurrentTopologyView => _preview.Content as NetworkTopologyView;
        private void ApplyNavigation()
        {
            CurrentTopologyView?.SetNavigation(_topologyZoom, _topologyGrid, _topologySnap);
            if (_zoomLabel != null) _zoomLabel.Text = $"Zoom: {_topologyZoom:P0}";
        }
        private void ChangeZoom(double amount)
        {
            _topologyZoom = Math.Clamp(Math.Round((_topologyZoom + amount) * 4) / 4, .25, 3.0);
            ApplyNavigation();
        }
        private void FitTopology()
        {
            if (CurrentTopologyView is { } view) _topologyZoom = view.CalculateFitZoom();
            ApplyNavigation();
        }
        private readonly StackPanel _properties = new() { Margin = new Thickness(9) };
        private readonly StackPanel _summary = new() { Margin = new Thickness(9) };
        private readonly HashSet<string> _collapsedSummaryDevices = new();
        private readonly HashSet<string> _selectedDevices = new();
        private readonly HashSet<string> _selectedCables = new();
        private string? _selectionDeviceId;
        private readonly HashSet<string> _clipboardLabels = new();
        private readonly HashSet<string> _clipboardShapes = new();
        private string? _selectionLinkId;
        private bool _connectMode;
        private TopologyDevice? _connectFrom;
        private string? _connectPort;
        private readonly Button _connectButton = new() { Content = "Connect", Margin = new Thickness(3), Padding = new Thickness(8) };
        private Action<bool>? _connectionVisualUpdater;
        private readonly TextBlock _toolStatus = new() { Foreground = Brushes.DarkSlateBlue, TextWrapping = TextWrapping.Wrap, Margin = new Thickness(3) };
        private sealed record History(NetworkTopologyData Before, NetworkTopologyData After, bool ReplacesTopology);
        private readonly Stack<History> _undoHistory = new();
        private readonly Stack<History> _redoHistory = new();
        private sealed record Movement(string DeviceId, double BeforeX, double BeforeY, double AfterX, double AfterY);
        private readonly Stack<Movement> _undoMove = new();
        private readonly Stack<Movement> _redoMove = new();
        public string ExportExamNumber { get; set; } = "";
        public string ExportPracticeSetName { get; set; } = "";
        public string ExportQuestionNumber { get; set; } = "";
        public NetworkTopologyData Result => _data.Clone();
        public NetworkTopologyEditor(NetworkTopologyData? source)
        {
            _data = (source ?? new NetworkTopologyData()).Clone();
            TopologySimulationRuntime.SetCaptureEnabled(_data, false);
            _data.DrawingShapes ??= new();
            foreach(var device in _data.Devices) TopologyDevicePower.Off(device,_data);
            _configurationRefreshTimer.Tick += (_, _) =>
            {
                if (CurrentTopologyView?.HasCapturedGesture == true) return;
                _configurationRefreshTimer.Stop();
                if (IsLoaded && IsVisible) Refresh();
            };
            Closed += (_, _) =>
            {
                _configurationRefreshTimer.Stop();
                TopologyConsoleWindow.CloseAllForTopology(_data);
                foreach (var analyzer in _launchedAnalyzers.ToArray()) analyzer.Close();
                _launchedAnalyzers.Clear();
            };
            foreach (var dev in _data.Devices)
                if (dev.Interfaces == null || dev.Interfaces.Count == 0) dev.Interfaces = DefaultInterfaces(dev.ComponentKind);
            foreach (var link in _data.Links)
            {
                var from = _data.Devices.FirstOrDefault(d => d.Id == link.FromId);
                var to = _data.Devices.FirstOrDefault(d => d.Id == link.ToId);
                if (from == null || to == null) continue;
                if (string.IsNullOrWhiteSpace(link.FromInterface))
                    link.FromInterface = from.Interfaces.FirstOrDefault(p => !_data.Links.Any(l => l.Id != link.Id &&
                        ((l.FromId == from.Id && l.FromInterface == p) || (l.ToId == from.Id && l.ToInterface == p)))) ?? "";
                if (string.IsNullOrWhiteSpace(link.ToInterface))
                    link.ToInterface = to.Interfaces.FirstOrDefault(p => !_data.Links.Any(l => l.Id != link.Id &&
                        ((l.FromId == to.Id && l.FromInterface == p) || (l.ToId == to.Id && l.ToInterface == p)))) ?? "";
            }
            var simulation = TopologySimulationScheduler.AcquireDesigner(_data);
            _topologyViewTimer.Tick+=(_,_)=>{
                if (!IsLoaded || CurrentTopologyView?.HasCapturedGesture == true) return;
                var tree=TopologySpanningTree.Compute(_data);
                if(_stpViewSignature!=StpViewSignature(tree))Refresh();
                else
                {
                    CurrentTopologyView?.UpdateLinkIndicators();
                    if (_ipMapSignature != IpMapSignature()) RefreshIpMap();
                }
            };
            _topologyViewTimer.Start();
            Closed+=(_,_)=>{_topologyViewTimer.Stop();simulation.Dispose();};
            Title = "Network Simulator";
            Loaded += (_,_) => { var identity=TopologyExportIdentity.Format(ExportExamNumber,ExportPracticeSetName,ExportQuestionNumber); if(identity.Length>0)Title=identity+" — Network Topology Designer"; };
            Width = 1440; Height = 820; MinWidth = 1030; MinHeight = 600;
            ResizeMode = ResizeMode.CanResize;
            ShowInTaskbar = true;
            WindowStartupLocation = WindowStartupLocation.CenterScreen;
            var root = new DockPanel { Margin = new Thickness(12) }; Content = root;
            var footer = new StackPanel { Orientation = Orientation.Horizontal, HorizontalAlignment = HorizontalAlignment.Right, Margin = new Thickness(0, 10, 0, 0) };
            DockPanel.SetDock(footer, Dock.Bottom); root.Children.Add(footer);
            MakeButton(footer, "Save", () => SaveStandalone(false));
            MakeButton(footer, "Close", Close);
            var viewBar = new WrapPanel { Margin = new Thickness(0, 0, 0, 7) };
            DockPanel.SetDock(viewBar, Dock.Top); root.Children.Add(viewBar);
            var fileMenu = new MenuItem { Header = "_File" };
            var importTopology = new MenuItem { Header = "_Import Topology…" };
            importTopology.Click += (_, _) => ImportTopology();
            var exportTopology = new MenuItem { Header = "_Export Topology…" };
            exportTopology.Click += (_, _) => ExportTopology();
            AddStandaloneFileCommands(fileMenu);
            fileMenu.Items.Add(new Separator());
            fileMenu.Items.Add(importTopology);
            fileMenu.Items.Add(exportTopology);
            var viewMenu = new MenuItem { Header = "_View" };
            var editMenu = new MenuItem { Header = "_Edit" };
            var copySelection = new MenuItem { Header = "Copy selection", InputGestureText = "Ctrl+C" };
            copySelection.Click += (_, _) => CopyTopologySelection();
            var pasteSelection = new MenuItem { Header = "Paste", InputGestureText = "Ctrl+V" };
            pasteSelection.Click += (_, _) => PasteTopologySelection();
            editMenu.Items.Add(copySelection);
            editMenu.Items.Add(pasteSelection);
            var optionsMenu = new MenuItem { Header = "_Options" };
            var preferencesItem = new MenuItem { Header = "_Preferences…" };
            optionsMenu.Items.Add(preferencesItem);
            var menu = new Menu(); menu.Items.Add(fileMenu); menu.Items.Add(editMenu); menu.Items.Add(viewMenu); menu.Items.Add(optionsMenu); viewBar.Children.Add(menu);
            var insertTextTool = new System.Windows.Controls.Primitives.ToggleButton {
                Content = "T  Insert Text", Margin = new Thickness(12, 0, 0, 0),
                Padding = new Thickness(8, 3, 8, 3), ToolTip = "Click canvas to type; click a label to edit"
            };
            insertTextTool.Checked += (_, _) => {
                if (_deleteMode) { insertTextTool.IsChecked = false; return; }
                if (_connectMode) SetConnectionMode(false);
                _drawingKind = null;
                _textToolActive = true; Refresh();
            };
            insertTextTool.Unchecked += (_, _) => {
                if (!_textToolActive) return;
                _textToolActive = false; Refresh();
            };
            viewBar.Children.Add(insertTextTool);
            _leaveDrawingTextTool = () => insertTextTool.IsChecked = false;
            var startAllDevices = new Button {
                Content = "Start All Devices", Margin = new Thickness(12, 0, 0, 0),
                Padding = new Thickness(8, 3, 8, 3),
                ToolTip = "Power on all powered-off routers, switches and firewalls"
            };
            startAllDevices.Click += (_, _) =>
            {
                TopologyConsoleWindow.StartAllDevices(_data, RequestConfigurationRefresh);
                RequestConfigurationRefresh();
            };
            viewBar.Children.Add(startAllDevices);
            var openAllConsoles = new Button {
                Content = "Open All Consoles", Margin = new Thickness(12, 0, 0, 0),
                Padding = new Thickness(8, 3, 8, 3),
                ToolTip = "Open or reuse router and switch terminals; arrange in a grid"
            };
            openAllConsoles.Click += (_, _) => OpenAllConsoles();
            viewBar.Children.Add(openAllConsoles);
            var connectLiveDevice = new Button {
                Content = "Connect Live SSH", Margin = new Thickness(6, 0, 0, 0),
                Padding = new Thickness(8, 3, 8, 3),
                ToolTip = "Open an SSH terminal to a real network device"
            };
            connectLiveDevice.Click += (_, _) => TopologyLiveSshWindow.Open(this);
            viewBar.Children.Add(connectLiveDevice);
            var analyzerButton = new Button {
                Content = "Routing Analyzer", Margin = new Thickness(6,0,0,0),
                Padding = new Thickness(8,3,8,3),
                ToolTip = "Switch to Simulation to use the Routing Analyzer and SPAN.",
                IsEnabled = false
            };
            ToolTipService.SetShowOnDisabled(analyzerButton, true);
            analyzerButton.Click += (_,_) => {
                var monitor=ChooseConsoleMonitor("Routing Analyzer","Open analyzer");
                if(monitor==null)return;
                var analyzer = new VirtualEigrpPacketAnalyzer(_data,ExportExamNumber,ExportQuestionNumber,ExportPracticeSetName); // Unowned: independent minimize/restore.
                var transform=System.Windows.PresentationSource.FromVisual(this)?.CompositionTarget?.TransformFromDevice
                    ?? System.Windows.Media.Matrix.Identity;
                var topLeft=transform.Transform(new Point(monitor.WorkLeft,monitor.WorkTop));
                var bottomRight=transform.Transform(new Point(monitor.WorkRight,monitor.WorkBottom));
                var area=new Rect(topLeft,bottomRight);
                analyzer.WindowStartupLocation=WindowStartupLocation.Manual;
                analyzer.Width=Math.Min(analyzer.Width,Math.Max(analyzer.MinWidth,area.Width));
                analyzer.Height=Math.Min(analyzer.Height,Math.Max(analyzer.MinHeight,area.Height));
                analyzer.Left=area.Left+Math.Max(0,(area.Width-analyzer.Width)/2);
                analyzer.Top=area.Top+Math.Max(0,(area.Height-analyzer.Height)/2);
                _launchedAnalyzers.Add(analyzer);
                analyzer.Closed += (_, _) => _launchedAnalyzers.Remove(analyzer);
                analyzer.Show();
            };
            viewBar.Children.Add(analyzerButton);
            var captureMode = new ComboBox
            {
                Margin = new Thickness(6, 0, 0, 0), MinWidth = 105,
                ToolTip = "Realtime runs the network with capture off. Simulation enables routing and SPAN capture."
            };
            captureMode.Items.Add("Realtime");
            captureMode.Items.Add("Simulation");
            captureMode.SelectedIndex = 0;
            System.Windows.Automation.AutomationProperties.SetName(captureMode, "Designer mode");
            viewBar.Children.Add(captureMode);
            var captureNotice = new TextBlock
            {
                Text = "Capture is active. Large topologies may respond more slowly.",
                Visibility = Visibility.Collapsed, TextWrapping = TextWrapping.Wrap,
                VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(6, 0, 6, 0)
            };
            captureMode.SelectionChanged += (_, _) =>
            {
                bool capture = captureMode.SelectedIndex == 1;
                TopologySimulationRuntime.SetCaptureEnabled(_data, capture);
                TopologySimulationScheduler.InvalidateDesignerState(_data);
                analyzerButton.IsEnabled = capture;
                analyzerButton.ToolTip = capture ? "Open routing events and simulated SPAN captures."
                    : "Switch to Simulation to use the Routing Analyzer and SPAN.";
                captureNotice.Visibility = capture ? Visibility.Visible : Visibility.Collapsed;
                if (!capture)
                    foreach (var analyzer in _launchedAnalyzers.ToArray()) analyzer.Close();
            };
            var simulationButton=new Button {Content="Simulation controls...",Margin=new Thickness(6,0,0,0),Padding=new Thickness(8,2,8,2)};
            simulationButton.Click += (_, _) =>
            {
                var window = new TopologySimulationControls(_data) { Owner = this };
                var lease = TopologySimulationScheduler.Acquire(_data);
                window.Closed += (_, _) => lease.Dispose();
                window.Show();
            };
            viewBar.Children.Add(simulationButton);
            viewBar.Children.Add(captureNotice);

            var closeAllConsoles = new Button {
                Content = "Close All Consoles", Margin = new Thickness(6, 0, 0, 0),
                Padding = new Thickness(8, 3, 8, 3),
                ToolTip = "Close all device consoles for this topology without restarting devices"
            };
            closeAllConsoles.Click += (_, _) => TopologyConsoleWindow.CloseAllForTopology(_data);
            viewBar.Children.Add(closeAllConsoles);
            // CERTEXAM_R84G3_STOP_LOG_SUMMARY: remember the directory for this bulk session.
            string? activeBulkLogFolder=null;
            var stopAllLogs = new Button
            {
                Content = "Stop Logging All",
                Margin = new Thickness(6, 0, 0, 0),
                Padding = new Thickness(8, 3, 8, 3)
            };
            var startAllLogs=new Button {Content="Start Logging All...",
                Margin=new Thickness(6,0,0,0),Padding=new Thickness(8,3,8,3),
                ToolTip="Start individual session logs for all open consoles in a selected folder"};
            startAllLogs.Click+=(_,_)=>{
                // R84g2: activate/open all CLI devices; no separate Open All step.
                var devices=_data.Devices.Where(d=>d.Kind=="Router" || d.Kind=="Switch" ||
                    (d.Kind=="Layer3Switch" || d.Kind=="Firewall")).OrderBy(d=>d.Name,StringComparer.OrdinalIgnoreCase).ToList();
                if(devices.Count==0){MessageBox.Show(this,"No CLI-capable devices exist in this topology.","Console Logging");return;}
                // Defer opening until after folder selection, so cancel has no side effects.
                var choose=new Microsoft.Win32.OpenFolderDialog {Title="Choose folder for device console logs"};
                if(choose.ShowDialog(this)!=true)return;
                foreach(var device in devices)OpenDeviceConsole(device);
                var path=System.IO.Path.Combine(choose.FolderName,
                    "CertExam_"+DateTime.Now.ToString("yyyyMMdd_HHmmss"));
                var count=TopologyConsoleWindow.StartLoggingAllForTopology(_data,path);
                activeBulkLogFolder=count>0?path:null;
                RefreshLoggingButtons();
                MessageBox.Show(this,$"Started logging {count} device consoles.\nFolder: {path}","Console Logging");
            };viewBar.Children.Add(startAllLogs);
            
            void RefreshLoggingButtons()
            {
                bool active=TopologyConsoleWindow.HasActiveLogConsoles(_data);
                stopAllLogs.IsEnabled=active;
                startAllLogs.IsEnabled=!active;
            }
            stopAllLogs.Click+=(_,_)=>{
                // Finalize file streams first, then show the actual files in that session.
                var count=TopologyConsoleWindow.StopLoggingAllForTopology(_data);
                var folder=activeBulkLogFolder;
                activeBulkLogFolder=null;
                RefreshLoggingButtons();
                if(string.IsNullOrWhiteSpace(folder) || !System.IO.Directory.Exists(folder))
                {
                    MessageBox.Show(this,$"Stopped {count} console loggers.\nNo bulk-session folder was recorded.",
                        "Console Logging",MessageBoxButton.OK,MessageBoxImage.Information);
                    return;
                }
                var files=System.IO.Directory.GetFiles(folder,"*.log")
                    .Select(System.IO.Path.GetFileName)
                    .Where(name=>!string.IsNullOrEmpty(name))
                    .OrderBy(name=>name,StringComparer.OrdinalIgnoreCase)
                    .ToArray();
                var summary=$"Stopped {count} console loggers.\n\nSaved in:\n{folder}\n\n"+
                    $"Log files ({files.Length}):\n"+string.Join("\n",files)+
                    "\n\nOpen this folder in File Explorer?";
                var choice=MessageBox.Show(this,summary,"Console Logging Complete",
                    MessageBoxButton.YesNo,MessageBoxImage.Information);
                if(choice==MessageBoxResult.Yes)
                {
                    try {System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo {
                        FileName=folder,UseShellExecute=true
                    });}
                    catch(Exception ex){MessageBox.Show(this,"Cannot open folder: "+ex.Message,"Console Logging");}
                }
            };viewBar.Children.Add(stopAllLogs);
            // Also tracks per-console Stop/Close, so the button never stays enabled with zero loggers.
            var loggingButtonTimer=new System.Windows.Threading.DispatcherTimer {
                Interval=TimeSpan.FromMilliseconds(400)
            };
            loggingButtonTimer.Tick+=(_,_)=>RefreshLoggingButtons();
            loggingButtonTimer.Start();
            Closed+=(_,_)=>loggingButtonTimer.Stop();
            RefreshLoggingButtons();
            void ViewAction(string caption, Action callback, string hint)
            {
                var item = new MenuItem { Header = caption, InputGestureText = hint };
                item.Click += (_, _) => callback(); viewMenu.Items.Add(item);
            }
            ViewAction("Zoom in", () => ChangeZoom(.25), "Ctrl++");
            ViewAction("Zoom out", () => ChangeZoom(-.25), "Ctrl+-");
            ViewAction("Zoom reset", () => { _topologyZoom = 1; ApplyNavigation(); }, "Ctrl+0");
            ViewAction("Fit in view", FitTopology, "Ctrl+1");
            viewMenu.Items.Add(new Separator());
            var gridItem = new MenuItem { Header = "Show grid", IsCheckable = true };
            gridItem.Click += (_, _) => { _topologyGrid = gridItem.IsChecked; ApplyNavigation(); };
            viewMenu.Items.Add(gridItem);
            var snapItem = new MenuItem { Header = "Snap to grid (20 px)", IsCheckable = true };
            snapItem.Click += (_, _) => { _topologySnap = snapItem.IsChecked; ApplyNavigation(); };
            viewMenu.Items.Add(snapItem);
            viewMenu.Items.Add(new Separator());
            preferencesItem.Click += (_, _) => ShowLabelPreferences();
            ViewAction("Reset interface label positions", ResetInterfaceLabels, "");
            var lockItem = new MenuItem { Header = "Lock all equipment", IsCheckable = true };
            lockItem.Click += (_, _) => { _itemsLocked = lockItem.IsChecked; if (_itemsLocked) SetConnectionMode(false); Refresh(); };
            viewMenu.Items.Add(lockItem);
            viewMenu.Items.Add(new Separator());
            ViewAction("Fullscreen window", () => WindowState = WindowState == System.Windows.WindowState.Maximized ? System.Windows.WindowState.Normal : System.Windows.WindowState.Maximized, "F11");
            ViewAction("Reset workspace layout", () =>
            {
                WindowState = System.Windows.WindowState.Normal;
                _topologyZoom = 1; _topologyGrid = false; _topologySnap = false;
                gridItem.IsChecked = false; snapItem.IsChecked = false;
                if (_workspaceColumns != null)
                {
                    _workspaceColumns.ColumnDefinitions[0].Width = new GridLength(310);
                    _workspaceColumns.ColumnDefinitions[4].Width = new GridLength(260);
                    _workspaceColumns.ColumnDefinitions[2].Width = new GridLength(1, GridUnitType.Star);
                }
                ApplyNavigation();
            }, "");
            _zoomLabel = new TextBlock { Text = "Zoom: 100%", Margin = new Thickness(13, 5, 0, 0), Foreground = Brushes.DimGray };
            viewBar.Children.Add(_zoomLabel);
            var columns = new Grid();
            _workspaceColumns = columns;
            columns.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(310), MinWidth = 230 });
            columns.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(6) });
            columns.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star), MinWidth = 340 });
            columns.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(6) });
            columns.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(260), MinWidth = 205 });
            root.Children.Add(columns);
            var leftSplitter = new GridSplitter { Width = 6, HorizontalAlignment = HorizontalAlignment.Stretch,
                VerticalAlignment = VerticalAlignment.Stretch, Background = Brushes.Gainsboro,
                ResizeDirection = GridResizeDirection.Columns, ResizeBehavior = GridResizeBehavior.PreviousAndNext,
                Cursor = Cursors.SizeWE };
            Grid.SetColumn(leftSplitter, 1); columns.Children.Add(leftSplitter);
            var rightSplitter = new GridSplitter { Width = 6, HorizontalAlignment = HorizontalAlignment.Stretch,
                VerticalAlignment = VerticalAlignment.Stretch, Background = Brushes.Gainsboro,
                ResizeDirection = GridResizeDirection.Columns, ResizeBehavior = GridResizeBehavior.PreviousAndNext,
                Cursor = Cursors.SizeWE };
            Grid.SetColumn(rightSplitter, 3); columns.Children.Add(rightSplitter);
            var left = new ScrollViewer { VerticalScrollBarVisibility = ScrollBarVisibility.Auto };
            Grid.SetColumn(left, 0); columns.Children.Add(left);
            var controls = new StackPanel { Margin = new Thickness(0, 0, 12, 0) }; left.Content = controls;
            // GNS3_BROWSER_FLOATING_DOCKS_20261021: searchable category browser.
            var paletteHeader = new DockPanel { Margin = new Thickness(0, 0, 0, 5) };
            controls.Children.Add(paletteHeader);
            var paletteTitle = new TextBlock { Text = "Components", FontSize = 17, FontWeight = FontWeights.SemiBold };
            paletteHeader.Children.Add(paletteTitle);
            var browser = new DockPanel { LastChildFill = true, Margin = new Thickness(0, 0, 0, 8) };
            controls.Children.Add(browser);
            // GNS3_SPLIT_DOCKS_REFINEMENT_20261021: horizontal, separately detachable tool strip.
            var categoryBar = new WrapPanel { Orientation = Orientation.Horizontal,
                Margin = new Thickness(0, 0, 0, 5) };
            controls.Children.Insert(1, categoryBar);
            var browserBody = new StackPanel(); browser.Children.Add(browserBody);
            var filter = new TextBox { Margin = new Thickness(0, 0, 0, 5), ToolTip = "Filter components by name or description" };
            browserBody.Children.Add(filter);
            var palette = new StackPanel { Margin = new Thickness(0, 0, 2, 5) };
            browserBody.Children.Add(palette);
            string activeCategory = "Everything";
            void UpdatePaletteVisibility()
            {
                var text = filter.Text.Trim();
                foreach (var tile in palette.Children.OfType<Border>())
                {
                    if (tile.Tag is not string kind) continue;
                    var category = kind switch {
                        "Router" or "Cisco2811" or "Cisco2911" or "WirelessAP" or "InternetWAN" or "SDWANAppliance" or "WirelessLANController" => "Routers", "Switch" or "Layer3Switch" or "NexusSwitch" or "Catalyst2960" or "Catalyst3650" or "EthernetHub" => "Switches",
                        "Workstation" or "Laptop" or "Printer" or "MobileDevice" or "IoTDevice" or "ThinClient" => "Endpoints",
                        "Firewall" or "IDSSensor" or "IPSSensor" or "VPNGateway" or "WAFProxy" or "NetworkTap" or "NetworkAccessControl" or "BastionHost" or "CertificateAuthority" or "SecretsVault" => "Security",
                        _ => "Infrastructure" };
                    var namesMatch = kind.Contains(text, StringComparison.OrdinalIgnoreCase) ||
                        (tile.ToolTip?.ToString()?.Contains(text, StringComparison.OrdinalIgnoreCase) ?? false);
                    tile.Visibility = (activeCategory == "Everything" || category == activeCategory) && namesMatch
                        ? Visibility.Visible : Visibility.Collapsed;
                }
            }
            void Category(string title, string glyph)
            {
                var b = new Button { Content = glyph, Width = 34, Height = 32, FontSize = 15,
                    Margin = new Thickness(1, 0, 1, 0), ToolTip = title,
                    Padding = new Thickness(1), MinWidth = 0 };
                b.Click += (_, _) => { activeCategory = title; paletteTitle.Text = title; UpdatePaletteVisibility(); };
                categoryBar.Children.Add(b);
            }
            Category("Routers", "◉"); Category("Switches", "⇄");
            Category("Endpoints", "▣"); Category("Security", "⬡");
            Category("Everything", "☷");
            var linkTool = new Button { Content = "↝", Width = 34, Height = 32,
                FontSize = 18, Margin = new Thickness(3, 0, 1, 0),
                Padding = new Thickness(1), ToolTip = "Connect / stop connecting" };
            var linkOverlay = new Grid { Width = 26, Height = 26, IsHitTestVisible = false };
            linkOverlay.Children.Add(new TextBlock { Text = "↝", FontSize = 25,
                HorizontalAlignment = HorizontalAlignment.Center,
                VerticalAlignment = VerticalAlignment.Center });
            var activeX = new TextBlock { Text = "✕", FontSize = 13, FontWeight = FontWeights.Bold,
                Foreground = Brushes.Red, Background = Brushes.White,
                HorizontalAlignment = HorizontalAlignment.Right,
                VerticalAlignment = VerticalAlignment.Bottom,
                Visibility = Visibility.Collapsed };
            linkOverlay.Children.Add(activeX); linkTool.Content = linkOverlay;
            linkTool.Click += (_, _) => SetConnectionMode(!_connectMode);
            categoryBar.Children.Add(linkTool);
            var deleteTool = new System.Windows.Controls.Primitives.ToggleButton {
                Content = "✕", Width = 34, Height = 32, MinWidth = 0,
                FontSize = 19, FontWeight = FontWeights.Bold, Foreground = Brushes.Firebrick,
                Margin = new Thickness(3, 0, 1, 0), Padding = new Thickness(1),
                ToolTip = "Delete objects — click to turn on; click again to turn off"
            };
            System.Windows.Automation.AutomationProperties.SetName(deleteTool, "Delete objects");
            deleteTool.Click += (_, _) => SetDeleteMode(deleteTool.IsChecked == true);
            categoryBar.Children.Add(deleteTool);
            _deleteVisualUpdater = enabled => {
                deleteTool.IsChecked = enabled;
                deleteTool.IsEnabled = enabled || !_itemsLocked;
                deleteTool.ToolTip = enabled ? "Delete mode ON — click again to restore the pointer" :
                    "Delete objects — click to turn on; click again to turn off";
                linkTool.IsEnabled = !enabled && !_itemsLocked;
                _connectButton.IsEnabled = !enabled && !_itemsLocked;
                insertTextTool.IsEnabled = !enabled;
                if (enabled) insertTextTool.IsChecked = false;
            };
            // GNS3 red X appears whenever connection mode is active.
            _connectionVisualUpdater = enabled => {
                activeX.Visibility = enabled ? Visibility.Visible : Visibility.Collapsed;
                if (enabled) insertTextTool.IsChecked = false;
            };
            filter.TextChanged += (_, _) => UpdatePaletteVisibility();
            void PaletteHeading(string caption) { /* Categories are chosen from the icon rail. */ }
            void PaletteItem(string kind, string symbol, string caption, string detail)
            {
                var art = TopologyIconLibrary.Make(kind, 30);
                art.VerticalAlignment = VerticalAlignment.Center;
                var description = new StackPanel { VerticalAlignment = VerticalAlignment.Center };
                description.Children.Add(new TextBlock { Text = caption, FontWeight = FontWeights.Medium });
                var content = new StackPanel { Orientation = Orientation.Horizontal };
                content.Children.Add(art); content.Children.Add(description);
                var tile = new Border { Tag = kind, Child = content, MinHeight = 35, Margin = new Thickness(0, 1, 0, 1),
                    Padding = new Thickness(4, 2, 4, 2), Background = Brushes.AliceBlue,
                    BorderBrush = Brushes.LightSteelBlue, BorderThickness = new Thickness(1),
                    CornerRadius = new CornerRadius(4), Cursor = Cursors.Hand,
                    ToolTip = caption + ": " + detail + ". Drag onto the canvas or right-click to add." };
                bool CanPlace()
                {
                    if (!_itemsLocked) return true;
                    _toolStatus.Text = "Clear View → Lock all equipment to add devices.";
                    return false;
                }
                void Place(bool atPointer)
                {
                    if (!CanPlace()) return;
                    if (_deleteMode) SetDeleteMode(false);
                    if (CurrentTopologyView?.PlacePaletteDevice(kind, atPointer) != true && atPointer)
                        _toolStatus.Text = "Release the device over the topology canvas to add it.";
                }

                var addToCanvas = new MenuItem { Header = "Add to canvas" };
                addToCanvas.Click += (_, _) => Place(atPointer: false);
                var tileMenu = new ContextMenu();
                tileMenu.Items.Add(addToCanvas);
                tile.ContextMenu = tileMenu;

                Point pointer = default;
                bool moved = false;
                tile.PreviewMouseLeftButtonDown += (_, e) =>
                {
                    if (!CanPlace()) return;
                    pointer = e.GetPosition(tile);
                    moved = false;
                    if (tile.CaptureMouse()) _paletteDragTile = tile;
                };
                tile.LostMouseCapture += (_, _) =>
                {
                    if (ReferenceEquals(_paletteDragTile, tile)) _paletteDragTile = null;
                };
                tile.PreviewMouseMove += (_, e) =>
                {
                    if (!tile.IsMouseCaptured || moved || e.LeftButton != MouseButtonState.Pressed) return;
                    Vector movement = e.GetPosition(tile) - pointer;
                    if (Math.Abs(movement.X) < SystemParameters.MinimumHorizontalDragDistance &&
                        Math.Abs(movement.Y) < SystemParameters.MinimumVerticalDragDistance) return;
                    moved = true;
                    _toolStatus.Text = "Release over the topology canvas to add " + caption + ".";
                };
                tile.PreviewMouseLeftButtonUp += (_, e) =>
                {
                    if (!tile.IsMouseCaptured) return;
                    tile.ReleaseMouseCapture();
                    if (moved) Place(atPointer: true);
                    e.Handled = moved;
                };
                palette.Children.Add(tile);
            }
            PaletteHeading("Network Devices");
            PaletteItem("Router", "◉", "Router", "Layer 3 device");
            PaletteItem("Switch", "▦", "Switch", "Ethernet switching");
            PaletteItem("Firewall", "", "Cisco ASA", "ASA routed firewall (Stage 1)");
            PaletteHeading("End Devices");
            PaletteItem("Workstation", "▣", "PC", "Workstation / host");
            PaletteItem("IPPhone", "☎", "IP Phone", "Dial and receive calls");
            PaletteItem("CallManager", "☎", "Call Manager", "Assign extensions and route calls");
            PaletteHeading("Infrastructure & Security");
            PaletteItem("Server", "", "Server", "Application / file host");
            PaletteItem("Database", "", "Database", "Data storage");
            PaletteItem("Monitoring", "", "Monitoring", "Network monitoring / SIEM");
            PaletteItem("Cloud", "", "Cloud", "Layer 2 Ethernet bridge to a physical adapter");
            PaletteItem("Backup", "", "Backup", "Data protection");
            PaletteItem("WirelessAP", "", "Wireless Access Point", "Connectivity");
            PaletteItem("Layer3Switch", "", "Layer 3 Switch", "Connectivity");
            PaletteItem("Cisco2811", "", "Cisco 2811", "Connectivity");
            PaletteItem("Cisco2911", "", "Cisco 2911/K9", "Connectivity");
            PaletteItem("Catalyst3650", "", "Cisco Catalyst 3650-24PS", "Connectivity");
            PaletteItem("Catalyst2960", "", "Cisco Catalyst 2960-24TT", "Connectivity");
            PaletteItem("NexusSwitch", "", "Cisco Nexus Switch", "Connectivity");
            PaletteItem("InternetWAN", "", "Internet / WAN", "Connectivity");
            PaletteItem("EthernetHub", "", "Ethernet Hub", "Connectivity");
            PaletteItem("Laptop", "", "Laptop", "Client device");
            PaletteItem("Printer", "", "Printer", "Client device");
            PaletteItem("MobileDevice", "", "Mobile Device", "Client device");
            PaletteItem("IoTDevice", "", "IoT Device", "Client device");
            PaletteItem("IDSSensor", "", "IDS Sensor", "Security appliance");
            PaletteItem("IPSSensor", "", "IPS Sensor", "Security appliance");
            PaletteItem("VPNGateway", "", "VPN Gateway", "Security appliance");
            PaletteItem("WAFProxy", "", "WAF / Reverse Proxy", "Security appliance");
            PaletteItem("NetworkTap", "", "Network TAP", "Security appliance");
            PaletteItem("LoadBalancer", "", "Load Balancer", "Infrastructure service");
            PaletteItem("DNSServer", "", "DNS Server", "Infrastructure service");
            PaletteItem("DHCPServer", "", "DHCP Server", "Infrastructure service");
            PaletteItem("WebServer", "", "Web Server", "Infrastructure service");
            PaletteItem("VirtualizationHost", "", "Virtualization Host", "Infrastructure service");
            PaletteItem("NASStorage", "", "NAS / SAN Storage", "Infrastructure service");
            PaletteItem("MailServer", "", "Mail Server", "Infrastructure service");
            PaletteItem("SDWANAppliance", "", "SD-WAN Appliance", "WAN routing");
            PaletteItem("WirelessLANController", "", "Wireless LAN Controller", "Wireless management");
            PaletteItem("NetworkAccessControl", "", "Network Access Control", "Security appliance");
            PaletteItem("BastionHost", "", "Bastion Host", "Secure administration");
            PaletteItem("CertificateAuthority", "", "Certificate Authority", "Security service");
            PaletteItem("SecretsVault", "", "Secrets Vault", "Security service");
            PaletteItem("UPS", "", "UPS", "Power infrastructure");
            PaletteItem("SANStorageArray", "", "SAN Storage Array", "Storage infrastructure");
            PaletteItem("SyslogCollector", "", "Syslog Collector", "Logging infrastructure");
            PaletteItem("ThinClient", "", "Thin Client", "Client device");
            UpdatePaletteVisibility();
            controls.Children.Insert(2, BuildDrawingPalette());
            // PHASE1_BORDERLESS_ICON_MANAGER_20261021: palette stays compact; customize via dialog.
            void ReloadPaletteArtwork()
            {
                foreach (var tile in palette.Children.OfType<Border>())
                {
                    if (tile.Tag is not string kind) continue;
                    if (tile.Child is StackPanel content && content.Children.Count > 0)
                    {
                        var image = TopologyIconLibrary.Make(kind, 40);
                        image.VerticalAlignment = VerticalAlignment.Center;
                        content.Children.RemoveAt(0);
                        content.Children.Insert(0, image);
                    }
                }
                Refresh();
            }
            void OpenIconManager()
            {
                var dialog = new Window
                {
                    Title = "Manage Topology Icons", Owner = this, Width = 440, Height = 380,
                    MinWidth = 400, WindowStartupLocation = WindowStartupLocation.CenterOwner
                };
                var stack = new StackPanel { Margin = new Thickness(14) };
                dialog.Content = new ScrollViewer { Content = stack, VerticalScrollBarVisibility = ScrollBarVisibility.Auto };
                stack.Children.Add(new TextBlock { Text = "Device artwork", FontSize = 17,
                    FontWeight = FontWeights.SemiBold, Margin = new Thickness(0, 0, 0, 8) });
                stack.Children.Add(new TextBlock { Text = "Customize icons used in the palette and topology canvas. PNG and JPG supported.",
                    TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 0, 0, 12) });
                foreach (var kind in new[] { "Router", "Cisco2811", "Cisco2911", "Switch", "Workstation", "IPPhone", "CallManager", "Firewall", "Server", "Database", "Monitoring", "Cloud", "Backup", "WirelessAP", "Layer3Switch", "NexusSwitch", "Catalyst2960", "Catalyst3650", "InternetWAN", "EthernetHub", "Laptop", "Printer", "MobileDevice", "IoTDevice", "IDSSensor", "IPSSensor", "VPNGateway", "WAFProxy", "NetworkTap", "LoadBalancer", "DNSServer", "DHCPServer", "WebServer", "VirtualizationHost", "NASStorage", "MailServer", "SDWANAppliance", "WirelessLANController", "NetworkAccessControl", "BastionHost", "CertificateAuthority", "SecretsVault", "UPS", "SANStorageArray", "SyslogCollector", "ThinClient" })
                {
                    var row = new DockPanel { Margin = new Thickness(0, 0, 0, 10), LastChildFill = true };
                    var preview = new Border { Width = 58, Height = 58, Background = Brushes.WhiteSmoke,
                        BorderBrush = Brushes.LightGray, BorderThickness = new Thickness(1),
                        Child = TopologyIconLibrary.Make(kind, 48) };
                    DockPanel.SetDock(preview, Dock.Left);
                    row.Children.Add(preview);
                    var actions = new StackPanel { Margin = new Thickness(12, 0, 0, 0) };
                    actions.Children.Add(new TextBlock { Text = kind == "Workstation" ? "PC / Workstation" : kind,
                        FontWeight = FontWeights.SemiBold });
                    var buttons = new WrapPanel { Margin = new Thickness(0, 6, 0, 0) };
                    var choose = new Button { Content = "Change icon", Padding = new Thickness(8, 3, 8, 3),
                        Margin = new Thickness(0, 0, 6, 0) };
                    choose.Click += (_, _) =>
                    {
                        if (!TopologyIconLibrary.ChooseOverride(dialog, kind)) return;
                        preview.Child = TopologyIconLibrary.Make(kind, 48);
                        ReloadPaletteArtwork();
                    };
                    var reset = new Button { Content = "Default", Padding = new Thickness(8, 3, 8, 3) };
                    reset.Click += (_, _) =>
                    {
                        try
                        {
                            if (!TopologyIconLibrary.ResetOverride(kind)) return;
                            preview.Child = TopologyIconLibrary.Make(kind, 48);
                            ReloadPaletteArtwork();
                        }
                        catch (Exception ex) { MessageBox.Show(dialog, ex.Message, "Reset device icon"); }
                    };
                    buttons.Children.Add(choose);
                    buttons.Children.Add(reset);
                    actions.Children.Add(buttons);
                    row.Children.Add(actions);
                    stack.Children.Add(row);
                }
                var done = new Button { Content = "Close", Padding = new Thickness(10, 5, 10, 5),
                    HorizontalAlignment = HorizontalAlignment.Right, Margin = new Thickness(0, 8, 0, 0) };
                done.Click += (_, _) => dialog.Close();
                stack.Children.Add(done);
                dialog.ShowDialog();
            }
            var manageIcons = new Button { Content = "Manage Icons...",
                Padding = new Thickness(8, 5, 8, 5), Margin = new Thickness(3, 7, 3, 7) };
            manageIcons.Click += (_, _) => OpenIconManager();
            controls.Children.Add(manageIcons);
            PaletteHeading("Connections");
            // PHASE2_INFRA_ICONS_CONNECT_BOLT_20261021: Ethernet plug with bolt, plus text label.
            var connectContents = new StackPanel { Orientation = Orientation.Horizontal,
                HorizontalAlignment = HorizontalAlignment.Center, VerticalAlignment = VerticalAlignment.Center };
            var connectGlyph = new Grid { Width = 25, Height = 23, Margin = new Thickness(0, 0, 7, 0), IsHitTestVisible = false };
            connectGlyph.Children.Add(new System.Windows.Shapes.Path {
                Data = Geometry.Parse("M 2,12 L 7,12 L 7,4 L 15,4 L 15,12 L 19,12 L 19,16 L 2,16 Z M 9,4 L 9,1 M 12,4 L 12,1 M 15,4 L 15,1 M 10,16 L 10,21"),
                Stroke = Brushes.SteelBlue, StrokeThickness = 1.8, StrokeLineJoin = PenLineJoin.Round,
                Fill = Brushes.LightSteelBlue } );
            connectGlyph.Children.Add(new System.Windows.Shapes.Path {
                Data = Geometry.Parse("M 20,3 L 15,10 L 19,10 L 16,19 L 24,9 L 20,9 Z"),
                Fill = Brushes.Gold, Stroke = Brushes.DarkOrange, StrokeThickness = 0.8 });
            connectContents.Children.Add(connectGlyph);
            connectContents.Children.Add(new TextBlock { Text = "Connect", VerticalAlignment = VerticalAlignment.Center });
            _connectButton.Content = connectContents;
            _connectButton.ToolTip = "Connect devices by selecting their Ethernet interfaces";
            // CONNECT_PACK_RESOURCE_20261021: packaged WPF Resource, no Dropbox runtime dependency.
            try
            {
                var connectionSource = new System.Windows.Media.Imaging.BitmapImage(
                    new Uri("pack://application:,,,/Assets/Icons/Connection/connection.png", UriKind.Absolute));
                var connectionContent = new StackPanel
                {
                    Orientation = Orientation.Horizontal,
                    HorizontalAlignment = HorizontalAlignment.Center,
                    VerticalAlignment = VerticalAlignment.Center
                };
                connectionContent.Children.Add(new Image
                {
                    Source = connectionSource,
                    Width = 27,
                    Height = 27,
                    Stretch = Stretch.Uniform,
                    Margin = new Thickness(0, 0, 7, 0),
                    IsHitTestVisible = false
                });
                connectionContent.Children.Add(new TextBlock
                {
                    Text = "Connect",
                    VerticalAlignment = VerticalAlignment.Center
                });
                _connectButton.Content = connectionContent;
            }
            catch (Exception)
            {
                // Still allow connections if a resource cannot load.
                _connectButton.Content = "Connect";
            }
            _connectButton.Click += (_, _) => SetConnectionMode(!_connectMode);
            controls.Children.Add(_connectButton);
            controls.Children.Add(_toolStatus);
            controls.Children.Add(new Separator { Margin = new Thickness(0, 10, 0, 10) });
            var propertiesPanel = new ScrollViewer { VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
                HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled,
                BorderBrush = Brushes.LightGray, BorderThickness = new Thickness(1),
                MinHeight = 180, Content = _properties };
            controls.Children.Add(propertiesPanel);
            Grid.SetColumn(_preview, 2); columns.Children.Add(_preview);
            var summaryPanel = new ScrollViewer { VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
                HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled,
                BorderBrush = Brushes.LightGray, BorderThickness = new Thickness(1),
                Margin = new Thickness(3, 0, 0, 0), Content = _summary };
            Grid.SetColumn(summaryPanel, 4); columns.Children.Add(summaryPanel);
            // GNS3_DOCK_VISIBILITY_20261021: floating / docked / hidden are distinct states.
            var leftDockButton = new Button { Content = "Undock", FontSize = 11,
                Padding = new Thickness(5, 2, 5, 2), Margin = new Thickness(4, 0, 2, 0) };
            DockPanel.SetDock(leftDockButton, Dock.Right);
            paletteHeader.Children.Insert(0, leftDockButton);
            var summaryDockButton = new Button { Content = "Undock", FontSize = 11,
                Padding = new Thickness(5, 2, 5, 2) };
            var summaryHost = new DockPanel { LastChildFill = true };
            var summaryTop = new DockPanel { Margin = new Thickness(4, 3, 4, 4) };
            summaryTop.Children.Add(summaryDockButton);
            DockPanel.SetDock(summaryTop, Dock.Top);
            summaryHost.Children.Add(summaryTop);
            columns.Children.Remove(summaryPanel);
            summaryHost.Children.Add(summaryPanel);
            var rightDockGrid = new Grid();
            rightDockGrid.RowDefinitions.Add(new RowDefinition { Height=new GridLength(2,GridUnitType.Star), MinHeight=130 });
            rightDockGrid.RowDefinitions.Add(new RowDefinition { Height=GridLength.Auto });
            rightDockGrid.RowDefinitions.Add(new RowDefinition { Height=new GridLength(1,GridUnitType.Star), MinHeight=110 });
            Grid.SetRow(summaryHost,0);rightDockGrid.Children.Add(summaryHost);
            var ipSplitter=new GridSplitter { Height=5, HorizontalAlignment=HorizontalAlignment.Stretch,
                VerticalAlignment=VerticalAlignment.Center, Background=Brushes.LightGray,
                ResizeDirection=GridResizeDirection.Rows };
            Grid.SetRow(ipSplitter,1);rightDockGrid.Children.Add(ipSplitter);
            var ipMapScroller = new ScrollViewer { VerticalScrollBarVisibility=ScrollBarVisibility.Auto,
                Content=_ipMap, BorderBrush=Brushes.LightGray, BorderThickness=new Thickness(1) };
            var ipMapHost = new DockPanel { LastChildFill = true };
            var ipMapHeader = new StackPanel { Margin = new Thickness(8, 4, 8, 4) };
            ipMapHeader.Children.Add(new TextBlock { Text = "IP Map", FontSize = 16,
                FontWeight = FontWeights.SemiBold, Margin = new Thickness(0, 0, 0, 4) });
            var addressFamilies = new WrapPanel();
            var ipv4 = new RadioButton { Content = "IPv4", IsChecked = true, Margin = new Thickness(0, 0, 12, 0) };
            var ipv6 = new RadioButton { Content = "IPv6" };
            ipv4.Checked += (_, _) => { _showIpv6IpMap = false; RefreshIpMap(); };
            ipv6.Checked += (_, _) => { _showIpv6IpMap = true; RefreshIpMap(); };
            addressFamilies.Children.Add(ipv4);
            addressFamilies.Children.Add(ipv6);
            ipMapHeader.Children.Add(addressFamilies);
            DockPanel.SetDock(ipMapHeader, Dock.Top);
            ipMapHost.Children.Add(ipMapHeader);
            ipMapHost.Children.Add(ipMapScroller);
            Grid.SetRow(ipMapHost,2);rightDockGrid.Children.Add(ipMapHost);
            Grid.SetColumn(rightDockGrid, 4);
            columns.Children.Add(rightDockGrid);

            var docksMenu = new MenuItem { Header = "_Docks" };
            viewMenu.Items.Add(new Separator());
            viewMenu.Items.Add(docksMenu);
            var componentsMenu = new MenuItem { Header = "Components && Properties", IsCheckable = true, IsChecked = true };
            var summaryMenu = new MenuItem { Header = "Topology Summary", IsCheckable = true, IsChecked = true };
            docksMenu.Items.Add(componentsMenu);
            docksMenu.Items.Add(summaryMenu);
            var categoriesMenu = new MenuItem { Header = "Device Categories", IsCheckable = true, IsChecked = true };
            var propertiesMenu = new MenuItem { Header = "Properties", IsCheckable = true, IsChecked = true };
            docksMenu.Items.Add(categoriesMenu);
            docksMenu.Items.Add(propertiesMenu);

            // A hidden dock has no layout reservation. A floating dock also frees the canvas width.
            Window? leftFloating = null;
            Window? summaryFloating = null;
            bool ownerClosing = false;
            bool movingPanel = false;
            Closed += (_, _) => {ownerClosing = true;TopologyVoiceWindow.CloseForTopology(_data);TopologyCloudHost.DisconnectAll(_data);};

            void UpdateDockSpace()
            {
                bool leftDocked = left.Parent == columns && componentsMenu.IsChecked;
                bool rightDocked = summaryHost.Parent == columns && summaryMenu.IsChecked;
                columns.ColumnDefinitions[0].MinWidth = leftDocked ? 230 : 0;
                columns.ColumnDefinitions[0].Width = leftDocked ? new GridLength(310) : new GridLength(0);
                columns.ColumnDefinitions[1].Width = leftDocked ? new GridLength(6) : new GridLength(0);
                leftSplitter.Visibility = leftDocked ? Visibility.Visible : Visibility.Collapsed;
                columns.ColumnDefinitions[4].MinWidth = rightDocked ? 205 : 0;
                columns.ColumnDefinitions[4].Width = rightDocked ? new GridLength(260) : new GridLength(0);
                columns.ColumnDefinitions[3].Width = rightDocked ? new GridLength(6) : new GridLength(0);
                rightSplitter.Visibility = rightDocked ? Visibility.Visible : Visibility.Collapsed;
                columns.ColumnDefinitions[2].Width = new GridLength(1, GridUnitType.Star);
            }
            void RemoveFromParent(FrameworkElement element)
            {
                if (element.Parent is Panel parent) parent.Children.Remove(element);
                else if (element.Parent is ContentControl content) content.Content = null;
            }
            void RedockLeft()
            {
                if (leftFloating != null) { movingPanel = true; leftFloating.Content = null; leftFloating.Close(); leftFloating = null; movingPanel = false; }
                RemoveFromParent(left);
                Grid.SetColumn(left, 0); columns.Children.Add(left);
                componentsMenu.IsChecked = true; leftDockButton.Content = "Undock"; UpdateDockSpace();
            }
            void RedockSummary()
            {
                if (summaryFloating != null) { movingPanel = true; summaryFloating.Content = null; summaryFloating.Close(); summaryFloating = null; movingPanel = false; }
                RemoveFromParent(summaryHost);
                Grid.SetColumn(summaryHost, 4); columns.Children.Add(summaryHost);
                summaryMenu.IsChecked = true; summaryDockButton.Content = "Undock"; UpdateDockSpace();
            }
            void HideLeft()
            {
                if (leftFloating != null) { movingPanel = true; leftFloating.Content = null; leftFloating.Close(); leftFloating = null; movingPanel = false; }
                RemoveFromParent(left); componentsMenu.IsChecked = false;
                leftDockButton.Content = "Undock"; UpdateDockSpace();
            }
            void HideSummary()
            {
                if (summaryFloating != null) { movingPanel = true; summaryFloating.Content = null; summaryFloating.Close(); summaryFloating = null; movingPanel = false; }
                RemoveFromParent(summaryHost); summaryMenu.IsChecked = false;
                summaryDockButton.Content = "Undock"; UpdateDockSpace();
            }
            void FloatLeft()
            {
                RemoveFromParent(left); componentsMenu.IsChecked = true;
                var w = new Window { Title = "Components & Properties", Owner = this,
                    Width = 345, Height = 660, MinWidth = 230, MinHeight = 220,
                    WindowStartupLocation = WindowStartupLocation.CenterOwner };
                leftFloating = w; leftDockButton.Content = "Dock";
                w.Content = left;
                w.Closed += (_, _) => { if (!movingPanel && !ownerClosing) { w.Content = null; leftFloating = null; RemoveFromParent(left); componentsMenu.IsChecked = false; leftDockButton.Content = "Undock"; UpdateDockSpace(); } };
                UpdateDockSpace(); w.Show();
            }
            void FloatSummary()
            {
                RemoveFromParent(summaryHost); summaryMenu.IsChecked = true;
                var w = new Window { Title = "Topology Summary", Owner = this,
                    Width = 350, Height = 660, MinWidth = 230, MinHeight = 220,
                    WindowStartupLocation = WindowStartupLocation.CenterOwner };
                summaryFloating = w; summaryDockButton.Content = "Dock";
                w.Content = summaryHost;
                w.Closed += (_, _) => { if (!movingPanel && !ownerClosing) { w.Content = null; summaryFloating = null; RemoveFromParent(summaryHost); summaryMenu.IsChecked = false; summaryDockButton.Content = "Undock"; UpdateDockSpace(); } };
                UpdateDockSpace(); w.Show();
            }
            leftDockButton.Click += (_, _) => { if (leftFloating != null) RedockLeft(); else FloatLeft(); };
            summaryDockButton.Click += (_, _) => { if (summaryFloating != null) RedockSummary(); else FloatSummary(); };
            componentsMenu.Click += (_, _) => { if (componentsMenu.IsChecked) RedockLeft(); else HideLeft(); };
            summaryMenu.Click += (_, _) => { if (summaryMenu.IsChecked) RedockSummary(); else HideSummary(); };
            // The category strip and Properties are independently floatable/hideable.
            Window? categoryWindow = null;
            Window? propertyWindow = null;
            bool movingExtraDock = false;
            void Rehome(FrameworkElement child, Panel host, int index)
            {
                if (child.Parent is Panel prior) prior.Children.Remove(child);
                else if (child.Parent is ContentControl cc) cc.Content = null;
                host.Children.Insert(Math.Min(index, host.Children.Count), child);
            }
            void HideCategory()
            {
                if (categoryWindow != null)
                {
                    movingExtraDock = true; categoryWindow.Content = null;
                    categoryWindow.Close(); categoryWindow = null; movingExtraDock = false;
                }
                if (categoryBar.Parent is Panel owner) owner.Children.Remove(categoryBar);
                categoriesMenu.IsChecked = false;
            }
            void HideProperties()
            {
                if (propertyWindow != null)
                {
                    movingExtraDock = true; propertyWindow.Content = null;
                    propertyWindow.Close(); propertyWindow = null; movingExtraDock = false;
                }
                if (propertiesPanel.Parent is Panel owner) owner.Children.Remove(propertiesPanel);
                propertiesMenu.IsChecked = false;
            }
            void DockCategory()
            {
                if (categoryWindow != null)
                {
                    movingExtraDock = true; categoryWindow.Content = null;
                    categoryWindow.Close(); categoryWindow = null; movingExtraDock = false;
                }
                Rehome(categoryBar, controls, 1); categoriesMenu.IsChecked = true;
            }
            void DockProperties()
            {
                if (propertyWindow != null)
                {
                    movingExtraDock = true; propertyWindow.Content = null;
                    propertyWindow.Close(); propertyWindow = null; movingExtraDock = false;
                }
                Rehome(propertiesPanel, controls, controls.Children.Count);
                propertiesMenu.IsChecked = true;
            }
            void FloatCategory()
            {
                Rehome(categoryBar, controls, 1);
                controls.Children.Remove(categoryBar);
                var w = new Window { Title = "Device Categories", Owner = this,
                    Width = 330, Height = 100, MinWidth = 310, MinHeight = 90,
                    SizeToContent = SizeToContent.Manual,
                    WindowStartupLocation = WindowStartupLocation.CenterOwner };
                categoryWindow = w; w.Content = categoryBar;
                categoriesMenu.IsChecked = true;
                w.Closed += (_, _) =>
                {
                    if (!movingExtraDock && !ownerClosing)
                    {
                        w.Content = null; categoryWindow = null;
                        categoriesMenu.IsChecked = false;
                    }
                };
                w.Show();
            }
            void FloatProperties()
            {
                if (propertiesPanel.Parent is Panel owner) owner.Children.Remove(propertiesPanel);
                var w = new Window { Title = "Properties", Owner = this,
                    Width = 310, Height = 450, MinHeight = 200,
                    WindowStartupLocation = WindowStartupLocation.CenterOwner };
                propertyWindow = w; w.Content = propertiesPanel;
                propertiesMenu.IsChecked = true;
                w.Closed += (_, _) =>
                {
                    if (!movingExtraDock && !ownerClosing)
                    {
                        w.Content = null; propertyWindow = null;
                        propertiesMenu.IsChecked = false;
                    }
                };
                w.Show();
            }
            categoriesMenu.Click += (_, _) =>
            {
                if (categoriesMenu.IsChecked) DockCategory(); else HideCategory();
            };
            propertiesMenu.Click += (_, _) =>
            {
                if (propertiesMenu.IsChecked) DockProperties(); else HideProperties();
            };
            // Toolbar/panel grips support starting an undock from the docked location.
            var categoryGrip = new Button { Content = "⋮⋮", ToolTip = "Float categories",
                Padding = new Thickness(2), Width = 25, Height = 32 };
            categoryGrip.Click += (_, _) => { if (categoryWindow == null) FloatCategory(); else DockCategory(); };
            categoryBar.Children.Insert(0, categoryGrip);
            var propertyGrip = new Button { Content = "⋮⋮  Float Properties",
                FontSize = 11, Padding = new Thickness(4, 2, 4, 2),
                Margin = new Thickness(0, 0, 0, 4) };
            propertyGrip.Click += (_, _) => { if (propertyWindow == null) FloatProperties(); else DockProperties(); };
            controls.Children.Insert(controls.Children.IndexOf(propertiesPanel), propertyGrip);
            // Restoring the workspace includes restoring hidden or floating docks.
            foreach (var item in viewMenu.Items.OfType<MenuItem>())
                if ((item.Header as string) == "Reset workspace layout")
                    item.Click += (_, _) => { RedockLeft(); RedockSummary(); DockCategory(); DockProperties(); };
            _devices.SelectionChanged += (_, _) =>
            {
                if (_syncingSelection) return;
                if (_devices.SelectedItem is TopologyDevice d) { _selectionShapeId = null; _selectionDeviceId = d.Id; _selectionLinkId = null; _links.SelectedItem = null; }
                RefreshProperties();
            };
            _links.SelectionChanged += (_, _) =>
            {
                if (_syncingSelection) return;
                if (_links.SelectedItem is LinkRow row) { _selectionShapeId = null; _selectionLinkId = row.Link.Id; _selectionDeviceId = null; _devices.SelectedItem = null; }
                RefreshProperties();
            };
            _devices.PreviewMouseLeftButtonDown += (_, _) =>
            {
                ClearClipboardAnnotationSelection();
                _selectedDevices.Clear();
            };
            _devices.MouseDoubleClick += (_, _) => EditDevice();
            _devices.ContextMenu = new ContextMenu();
            var devEdit = new MenuItem { Header = "Edit device" }; devEdit.Click += (_, _) => EditDevice();
            var devDelete = new MenuItem { Header = "Delete device" }; devDelete.Click += (_, _) => DeleteDevice();
            _devices.ContextMenu.Items.Add(devEdit);
            var copyDeviceItem=new MenuItem { Header="Copy selection (Ctrl+C)" };
            copyDeviceItem.Click+=(_,_)=>CopyTopologySelection();
            _devices.ContextMenu.Items.Add(copyDeviceItem);
            var pasteDeviceItem=new MenuItem { Header="Paste (Ctrl+V)" };
            pasteDeviceItem.Click+=(_,_)=>PasteTopologySelection();
            _devices.ContextMenu.Items.Add(pasteDeviceItem);
            var devConsole = new MenuItem { Header = "Open device console / desktop" };
            devConsole.Click += (_, _) =>
            {
                if (_devices.SelectedItem is TopologyDevice d && (TopologyRemoteAccess.Managed(d) || TopologyEndDevice.Supported(d)))
                    OpenDeviceConsole(d);
            };
            _devices.ContextMenu.Items.Add(devConsole);
            _devices.ContextMenu.Items.Add(devDelete);
            var bulkDevDelete = new MenuItem { Header = "Delete selected devices" };
            bulkDevDelete.Click += (_, _) => DeleteSelectedDevices();
            _devices.ContextMenu.Items.Add(bulkDevDelete);
            _links.ContextMenu = new ContextMenu();
            var linkEdit = new MenuItem { Header = "Edit connection" }; linkEdit.Click += (_, _) => EditLink();
            var linkDelete = new MenuItem { Header = "Delete connection" }; linkDelete.Click += (_, _) => DeleteLink();
            _links.ContextMenu.Items.Add(linkEdit); _links.ContextMenu.Items.Add(linkDelete);
            SetConnectionMode(false);
            PreviewKeyDown += (_, e) =>
            {
                if (e.Key == Key.Escape)
                {
                    if (_paletteDragTile is { } tile)
                    {
                        tile.ReleaseMouseCapture();
                        _toolStatus.Text = "Device placement canceled.";
                    }
                    else if (_drawingKind != null) SetDrawingTool(null);
                    else if (_connectMode) SetConnectionMode(false);
                    else { ClearClipboardAnnotationSelection(); _selectionShapeId = null; _selectedDevices.Clear(); _selectionDeviceId = _selectionLinkId = null; Refresh(); }
                    e.Handled = true; return;
                }
                if (Keyboard.Modifiers == ModifierKeys.Control)
                {
                    if (!(Keyboard.FocusedElement is TextBox) && !(Keyboard.FocusedElement is PasswordBox))
                    {
                        if (e.Key == Key.C) { CopyTopologySelection(); e.Handled=true; return; }
                        if (e.Key == Key.V) { PasteTopologySelection(); e.Handled=true; return; }
                    }
                    if (e.Key == Key.OemPlus || e.Key == Key.Add) { ChangeZoom(.25); e.Handled = true; return; }
                    if (e.Key == Key.OemMinus || e.Key == Key.Subtract) { ChangeZoom(-.25); e.Handled = true; return; }
                    if (e.Key == Key.D0 || e.Key == Key.NumPad0) { _topologyZoom = 1; ApplyNavigation(); e.Handled = true; return; }
                    if (e.Key == Key.D1 || e.Key == Key.NumPad1) { FitTopology(); e.Handled = true; return; }
                    if (e.Key == Key.Z) { UndoChange(); e.Handled = true; }
                    else if (e.Key == Key.Y) { RedoChange(); e.Handled = true; }
                    else if (e.Key == Key.A) { ClearClipboardAnnotationSelection(); _selectionShapeId = _selectionLinkId = null; _selectedDevices.Clear(); foreach (var d in _data.Devices) _selectedDevices.Add(d.Id); Refresh(); e.Handled = true; }
                    return;
                }
                if (e.Key == Key.Delete && Keyboard.Modifiers == ModifierKeys.None &&
                    !(Keyboard.FocusedElement is TextBox) && !(Keyboard.FocusedElement is PasswordBox))
                {
                    if (_selectedCables.Count + _clipboardLabels.Count + _clipboardShapes.Count > 0)
                        DeleteCanvasSelection();
                    else if (_selectionShapeId != null) DeleteDrawingShape();
                    else if (_selectionLinkId != null) DeleteLink();
                    else if (_selectedDevices.Count > 1) DeleteSelectedDevices();
                    else if (_selectionDeviceId != null) DeleteDevice();
                    else if (_selectedDevices.Count == 1) DeleteSelectedDevices();
                    e.Handled = true;
                }
            };
            Refresh();
        }
        private static void MakeButton(Panel parent, string label, Action action)
        {
            var button = new Button { Content = label, Padding = new Thickness(9, 5, 9, 5), Margin = new Thickness(0, 4, 7, 2) };
            button.Click += (_, _) => action(); parent.Children.Add(button);
        }
        private void Refresh()
        {
            TopologyCloudHost.Reconcile(_data);
            _configurationRefreshTimer.Stop();
            CurrentTopologyView?.CancelDrawingGesture();
            if (_itemsLocked) _drawingKind = null;
            UpdateDrawingPalette();
            _deleteVisualUpdater?.Invoke(_deleteMode);
            var selectedDevice = _selectionDeviceId;
            var selectedLink = _selectionLinkId;
            _devices.ItemsSource = null; _devices.ItemsSource = _data.Devices;
            _devices.SelectedItem = _data.Devices.FirstOrDefault(d => d.Id == selectedDevice);
            _links.ItemsSource = null;
            _links.ItemsSource = _data.Links.Select(l => new LinkRow(l, _data.Devices)).ToList();
            _links.SelectedItem = _links.Items.Cast<LinkRow>().FirstOrDefault(x => x.Link.Id == selectedLink);
            _preview.Content = new NetworkTopologyView(_data,
                (device, x0, y0, x1, y1) =>
                {
                    // Commit one undo unit for the completed drag.
                    var before = _data.Clone();
                    var prior = before.Devices.First(d => d.Id == device.Id);
                    prior.X = x0; prior.Y = y0;
                    if (_topologySnap) { device.X = NetworkTopologyView.Snap(device.X); device.Y = NetworkTopologyView.Snap(device.Y); }
                    Record(before, affectsSimulation: false);
                    RefreshProperties();
                    // Rebuild from authoritative device/label offsets after mouse capture releases.
                    Dispatcher.BeginInvoke(new Action(Refresh), System.Windows.Threading.DispatcherPriority.Background);
                },
                device => SelectDevice(device),
                link => SelectLink(link),
                device => { SelectDevice(device); EditDevice(); }, // CERTEXAM_PHASE3A_R15_CONSOLE_CONTEXT: properties action is distinct
                device => { if (_selectedDevices.Count > 1 && _selectedDevices.Contains(device.Id)) DeleteSelectedDevices();
                    else { SelectDevice(device); DeleteDevice(); } },
                link => { SelectLink(link); EditLink(); },
                link => { SelectLink(link); DeleteLink(); },
                device => ConnectionDeviceClicked(device),
                (kind, x, y) => DropNewDevice(kind, x, y),
                (kind, id, x0, y0, x1, y1) =>
                {
                    var before = _data.Clone();
                    if (kind == "device")
                    {
                        var d = before.Devices.FirstOrDefault(x => x.Id == id);
                        if (d != null) { d.NameOffsetX = x0; d.NameOffsetY = y0; }
                    }
                    else
                    {
                        var l = before.Links.FirstOrDefault(x => x.Id == id);
                        if (l != null)
                        {
                            if (kind == "caption") { l.LabelOffsetX = x0; l.LabelOffsetY = y0; }
                            else if (kind == "from") { l.FromOffsetX = x0; l.FromOffsetY = y0; }
                            else if (kind == "to") { l.ToOffsetX = x0; l.ToOffsetY = y0; }
                        }
                    }
                    Record(before, affectsSimulation: false); RefreshProperties();
                    // Recreate labels from their persisted offsets.
                    Dispatcher.BeginInvoke(new Action(Refresh), System.Windows.Threading.DispatcherPriority.Background);
                },
                _selectedDevices,
                ids => { _selectionShapeId = null; if (ids.Count == 1) _selectionDeviceId = ids.First();
                    else _selectionDeviceId = null; _selectionLinkId = null; RefreshProperties(); },
                before =>
                {
                    // Dragging already updated the nodes, attached cables, and canvas extent.
                    Record(before, affectsSimulation: false);
                    RefreshProperties();
                },
                _labelPreferences.ShowInterfaceLabels, _itemsLocked,
                consoleDevice: device => { SelectDevice(device); OpenDeviceConsole(device); },
                annotationsChanged: before => { Record(before); Refresh(); },
                textToolActive: _textToolActive,
                deleteObject: _deleteMode ? DeleteCanvasObject : null,
                drawingTool: _drawingKind != null && !_itemsLocked ? DrawingTemplate() : null,
                selectedShapeId: _selectionShapeId, selectedShape: SelectDrawingShape,
                clipboardLabels: _clipboardLabels, clipboardShapes: _clipboardShapes,
                copyCanvasLabel: label => CopyTopologySelection(label),
                selectedCables: _selectedCables, toggleSelection: ToggleCanvasSelection,
                objectNamesVisible: _labelPreferences.ObjectNamesVisible,
                cliHostnamesVisible: _labelPreferences.CliHostnamesVisible,
                interfaceLabelsOnHover: _labelPreferences.ShowInterfaceLabelsOnHover,
                linkIndicatorsVisible: _labelPreferences.ShowLinkIndicators,
                cableTypeLabelsVisible: _labelPreferences.ShowCableTypeLabels);
            var view = CurrentTopologyView;
            if (_clipboardLabels.Count > 0 || _clipboardShapes.Count > 0)
                Dispatcher.BeginInvoke(new Action(() => view?.UpdateAnnotationSelection()),
                    System.Windows.Threading.DispatcherPriority.Loaded);
            ApplyNavigation();
            SyncConnectionPreview();
            RefreshProperties(); RefreshSummary();
        }
        private void ResetInterfaceLabels()
        {
            if (_itemsLocked) { MessageBox.Show(this, "Unlock equipment before resetting labels."); return; }
            if (!_data.Links.Any(l => l.FromOffsetX != 0 || l.FromOffsetY != 0 || l.ToOffsetX != 0 || l.ToOffsetY != 0)) return;
            var before = _data.Clone();
            foreach (var link in _data.Links)
                link.FromOffsetX = link.FromOffsetY = link.ToOffsetX = link.ToOffsetY = 0;
            Record(before); Refresh();
        }
        private void SetConnectionMode(bool enabled)
        {
            if (enabled && _deleteMode) return;
            bool leavingDrawing = enabled && _drawingKind != null;
            if (enabled) { _drawingKind = null; UpdateDrawingPalette(); }
            _connectMode = enabled && !_itemsLocked; _connectFrom = null; _connectPort = null;
            _connectionVisualUpdater?.Invoke(_connectMode);
            _connectButton.Background = _connectMode ? Brushes.LightSkyBlue : Brushes.LightGray;
            _toolStatus.Text = _deleteMode ? "Delete mode: click an object to delete it. Click the X tool again to return to the pointer." :
                _connectMode ? "Connection mode: click first device. Esc cancels." :
                "Drag Router, Switch, or PC onto the canvas. Select Connect to wire devices.";
            SyncConnectionPreview();
            if (leavingDrawing) Refresh();
        }
        private void SyncConnectionPreview()
        {
            if (_connectFrom != null)
            {
                // Refresh/Undo can replace model instances or remove/occupy the source port.
                var source = _data.Devices.FirstOrDefault(d => d.Id == _connectFrom.Id);
                bool available = source != null && _connectPort != null &&
                    source.Interfaces.Contains(_connectPort, StringComparer.OrdinalIgnoreCase) &&
                    !_data.Links.Any(l =>
                        (l.FromId == source.Id && string.Equals(l.FromInterface, _connectPort, StringComparison.OrdinalIgnoreCase)) ||
                        (l.ToId == source.Id && string.Equals(l.ToInterface, _connectPort, StringComparison.OrdinalIgnoreCase)));
                _connectFrom = available ? source : null;
                if (!available)
                {
                    _connectPort = null;
                    _toolStatus.Text = "Connection source changed. Click first device again, or Esc to exit.";
                }
            }
            CurrentTopologyView?.SetConnectionPreview(_connectMode, _connectFrom);
        }
        private void SetDeleteMode(bool enabled)
        {
            _deleteMode = enabled && !_itemsLocked;
            if (_deleteMode)
            {
                _drawingKind = null; _selectionShapeId = null;
                _textToolActive = false;
                ClearClipboardAnnotationSelection();
                _selectedDevices.Clear();
                _selectionDeviceId = null; _selectionLinkId = null;
            }
            SetConnectionMode(false);
            Refresh();
        }
        private void DeleteCanvasObject(object target)
        {
            if (!_deleteMode || _itemsLocked) return;
            bool changesLinks = target is TopologyDevice or TopologyLink;
            if (!(target is TopologyDevice device && _data.Devices.Contains(device)) &&
                !(target is TopologyLink link && _data.Links.Contains(link)) &&
                !(target is TopologyCanvasLabel label && _data.CanvasLabels.Contains(label)) &&
                !(target is TopologyDrawingShape shape && _data.DrawingShapes.Contains(shape))) return;
            var before = _data.Clone();
            if (changesLinks) TopologyConsoleWindow.BeforeCableEdit(_data);
            switch (target)
            {
                case TopologyDevice d:
                    TopologyCloudHost.Disconnect(_data,d,"Device removed.");
            _data.Devices.Remove(d);
                    _data.Links.RemoveAll(l => l.FromId == d.Id || l.ToId == d.Id);
                    break;
                case TopologyLink l:
                    _data.Links.Remove(l);
                    break;
                case TopologyDrawingShape drawing:
                    _data.DrawingShapes.Remove(drawing); _selectionShapeId = null;
                    break;
                case TopologyCanvasLabel text:
                    _data.CanvasLabels.Remove(text);
                    break;
            }
            _selectedDevices.Clear();
            _selectionDeviceId = null; _selectionLinkId = null;
            Record(before); Refresh();
            if (changesLinks) TopologyConsoleWindow.AfterCableEdit(_data);
        }
        private void DropNewDevice(string kind, double x, double y)
        {
            if (_itemsLocked) return;
            string prefix = DeviceTemplateRegistry.Prefix(kind);
            int index = 1;
            while (_data.Devices.Any(d => d.Name.Equals(prefix + index, StringComparison.OrdinalIgnoreCase))) index++;
            var d = new TopologyDevice { Kind = kind is "NexusSwitch" or "Catalyst3650" ? "Layer3Switch" : kind == "Catalyst2960" ? "Switch" : TopologyConnectionRules.ModularRouter(kind) ? "Router" : kind,
                ComponentModel = kind == "NexusSwitch" ? "CiscoNexus" : kind == "Catalyst3650" ? "Cisco3650" : kind == "Catalyst2960" ? "Cisco2960" : TopologyConnectionRules.ModularRouter(kind) ? kind : "", Name = prefix + index,
                Cli = new TopologyCliState { Hostname = kind == "Router" ? "Router" :
                    (kind == "Switch" || kind == "Layer3Switch" || kind == "NexusSwitch" || kind is "Catalyst2960" or "Catalyst3650") ? "Switch" : prefix + index },
                X = Math.Clamp(x, 0, 1500), Y = Math.Clamp(y, 0, 1000), Interfaces = DefaultInterfaces(kind) };
            if(d.Kind=="Cloud"){d.Cli.Cloud.Mode="EthernetBridge";TopologyCloud.PreparePhysicalDhcp(d);}
            TopologyDevicePower.Off(d,_data);
            var before = _data.Clone(); _data.Devices.Add(d);
            _selectionDeviceId = d.Id; _selectionLinkId = null; Record(before); Refresh();
        }
        private string? PickAvailablePort(TopologyDevice d)
        {
            var ports = TopologyConnectionRules.AvailablePorts(_data, d).ToList();
            if (ports.Count == 0) { MessageBox.Show(this, $"No available interfaces on {d.Name}."); return null; }
            var dialog = new Window { Title = "Select interface — " + d.Name, Owner = this,
                Width = 390, Height = 190, WindowStartupLocation = WindowStartupLocation.CenterOwner };
            var panel = new StackPanel { Margin = new Thickness(16) }; dialog.Content = panel;
            panel.Children.Add(new TextBlock { Text = "Available interface on " + d.Name, Margin = new Thickness(0, 0, 0, 8) });
            var combo = new ComboBox { ItemsSource = ports, SelectedIndex = 0 }; panel.Children.Add(combo);
            var buttons = new StackPanel { Orientation = Orientation.Horizontal };
            panel.Children.Add(buttons);
            MakeButton(buttons, "Select interface", () => dialog.DialogResult = true);
            buttons.Children.Add(new Button { Content = "Cancel", IsCancel = true,
                Padding = new Thickness(9, 5, 9, 5), Margin = new Thickness(0, 4, 0, 2) });
            return dialog.ShowDialog() == true ? combo.SelectedItem as string : null;
        }
        private bool TrySelectSerialClockEnd(TopologyDevice from, string fromPort, TopologyDevice to, string toPort,
            out bool? dceAtFrom, Window? owner = null)
        {
            dceAtFrom = null;
            if (!TopologyConnectionRules.IsSerial(fromPort)) return true;
            var dialog = new Window { Title = "Serial cable clock source", Owner = owner ?? this, Width = 425,
                SizeToContent = SizeToContent.Height, WindowStartupLocation = WindowStartupLocation.CenterOwner };
            var form = new StackPanel { Margin = new Thickness(16) };
            dialog.Content = form;
            form.Children.Add(new TextBlock { Text = "Select the DCE end of the serial cable." });
            var choices = new ComboBox { ItemsSource = new[] { $"{from.Name} / {fromPort}", $"{to.Name} / {toPort}" },
                SelectedIndex = 0, Margin = new Thickness(0, 8, 0, 8) };
            form.Children.Add(choices);
            MakeButton(form, "Connect", () => dialog.DialogResult = true);
            form.Children.Add(new Button { Content = "Cancel", IsCancel = true, Margin = new Thickness(0, 4, 0, 0) });
            if (dialog.ShowDialog() != true) return false;
            dceAtFrom = choices.SelectedIndex == 0;
            return true;
        }

        private bool ConnectionDeviceClicked(TopologyDevice device)
        {
            if (!_connectMode) return false;
            if (_connectFrom?.Id == device.Id) { _toolStatus.Text = "Choose a different destination device."; return true; }
            var port = PickAvailablePort(device);
            if (port == null) return true;
            if (_connectFrom == null)
            {
                _connectFrom = device; _connectPort = port;
                _toolStatus.Text = $"From {device.Name} [{port}]: click second device. Esc cancels.";
                SyncConnectionPreview();
                return true;
            }
            if (TopologyConnectionRules.Validate(_data, _connectFrom.Id, _connectPort ?? "", device.Id, port) is string error)
            {
                MessageBox.Show(this, error);
                SyncConnectionPreview();
                return true;
            }
            if (!TrySelectSerialClockEnd(_connectFrom, _connectPort ?? "", device, port, out var dceAtFrom)) return true;
            var before = _data.Clone();
            TopologyConsoleWindow.BeforeCableEdit(_data);
            _data.Links.Add(new TopologyLink { FromId = _connectFrom.Id, ToId = device.Id,
                FromInterface = _connectPort ?? "", ToInterface = port, SerialDceAtFrom = dceAtFrom,
                Label = TopologyConnectionRules.IsSerial(port) ? "Serial" : "Ethernet" });
            _connectFrom = null; _connectPort = null;
            Record(before); Refresh();
            TopologyConsoleWindow.AfterCableEdit(_data);
            _toolStatus.Text = "Connection added. Click first device for next link, or Esc to exit.";
            return true;
        }
        private bool _syncingSelection;
        private void SyncSelectionLists(TopologyDevice? device, LinkRow? link)
        {
            _syncingSelection = true;
            try
            {
                _devices.SelectedItem = device;
                _links.SelectedItem = link;
            }
            finally { _syncingSelection = false; }
        }

        private void SelectDevice(TopologyDevice device)
        {
            ClearClipboardAnnotationSelection();
            _selectionShapeId = null; CurrentTopologyView?.ClearDrawingSelection();
            _selectionDeviceId = device.Id; _selectionLinkId = null;
            SyncSelectionLists(device, null);
            RefreshProperties();
        }
        private void SelectLink(TopologyLink link)
        {
            ClearClipboardAnnotationSelection();
            _selectedDevices.Clear();
            _selectionShapeId = null; CurrentTopologyView?.ClearDrawingSelection();
            _selectionLinkId = link.Id; _selectionDeviceId = null;
            SyncSelectionLists(null, _links.Items.Cast<LinkRow>().FirstOrDefault(x => x.Link.Id == link.Id));
            CurrentTopologyView?.UpdateCanvasSelection();
            RefreshProperties();
        }
        private const string TopologyFileFilter = "CertExam Studio Topology (*" + TopologyFile.Extension + ")|*" + TopologyFile.Extension;

        private void ExportTopology()
        {
            string identity = TopologyExportIdentity.Format(ExportExamNumber, ExportPracticeSetName, ExportQuestionNumber);
            string prefix = identity.Length > 0 ? identity + "-" : "";
            string timestamp = DateTime.Now.ToString("yyyyMMdd-HHmmss");
            var dialog = new SaveFileDialog
            {
                Filter = TopologyFileFilter, DefaultExt = TopologyFile.Extension,
                AddExtension = true, FileName = $"{prefix}CertExam-Topology-{timestamp}{TopologyFile.Extension}"
            };
            if (dialog.ShowDialog(this) != true) return;
            try
            {
                TopologyFile.Export(dialog.FileName, _data);
                _toolStatus.Text = $"Exported topology to {System.IO.Path.GetFileName(dialog.FileName)}.";
            }
            catch (Exception error) when (error is IOException or UnauthorizedAccessException or JsonException or ArgumentException or InvalidDataException)
            {
                MessageBox.Show(this, error.Message, "Topology Export Failed", MessageBoxButton.OK, MessageBoxImage.Error);
            }
        }

        private bool _importingTopology;

        private async void ImportTopology()
        {
            if (_itemsLocked)
            {
                _toolStatus.Text = "Unlock equipment before importing.";
                return;
            }

            if (_importingTopology) return;
            var dialog = new OpenFileDialog
            {
                Filter = TopologyFileFilter + "|Packet Tracer network (*.pkt;*.xml)|*.pkt;*.xml",
                CheckFileExists = true
            };
            if (dialog.ShowDialog(this) != true) return;
            string extension = System.IO.Path.GetExtension(dialog.FileName).ToLowerInvariant();
            NetworkTopologyData imported;
            PacketTracerImport.Result? preview = null;
            _importingTopology = true;
            try
            {
                if (extension == ".pkt")
                    preview = await System.Threading.Tasks.Task.Run(() => PacketTracerImport.ImportPkt(dialog.FileName));
                else if (extension == ".xml")
                    preview = await System.Threading.Tasks.Task.Run(() => PacketTracerImport.ImportXml(dialog.FileName));
                imported = preview?.Topology ?? TopologyFile.Import(dialog.FileName);
            }
            catch (Exception error) when (error is IOException or UnauthorizedAccessException or JsonException or
                InvalidDataException or System.Xml.XmlException or System.ComponentModel.Win32Exception)
            {
                MessageBox.Show(this, error.Message, "Topology Import Failed", MessageBoxButton.OK, MessageBoxImage.Error);
                return;
            }
            finally { _importingTopology = false; }

            if (!IsLoaded || _itemsLocked) return;
            bool replacing = _data.Devices.Count + _data.Links.Count + _data.CanvasLabels.Count +
                _data.DrawingShapes.Count + _data.GradingRules.Count > 0;
            if (preview != null)
            {
                if (!ConfirmPacketTracerImport(preview, replacing)) return;
            }
            else if (replacing && MessageBox.Show(this, "Replace the current topology with the imported topology?",
                "Import Topology", MessageBoxButton.YesNo, MessageBoxImage.Question, MessageBoxResult.No) != MessageBoxResult.Yes)
                return;

            if (!ConfirmStandaloneChanges()) return;
            TopologyEndDeviceWindow.CloseForTopology(_data);
            TopologyVoiceWindow.CloseForTopology(_data);
            var before = _data.Clone();
            Restore(imported, replacesTopology: true);
            SetStandalonePath(null);
            Record(before, replacesTopology: true);
            _toolStatus.Text = $"Imported {imported.Devices.Count} device(s) and {imported.Links.Count} cable(s). Start the devices to run the lab.";
        }

        private bool ConfirmPacketTracerImport(PacketTracerImport.Result import, bool replacing)
        {
            var preview = new Window
            {
                Owner = this, Title = "Preview Packet Tracer Import", Width = 640,
                Height = import.Warnings.Count > 0 ? 390 : 170,
                WindowStartupLocation = WindowStartupLocation.CenterOwner, ShowInTaskbar = false
            };
            var layout = new DockPanel { Margin = new Thickness(16) };
            var summary = new TextBlock
            {
                Text = $"Import {import.Topology.Devices.Count} devices and {import.Topology.Links.Count} cables?" +
                    (replacing ? " This replaces the current topology." : "") +
                    (import.Warnings.Count > 0 ? " Review the skipped items below." : ""),
                TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 0, 0, 12)
            };
            DockPanel.SetDock(summary, Dock.Top);
            layout.Children.Add(summary);
            var buttons = new StackPanel { Orientation = Orientation.Horizontal, HorizontalAlignment = HorizontalAlignment.Right };
            var exportReport = new Button { Content = "Export Report…", MinWidth = 110, Margin = new Thickness(0, 0, 8, 0) };
            exportReport.Click += (_, _) =>
            {
                var dialog = new SaveFileDialog
                {
                    Title = "Export Packet Tracer Import Report",
                    Filter = "Text files (*.txt)|*.txt",
                    DefaultExt = ".txt",
                    FileName = "packet-tracer-import-report.txt"
                };
                if (dialog.ShowDialog(preview) != true) return;
                try
                {
                    System.IO.File.WriteAllText(dialog.FileName, import.FormatReport());
                }
                catch (Exception ex) when (ex is System.IO.IOException or UnauthorizedAccessException)
                {
                    MessageBox.Show(preview, ex.Message, "Could not export report", MessageBoxButton.OK, MessageBoxImage.Error);
                }
            };
            buttons.Children.Add(exportReport);
            var apply = new Button { Content = "Import", MinWidth = 80, Margin = new Thickness(0, 0, 8, 0) };
            apply.Click += (_, _) => preview.DialogResult = true;
            buttons.Children.Add(apply);
            buttons.Children.Add(new Button { Content = "Cancel", MinWidth = 80, IsCancel = true, IsDefault = true });
            DockPanel.SetDock(buttons, Dock.Bottom);
            layout.Children.Add(buttons);
            if (import.Warnings.Count > 0)
                layout.Children.Add(new TextBox
                {
                    IsReadOnly = true, TextWrapping = TextWrapping.Wrap, VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
                    Text = string.Join(Environment.NewLine, import.Warnings), Margin = new Thickness(0, 0, 0, 12)
                });
            else layout.LastChildFill = false;
            preview.Content = layout;
            return preview.ShowDialog() == true;
        }

        private void Record(NetworkTopologyData before, bool replacesTopology = false, bool affectsSimulation = true)
        {
            if (affectsSimulation) TopologySimulationScheduler.InvalidateDesignerState(_data);
            _undoHistory.Push(new History(before, _data.Clone(), replacesTopology));
            SimulatorMemoryBounds.TrimStack(_undoHistory, SimulatorMemoryBounds.DesignerHistory); _redoHistory.Clear();
        }
        private void Restore(NetworkTopologyData source, bool replacesTopology = false)
        {
            TopologySimulationScheduler.InvalidateDesignerState(_data);
            var restored = source.Clone();
            var power = _data.Devices.ToDictionary(d => d.Id, d => (d.PoweredOn, d.Cli.IsBooting));
            if (replacesTopology)
            {
                TopologyConsoleWindow.CloseAllForTopology(_data);
                TopologyCloudHost.DisconnectAll(_data);
                foreach (var analyzer in _launchedAnalyzers.ToArray()) analyzer.Close();
                SimulatedSpanJournal.Clear(_data);
                SetConnectionMode(false);
                _selectionDeviceId = _selectionLinkId = _selectionShapeId = null;
                _selectedDevices.Clear();
                ClearClipboardAnnotationSelection();
                _data.GradingRules = restored.GradingRules;
            }
            _data.DrawingShapes = restored.DrawingShapes ?? new();
            _data.CanvasLabels = restored.CanvasLabels ?? new();
            _data.Devices = restored.Devices;
            foreach (var device in _data.Devices)
            {
                if (!replacesTopology && power.TryGetValue(device.Id, out var state))
                {
                    device.PoweredOn = state.PoweredOn;
                    device.Cli.IsBooting = state.IsBooting;
                }
                else TopologyDevicePower.Off(device, _data);
            }
            _data.Links = restored.Links;
            _selectedDevices.IntersectWith(_data.Devices.Select(d => d.Id));
            _clipboardLabels.IntersectWith(_data.CanvasLabels.Select(l => l.Id));
            _clipboardShapes.IntersectWith(_data.DrawingShapes.Select(s => s.Id));
            _selectedCables.IntersectWith(_data.Links.Select(l => l.Id));
            Refresh();
        }
        private void UndoChange()
        {
            if (_undoHistory.Count == 0) return;
            var step = _undoHistory.Pop(); _redoHistory.Push(step); Restore(step.Before, step.ReplacesTopology);
        }
        private void RedoChange()
        {
            if (_redoHistory.Count == 0) return;
            var step = _redoHistory.Pop(); _undoHistory.Push(step); Restore(step.After, step.ReplacesTopology);
        }
        // DEVICE_EXPANSION_V2660_20261021: central registry for additional PBQ devices.
        internal static class DeviceTemplateRegistry
        {
            private static readonly Dictionary<string, (string Prefix, string Group, string[] Ports)> Items = new()
            {
                ["IPPhone"] = ("PHONE", "EndDevices", new[] { "Ethernet0" }),
                ["CallManager"] = ("CM", "Infrastructure", new[] { "Ethernet0" }),
                ["WirelessAP"] = ("AP", "Network", new[] { "Ethernet0", "Radio0" }),
                ["SDWANAppliance"] = ("SDW", "Network", new[] { "WAN0", "WAN1", "Ethernet0", "Ethernet1" }),
                ["WirelessLANController"] = ("WLC", "Network", new[] { "Ethernet0", "Ethernet1", "Management0" }),
                ["NetworkAccessControl"] = ("NAC", "Security", new[] { "Ethernet0", "Management0" }),
                ["BastionHost"] = ("BST", "Security", new[] { "Ethernet0", "Management0" }),
                ["CertificateAuthority"] = ("CA", "Security", new[] { "Ethernet0", "Management0" }),
                ["SecretsVault"] = ("VLT", "Security", new[] { "Ethernet0", "Management0" }),
                ["UPS"] = ("UPS", "Infrastructure", new[] { "Management0" }),
                ["SANStorageArray"] = ("SAN", "Infrastructure", new[] { "Ethernet0", "Ethernet1", "Management0" }),
                ["SyslogCollector"] = ("LOG", "Infrastructure", new[] { "Ethernet0", "Management0" }),
                ["ThinClient"] = ("TC", "EndDevices", new[] { "Ethernet0" }),
                ["Cisco2811"] = ("R", "Network", new[] { "FastEthernet0/0", "FastEthernet0/1" }),
                ["Cisco2911"] = ("R", "Network", new[] { "GigabitEthernet0/0", "GigabitEthernet0/1", "GigabitEthernet0/2" }),
                ["Catalyst3650"] = ("SW", "Network", Enumerable.Range(1, 24).Select(i => "GigabitEthernet1/0/" + i)
                    .Concat(Enumerable.Range(1, 4).Select(i => "GigabitEthernet1/1/" + i)).ToArray()),
                ["Catalyst2960"] = ("SW", "Network", Enumerable.Range(1, 24).Select(i => "FastEthernet0/" + i)
                    .Concat(new[] { "GigabitEthernet0/1", "GigabitEthernet0/2" }).ToArray()),
                ["NexusSwitch"] = ("NXS", "Network", new[] { "Ethernet1/1", "Ethernet1/2", "Ethernet1/3", "Ethernet1/4", "Ethernet1/5", "Ethernet1/6", "Ethernet1/7", "Ethernet1/8" }),
                ["Layer3Switch"] = ("L3SW", "Network", new[] { "GigabitEthernet0/1", "GigabitEthernet0/2", "GigabitEthernet0/3", "GigabitEthernet0/4", "GigabitEthernet0/5", "GigabitEthernet0/6", "GigabitEthernet0/7", "GigabitEthernet0/8" }),
                ["InternetWAN"] = ("WAN", "Network", new[] { "WAN0", "Ethernet0" }),
                ["EthernetHub"] = ("HUB", "Network", new[] { "Ethernet1", "Ethernet2", "Ethernet3", "Ethernet4" }),
                ["Laptop"] = ("LAP", "EndDevices", new[] { "Ethernet0", "WiFi0" }),
                ["Printer"] = ("PRN", "EndDevices", new[] { "Ethernet0" }),
                ["MobileDevice"] = ("MOB", "EndDevices", new[] { "WiFi0" }),
                ["IoTDevice"] = ("IOT", "EndDevices", new[] { "WiFi0" }),
                ["IDSSensor"] = ("IDS", "Security", new[] { "Management0", "Monitor0" }),
                ["IPSSensor"] = ("IPS", "Security", new[] { "Ethernet0", "Ethernet1", "Management0" }),
                ["VPNGateway"] = ("VPN", "Security", new[] { "Ethernet0", "Ethernet1" }),
                ["WAFProxy"] = ("WAF", "Security", new[] { "Ethernet0", "Ethernet1" }),
                ["NetworkTap"] = ("TAP", "Security", new[] { "Ethernet0", "Ethernet1", "Monitor0" }),
                ["LoadBalancer"] = ("LB", "Infrastructure", new[] { "Ethernet0", "Ethernet1" }),
                ["DNSServer"] = ("DNS", "Infrastructure", new[] { "Ethernet0", "Ethernet1" }),
                ["DHCPServer"] = ("DHCP", "Infrastructure", new[] { "Ethernet0", "Ethernet1" }),
                ["WebServer"] = ("WEB", "Infrastructure", new[] { "Ethernet0", "Ethernet1" }),
                ["VirtualizationHost"] = ("HV", "Infrastructure", new[] { "Ethernet0", "Ethernet1", "Ethernet2", "Ethernet3" }),
                ["NASStorage"] = ("NAS", "Infrastructure", new[] { "Ethernet0", "Ethernet1" }),
                ["MailServer"] = ("MAIL", "Infrastructure", new[] { "Ethernet0", "Ethernet1" })
            };
            internal static bool IsExpanded(string kind) => Items.ContainsKey(kind);
            internal static string Prefix(string kind) => Items.TryGetValue(kind, out var entry) ? entry.Prefix : kind switch
            { "Router" => "R", "Switch" => "SW", "Workstation" => "PC", "Firewall" => "ASA",
              "Server" => "SRV", "Database" => "DB", "Monitoring" => "NMS", "Cloud" => "CLD", "Backup" => "BKP", _ => "DEV" };
            internal static string Category(string kind) => Items.TryGetValue(kind, out var entry) ? entry.Group : "Network";
            internal static List<string> Ports(string kind) => Items.TryGetValue(kind, out var entry)
                ? entry.Ports.ToList() : kind switch
                { "Router" => new() { "GigabitEthernet0/0", "GigabitEthernet0/1", "GigabitEthernet0/2" },
                  "Switch" => Enumerable.Range(1,8).Select(n => "GigabitEthernet0/" + n).ToList(),
                  "Firewall" => new() { "GigabitEthernet0/0", "GigabitEthernet0/1", "GigabitEthernet0/2" },
                  "Server" or "Database" or "Monitoring" or "Cloud" or "Backup" => new() { "Ethernet0", "Ethernet1" },
                  _ => new() { "Ethernet0" }
                };
        }

        private static List<string> DefaultInterfaces(string kind) => DeviceTemplateRegistry.Ports(kind);


        private static string AbbreviateInterface(string name)
        {
            if (string.IsNullOrWhiteSpace(name))
                return name;

            var prefixes = new (string Full, string Short)[]
            {
        ("TenGigabitEthernet", "Te"),
        ("GigabitEthernet", "G"),
        ("FastEthernet", "F"),
        ("Ethernet", "Eth"),
        ("Management", "Mgmt"),
        ("Loopback", "Lo")
            };

            foreach (var (full, shortName) in prefixes)
            {
                if (name.StartsWith(full, StringComparison.OrdinalIgnoreCase))
                    return shortName + name.Substring(full.Length);
            }

            return name;
        }



        private string _stpViewSignature="";
        private string StpViewSignature(TopologySpanningTree tree) => JsonSerializer.Serialize(
            _data.Devices.Where(TopologyVlans.Switch).SelectMany(d => d.Interfaces
                .Select(port => new { d.Id, Port = port, State = tree.PortStatus(d, port) }).Where(row => row.State.Length > 0)));
        private bool _showIpv6IpMap;
        private string _ipMapSignature="";
        private string IpMapSignature()=>JsonSerializer.Serialize(_data.Devices.OrderBy(d=>d.Id).Select(d=>new{
            d.Id,d.Name,d.UseDisplayName,Hostname=d.DisplayHostname,
            Ports=d.Interfaces.Concat(d.Cli.Running.Keys).Distinct(StringComparer.OrdinalIgnoreCase).OrderBy(p=>p).Select(p=>new{
                Port=p,Address=d.Cli.Running.GetValueOrDefault(p)?.Address,Mask=d.Cli.Running.GetValueOrDefault(p)?.Mask,
                Ipv6Address=_showIpv6IpMap ? TopologyIpv6StaticForwarding.IpMapAddress(_data,d,p) : null,
                Admin=d.Cli.Running.GetValueOrDefault(p)?.AdminUp,
                Up=TopologyLinkRuntime.IsIpMapPortOperational(_data,d,p)
            })
        }));
        private readonly Dictionary<(string Device, string Port), TextBlock> _ipMapRows = new();
        private string _ipMapLayout = "";
        private void RefreshIpMap()
        {
            var tree = TopologySpanningTree.Compute(_data);
            _stpViewSignature = StpViewSignature(tree);
            _ipMapSignature = IpMapSignature();
            var groups = _data.Devices.OrderBy(d => d.Name, StringComparer.OrdinalIgnoreCase)
                .Select(device => (Device: device, Ports: device.Interfaces.Concat(device.Cli.Running.Keys)
                    .Distinct(StringComparer.OrdinalIgnoreCase).OrderBy(port => port, StringComparer.OrdinalIgnoreCase).ToArray())).ToArray();
            string layout = JsonSerializer.Serialize(groups.Select(group => new
            {
                group.Device.Id, group.Device.DisplayLabel, group.Ports
            }));
            if (_ipMapLayout != layout)
            {
                _ipMapLayout = layout;
                _ipMapRows.Clear();
                RebuildIpMap(groups);
            }
            foreach (var (device, ports) in groups)
            {
                foreach (string port in ports)
                {
                    TopologyCliInterface? cfg=null;
                    if(device.Cli?.Running!=null)device.Cli.Running.TryGetValue(port,out cfg);
                    string address = _showIpv6IpMap ? TopologyIpv6StaticForwarding.IpMapAddress(_data,device,port) : cfg?.Address ?? "unassigned";
                    if (string.IsNullOrWhiteSpace(address)) address = "unassigned";
                    string mask = _showIpv6IpMap ? "" : cfg?.Mask ?? "";
                    bool enabled=cfg?.AdminUp??false;
                    bool operational=TopologyLinkRuntime.IsIpMapPortOperational(_data,device,port);
                    bool unassigned=string.Equals(address,"unassigned",StringComparison.OrdinalIgnoreCase);
                    string state=!enabled?"shutdown":operational?"up":"down";
                    var color=!enabled || unassigned?Brushes.Gray:operational?Brushes.DarkGreen:Brushes.Firebrick;
                    string stpStatus = tree.PortStatus(device, port);
                    bool discards = stpStatus.Length > 0;
                    string text = (discards ? "▲ " : "") + $"{AbbreviateInterface(port)}  —  {address}" +
                        (unassigned || mask.Length == 0 ? "" : " " + mask) + $" ({state})" +
                        (discards ? $" · {stpStatus}" : "");
                    var row = _ipMapRows[(device.Id, port)];
                    if (row.Text != text) row.Text = text;
                    row.Foreground = discards ? Brushes.DarkOrange : color;
                }
            }
        }

        private void RebuildIpMap((TopologyDevice Device, string[] Ports)[] groups)
        {
            var expanded=_ipMap.Children.OfType<Expander>().Where(e=>e.Tag is string).ToDictionary(e=>(string)e.Tag,e=>e.IsExpanded);
            _ipMap.Children.Clear();
            var legend = new WrapPanel { Margin=new Thickness(0,0,0,8) };
            foreach(var item in new[] { ("● Up", Brushes.DarkGreen), ("● Down", Brushes.Firebrick), ("● Shutdown / unassigned", Brushes.Gray), ("▲ STP non-forwarding", Brushes.DarkOrange) })
                legend.Children.Add(new TextBlock { Text=item.Item1, Foreground=item.Item2,
                    FontSize=10, Margin=new Thickness(0,0,9,0) });
            _ipMap.Children.Add(legend);
            foreach (var (device, ports) in groups)
            {
                var body = new StackPanel { Margin = new Thickness(5, 0, 0, 6) };
                var expander = new Expander
                {
                    Header = device.DisplayLabel, Tag = device.Id,
                    IsExpanded = expanded.GetValueOrDefault(device.Id, true), Content = body
                };
                _ipMap.Children.Add(expander);
                foreach (string port in ports)
                {
                    var row = new TextBlock { TextWrapping = TextWrapping.Wrap, FontSize = 11 };
                    _ipMapRows.Add((device.Id, port), row);
                    body.Children.Add(row);
                }
            }
        }
        private void RefreshSummary()
        {
            RefreshIpMap();

            _summary.Children.Clear();
            _summary.Children.Add(new TextBlock { Text = "Topology Summary", FontSize = 17,
                FontWeight = FontWeights.SemiBold, Margin = new Thickness(0, 0, 0, 8) });
            _summary.Children.Add(new TextBlock { Text = $"{_data.Devices.Count} devices · {_data.Links.Count} connections",
                Foreground = Brushes.DimGray, Margin = new Thickness(0, 0, 0, 9) });
            foreach (var d in _data.Devices.OrderBy(d => d.Name, StringComparer.OrdinalIgnoreCase))
            {
                var entries = new StackPanel { Margin = new Thickness(16, 0, 0, 5) };
                var expander = new Expander
                {
                    IsExpanded = !_collapsedSummaryDevices.Contains(d.Id),
                    Margin = new Thickness(0, 1, 0, 3), Content = entries
                };
                expander.Expanded += (_, _) => _collapsedSummaryDevices.Remove(d.Id);
                expander.Collapsed += (_, _) => _collapsedSummaryDevices.Add(d.Id);
                var deviceButton = new Button
                {
                    Content = d.DisplayLabel + "  (" + d.Kind + ")",
                    HorizontalContentAlignment = HorizontalAlignment.Left,
                    Padding = new Thickness(5, 3, 5, 3),
                    Background = _selectedDevices.Contains(d.Id) || _selectionDeviceId == d.Id
                        ? Brushes.LightBlue : Brushes.WhiteSmoke,
                    ToolTip = "Select " + d.DisplayLabel + " on canvas"
                };
                deviceButton.Click += (_, _) =>
                {
                    _selectedDevices.Clear(); _selectedDevices.Add(d.Id);
                    SelectDevice(d);
                    CurrentTopologyView?.UpdateCanvasSelection();
                };
                deviceButton.Tag = d.Id;
                expander.Header = deviceButton;
                _summary.Children.Add(expander);
                var links = _data.Links.Where(l => l.FromId == d.Id || l.ToId == d.Id).ToList();
                foreach (var port in d.Interfaces ?? new List<string>())
                {
                    var link = links.FirstOrDefault(l => l.FromId == d.Id ?
                        string.Equals(l.FromInterface, port, StringComparison.OrdinalIgnoreCase) :
                        string.Equals(l.ToInterface, port, StringComparison.OrdinalIgnoreCase));
                    if (link == null)
                    {
                        var availableRow = new StackPanel { Orientation = Orientation.Horizontal };
                        availableRow.Children.Add(new TextBlock { Text = "●", Foreground = Brushes.Gray,
                            FontSize = 11, Margin = new Thickness(2, 0, 5, 0), ToolTip = "Not connected" });
                        availableRow.Children.Add(new TextBlock { Text = AbbreviateInterface(port) + "  (available)",
                            FontSize = 11, Foreground = Brushes.Gray, Margin = new Thickness(2, 0, 0, 2) });
                        entries.Children.Add(availableRow);
                        continue;
                    }
                    var from = link.FromId == d.Id;
                    var other = _data.Devices.FirstOrDefault(x => x.Id == (from ? link.ToId : link.FromId));
                    var otherPort = from ? link.ToInterface : link.FromInterface;
                    var caption = new Button
                    {
                        Content = AbbreviateInterface(port) + " → " +
          (other?.DisplayHostname ?? "?") + " / " +
          AbbreviateInterface(otherPort),
                        HorizontalContentAlignment = HorizontalAlignment.Left,
                        Padding = new Thickness(2), FontSize = 11,
                        Background = Brushes.Transparent, BorderThickness = new Thickness(0),
                        ToolTip = "Select connection: " + link.Label
                    };
                    caption.Click += (_, _) => SelectLink(link);
                    // Use the same shared operational-state calculation as the topology canvas.
                    bool active = other != null && TopologyLinkRuntime.IsOperational(_data, d, port);
                    var statusRow = new StackPanel { Orientation = Orientation.Horizontal };
                    statusRow.Children.Add(new TextBlock { Text = "●", FontSize = 11,
                        Foreground = active ? Brushes.ForestGreen : Brushes.Firebrick,
                        Margin = new Thickness(2, 0, 5, 0), VerticalAlignment = VerticalAlignment.Center,
                        ToolTip = active ? "Link operational" : "Link down" });
                    statusRow.Children.Add(caption);
                    entries.Children.Add(statusRow);
                }
            }
        }
        private TopologyConsoleWindow? OpenDeviceConsole(TopologyDevice device)
        {
            if (TopologyVoice.Supported(device)) { TopologyVoiceWindow.Open(_data, device, RequestConfigurationRefresh, this); return null; }
            if(TopologyCloud.Supported(device)){TopologyCloudWindow.Open(_data,device,RequestConfigurationRefresh,this);return null;}
            if (TopologyEndDevice.Supported(device) || TopologyWireless.AccessPoint(device) || TopologyWirelessController.Supported(device))
            { TopologyEndDeviceWindow.Open(_data, device, RequestConfigurationRefresh,
                TopologyExportIdentity.Format(ExportExamNumber,ExportPracticeSetName,ExportQuestionNumber)); return null; }
            if (device.Kind != "Router" && device.Kind != "Switch" && device.Kind != "Layer3Switch" && device.Kind != "Firewall") return null;
            var existing = TopologyConsoleWindow.FindOpen(_data,device.Id,directOnly:true);
            if (existing != null) { existing.Activate(); return existing; }
            // Modeless consoles; none are owned by the topology designer.
            var window = new TopologyConsoleWindow(device, _data, () =>
            {
                RequestConfigurationRefresh();
            });
            window.Show();
            return window;
        }

        // R74 monitor picker: Win32 enumeration avoids a new Windows Forms project dependency.
        [System.Runtime.InteropServices.StructLayout(System.Runtime.InteropServices.LayoutKind.Sequential)]
        private struct NativeRect { public int Left,Top,Right,Bottom; }
        [System.Runtime.InteropServices.StructLayout(System.Runtime.InteropServices.LayoutKind.Sequential)]
        private struct NativeMonitorInfo
        {
            public int Size;
            public NativeRect Monitor,Work;
            public int Flags;
        }
        private delegate bool MonitorCallback(IntPtr monitor,IntPtr dc,ref NativeRect bounds,IntPtr data);
        [System.Runtime.InteropServices.DllImport("user32.dll")]
        private static extern bool EnumDisplayMonitors(IntPtr dc,IntPtr clip,MonitorCallback callback,IntPtr data);
        [System.Runtime.InteropServices.DllImport("user32.dll",CharSet=System.Runtime.InteropServices.CharSet.Auto)]
        private static extern bool GetMonitorInfo(IntPtr monitor,ref NativeMonitorInfo info);
        private sealed class ConsoleMonitorChoice
        {
            public int WorkLeft,WorkTop,WorkRight,WorkBottom;
            public bool Primary;
            public string Label="";
            public override string ToString()=>Label;
        }
        private ConsoleMonitorChoice? ChooseConsoleMonitor(string title="Open All Consoles",
            string actionLabel="Open consoles")
        {
            var choices=new List<ConsoleMonitorChoice>();
            MonitorCallback callback=(IntPtr handle,IntPtr dc,ref NativeRect bounds,IntPtr data)=>
            {
                var info=new NativeMonitorInfo { Size=System.Runtime.InteropServices.Marshal.SizeOf<NativeMonitorInfo>() };
                if(GetMonitorInfo(handle,ref info))choices.Add(new ConsoleMonitorChoice {
                    WorkLeft=info.Work.Left, WorkTop=info.Work.Top,
                    WorkRight=info.Work.Right, WorkBottom=info.Work.Bottom,
                    Primary=(info.Flags&1)!=0 });
                return true;
            };
            EnumDisplayMonitors(IntPtr.Zero,IntPtr.Zero,callback,IntPtr.Zero);
            choices=choices.OrderBy(m=>m.WorkLeft).ThenBy(m=>m.WorkTop).ToList();
            if(choices.Count==0) {MessageBox.Show("No display detected.");return null;}
            for(int i=0;i<choices.Count;i++)
                choices[i].Label=$"Display {i+1} - {(i==0?"Left":i==choices.Count-1?"Right":"Middle")}"+
                    (choices[i].Primary?" (Primary)":" (Secondary)");
            var dialog=new Window {Title=title+" - Choose Monitor",Width=450,Height=195,
                ResizeMode=ResizeMode.NoResize,WindowStartupLocation=WindowStartupLocation.CenterOwner,
                ShowInTaskbar=false};
            dialog.Owner=this;
            var panel=new StackPanel {Margin=new Thickness(16)};dialog.Content=panel;
            panel.Children.Add(new TextBlock {Text="Select the target monitor:"});
            var selector=new ComboBox {ItemsSource=choices,Margin=new Thickness(0,10,0,12),
                SelectedItem=choices.FirstOrDefault(x=>!x.Primary)??choices[0]};
            panel.Children.Add(selector);
            var actions=new StackPanel {Orientation=Orientation.Horizontal,HorizontalAlignment=HorizontalAlignment.Right};
            var cancel=new Button {Content="Cancel",MinWidth=80,IsCancel=true,Margin=new Thickness(4)};
            var open=new Button {Content=actionLabel,MinWidth=120,IsDefault=true,Margin=new Thickness(4)};
            cancel.Click+=(_,_)=>dialog.DialogResult=false;
            open.Click+=(_,_)=>dialog.DialogResult=true;
            actions.Children.Add(cancel);actions.Children.Add(open);panel.Children.Add(actions);
            return dialog.ShowDialog()==true?selector.SelectedItem as ConsoleMonitorChoice:null;
        }

        private void OpenAllConsoles()
        {
            var devices=_data.Devices.Where(d=>d.Kind=="Router" || d.Kind=="Switch" ||
                (d.Kind=="Layer3Switch" || d.Kind=="Firewall")).OrderBy(d=>d.Name,StringComparer.OrdinalIgnoreCase).ToList();
            if(devices.Count==0) { MessageBox.Show("No CLI-capable devices in this topology."); return; }
            // R74: select the target display before opening or relocating windows.
            var monitor=ChooseConsoleMonitor();
            if(monitor==null)return; // Cancel must not open or move any windows.
            var windows=devices.Select(OpenDeviceConsole).Where(w=>w!=null).ToList();
            // Win32 reports physical pixels; WPF windows use device-independent units.
            var transform=System.Windows.PresentationSource.FromVisual(this)?.CompositionTarget?.TransformFromDevice
                ?? System.Windows.Media.Matrix.Identity;
            var topLeft=transform.Transform(new Point(monitor.WorkLeft,monitor.WorkTop));
            var bottomRight=transform.Transform(new Point(monitor.WorkRight,monitor.WorkBottom));
            var area=new Rect(topLeft,bottomRight);
            int columns=windows.Count<=1?1:windows.Count<=4?2:3;
            int rows=(windows.Count+columns-1)/columns;
            double cellWidth=area.Width/columns,cellHeight=area.Height/rows;
            // Honor console minimum dimensions. Fewer rows/columns fit on small displays;
            // if the display is too small, windows may overlap rather than go off-screen.
            if(cellWidth<420 || cellHeight<240)
            {
                columns=Math.Max(1,Math.Min(columns,(int)Math.Floor(area.Width/420)));
                rows=(windows.Count+columns-1)/columns;
                cellWidth=area.Width/columns;cellHeight=area.Height/rows;
            }
            for(int i=0;i<windows.Count;i++)
            {
                var w=windows[i]!;
                if(w.WindowState!=WindowState.Normal)w.WindowState=WindowState.Normal;
                w.WindowStartupLocation=WindowStartupLocation.Manual;
                w.Width=Math.Max(420,Math.Min(850,cellWidth));
                w.Height=Math.Max(240,Math.Min(510,cellHeight));
                w.Left=area.Left+(i%columns)*cellWidth;
                w.Top=area.Top+(i/columns)*cellHeight;
            }
        }
        private void RefreshProperties()
        {
            foreach (var expander in _summary.Children.OfType<Expander>())
                if (expander.Header is Button { Tag: string id } button)
                    button.Background = _selectedDevices.Contains(id) || _selectionDeviceId == id
                        ? Brushes.LightBlue : Brushes.WhiteSmoke;

            _properties.Children.Clear();
            if (ShowDrawingProperties()) return;
            _properties.Children.Add(new TextBlock { Text = "Properties", FontSize = 17, FontWeight = FontWeights.SemiBold,
                Margin = new Thickness(0, 0, 0, 12) });
            void Info(string title, string value)
            {
                _properties.Children.Add(new TextBlock { Text = title, Foreground = Brushes.Gray, Margin = new Thickness(0, 7, 0, 1) });
                _properties.Children.Add(new TextBlock { Text = value, TextWrapping = TextWrapping.Wrap });
            }
            var device = _data.Devices.FirstOrDefault(d => d.Id == _selectionDeviceId);
            var link = _data.Links.FirstOrDefault(l => l.Id == _selectionLinkId);
            if (device != null)
            {
                Info("Device Name", device.Name);
                Info("CLI Hostname", device.DisplayHostname);
                Info("Type", device.Kind);
                if(TopologyDevicePower.Supported(device)) { Info("Power",device.PoweredOn?(device.Cli.IsBooting?"Booting":"On"):"Off"); MakeButton(_properties,"Physical device and power",()=>OpenDeviceConsole(device)?.ShowPhysicalDevice()); }
                Info("Hardware serial", device.SerialNumber);
                Info("Base MAC", device.BaseMacAddress);
                foreach(var port in device.Interfaces ?? new List<string>())
                    Info(port + " MAC", device.MacAddressFor(port));
                Info("Coordinates", $"X={device.X:0}, Y={device.Y:0}");
                Info("Interfaces", string.Join(", ", device.Interfaces ?? new()));
                Info("Connections", _data.Links.Count(l => l.FromId == device.Id || l.ToId == device.Id).ToString());
                MakeButton(_properties, "Edit properties", EditDevice);
                if (TopologyRemoteAccess.Managed(device) || device.Kind=="Firewall" || device.Kind=="Cloud" || TopologyEndDevice.Supported(device) || TopologyWireless.AccessPoint(device) || TopologyWirelessController.Supported(device))
                    MakeButton(_properties, device.Kind=="Cloud" ? "Configure Cloud" : device.Kind=="Printer" ? "Configure Printer" : TopologyWireless.AccessPoint(device) ? "Configure Wireless AP" : TopologyWirelessController.Supported(device) ? "Configure Wireless Controller" : TopologyEndDevice.Supported(device) ? "Open device desktop" : "Open CLI console", () => OpenDeviceConsole(device));
                MakeButton(_properties, "Delete device", DeleteDevice);
            }
            else if (link != null)
            {
                Info("From", (_data.Devices.FirstOrDefault(d => d.Id == link.FromId)?.Name ?? "?") + " / " + link.FromInterface);
                Info("To", (_data.Devices.FirstOrDefault(d => d.Id == link.ToId)?.Name ?? "?") + " / " + link.ToInterface);
                Info("Label", link.Label);
                MakeButton(_properties, "Edit connection", EditLink);
                MakeButton(_properties, "Delete connection", DeleteLink);
            }
            else Info("Selection", "Select a device or connection.");
        }
        private sealed class LinkRow
        {
            public TopologyLink Link { get; }
            private readonly string _caption;
            public LinkRow(TopologyLink l, List<TopologyDevice> devices)
            {
                Link = l;
                _caption = $"{devices.FirstOrDefault(x => x.Id == l.FromId)?.Name ?? "?"} [{l.FromInterface}] ↔ {devices.FirstOrDefault(x => x.Id == l.ToId)?.Name ?? "?"} [{l.ToInterface}] ({l.Label})";
            }
            public override string ToString() => _caption;
        }
        private bool DeviceDialog(TopologyDevice device, bool editing)
        {
            var dialog = new Window { Title = editing ? "Edit device" : "Add device", Owner = this, Width = 430, Height = 485, WindowStartupLocation = WindowStartupLocation.CenterOwner, ResizeMode = ResizeMode.NoResize };
            var form = new StackPanel { Margin = new Thickness(16) }; dialog.Content = form;
            TextBox Field(string label, string value) { form.Children.Add(new TextBlock { Text = label }); var t = new TextBox { Text = value, Margin = new Thickness(0, 3, 0, 8) }; form.Children.Add(t); return t; }
            var name = Field("Display Name", device.Name);
            form.Children.Add(new TextBlock { Text = "Device type" });
            var kind = new ComboBox { ItemsSource = new[] { "Router", "Cisco2811", "Cisco2911", "Switch", "Workstation", "IPPhone", "CallManager", "Firewall", "Server", "Database", "Monitoring", "Cloud", "Backup", "WirelessAP", "Layer3Switch", "NexusSwitch", "Catalyst2960", "Catalyst3650", "InternetWAN", "EthernetHub", "Laptop", "Printer", "MobileDevice", "IoTDevice", "IDSSensor", "IPSSensor", "VPNGateway", "WAFProxy", "NetworkTap", "LoadBalancer", "DNSServer", "DHCPServer", "WebServer", "VirtualizationHost", "NASStorage", "MailServer", "SDWANAppliance", "WirelessLANController", "NetworkAccessControl", "BastionHost", "CertificateAuthority", "SecretsVault", "UPS", "SANStorageArray", "SyslogCollector", "ThinClient" }, SelectedItem = device.ComponentKind }; form.Children.Add(kind);
            form.Children.Add(new TextBlock { Text = "Interfaces (one per line)", Margin = new Thickness(0, 8, 0, 0) });
            var interfaces = new TextBox { Text = string.Join(Environment.NewLine, device.Interfaces ?? new()),
                AcceptsReturn = true, Height = 60, VerticalScrollBarVisibility = ScrollBarVisibility.Auto };
            form.Children.Add(interfaces);
            bool modular = TopologyConnectionRules.ModularRouter(device.ComponentModel);
            kind.IsEnabled = !editing || !modular;
            interfaces.IsReadOnly = modular;
            if (!editing)
            {
                kind.SelectionChanged += (_, _) => interfaces.IsReadOnly = TopologyConnectionRules.ModularRouter(kind.SelectedItem?.ToString() ?? "");
            }
            if (!editing)
                kind.SelectionChanged += (_, _) => interfaces.Text = string.Join(Environment.NewLine,
                    DefaultInterfaces(kind.SelectedItem?.ToString() ?? "Router"));
            var coords = new WrapPanel { Margin = new Thickness(0, 12, 0, 4) }; form.Children.Add(coords);
            coords.Children.Add(new TextBlock { Text = "X  ", VerticalAlignment = VerticalAlignment.Center });
            var x = new TextBox { Width = 55, Text = device.X.ToString(System.Globalization.CultureInfo.InvariantCulture) }; coords.Children.Add(x);
            coords.Children.Add(new TextBlock { Text = "     Y  ", VerticalAlignment = VerticalAlignment.Center });
            var y = new TextBox { Width = 55, Text = device.Y.ToString(System.Globalization.CultureInfo.InvariantCulture) }; coords.Children.Add(y);
            MakeButton(form, "OK", () =>
            {
                if (string.IsNullOrWhiteSpace(name.Text) || _data.Devices.Any(d => d.Id != device.Id && d.Name.Equals(name.Text.Trim(), StringComparison.OrdinalIgnoreCase)))
                { MessageBox.Show(dialog, "Enter a unique device name."); return; }
                if (!double.TryParse(x.Text, System.Globalization.NumberStyles.Float, System.Globalization.CultureInfo.InvariantCulture, out var px) ||
                    !double.TryParse(y.Text, System.Globalization.NumberStyles.Float, System.Globalization.CultureInfo.InvariantCulture, out var py) ||
                    !double.IsFinite(px) || !double.IsFinite(py) || px < 0 || px > 1500 || py < 0 || py > 1000)
                { MessageBox.Show(dialog, "X and Y must be numbers within the diagram bounds (0–1500 and 0–1000)."); return; }
                var ports = interfaces.Text.Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries)
                    .Select(v => v.Trim()).Where(v => v.Length > 0).ToList();
                if (ports.Count == 0 || ports.Count != ports.Distinct(StringComparer.OrdinalIgnoreCase).Count())
                { MessageBox.Show(dialog, "Specify at least one unique interface name."); return; }
                device.Name = name.Text.Trim(); device.UseDisplayName = true; string selectedKind = kind.SelectedItem?.ToString() ?? "Router";
                if (TopologyConnectionRules.ModularRouter(selectedKind) && !modular) ports = DefaultInterfaces(selectedKind);
                device.ComponentModel = selectedKind == "NexusSwitch" ? "CiscoNexus" : selectedKind == "Catalyst3650" ? "Cisco3650" : selectedKind == "Catalyst2960" ? "Cisco2960" : TopologyConnectionRules.ModularRouter(selectedKind) ? selectedKind : "";
                device.Kind = selectedKind is "NexusSwitch" or "Catalyst3650" ? "Layer3Switch" : selectedKind == "Catalyst2960" ? "Switch" : TopologyConnectionRules.ModularRouter(selectedKind) ? "Router" : selectedKind; device.X = px; device.Y = py;
                device.Interfaces = ports;
                dialog.DialogResult = true;
            });
            return dialog.ShowDialog() == true;
        }
        private void ToggleCanvasSelection(object target)
        {
            if (_selectionDeviceId != null) _selectedDevices.Add(_selectionDeviceId);
            if (_selectionLinkId != null) _selectedCables.Add(_selectionLinkId);
            if (_selectionShapeId != null) _clipboardShapes.Add(_selectionShapeId);

            void Toggle(HashSet<string> selection, string id)
            {
                if (!selection.Add(id)) selection.Remove(id);
            }

            switch (target)
            {
                case TopologyDevice device: Toggle(_selectedDevices, device.Id); break;
                case TopologyLink link: Toggle(_selectedCables, link.Id); break;
                case TopologyCanvasLabel label: Toggle(_clipboardLabels, label.Id); break;
                case TopologyDrawingShape shape: Toggle(_clipboardShapes, shape.Id); break;
            }

            _selectionDeviceId = _selectionLinkId = _selectionShapeId = null;
            _devices.SelectedItem = _links.SelectedItem = null;
            CurrentTopologyView?.UpdateCanvasSelection();
            RefreshProperties();
            int count = _selectedDevices.Count + _selectedCables.Count + _clipboardLabels.Count + _clipboardShapes.Count;
            _toolStatus.Text = count == 0 ? "Selection cleared." : $"Selected {count} object(s). Ctrl-click to toggle.";
        }

        private void DeleteCanvasSelection()
        {
            if (_itemsLocked) return;
            var devices = _data.Devices.Where(device => _selectedDevices.Contains(device.Id)).ToArray();
            var cables = _data.Links.Where(link => _selectedCables.Contains(link.Id) ||
                _selectedDevices.Contains(link.FromId) || _selectedDevices.Contains(link.ToId)).ToHashSet();
            if (MessageBox.Show(this, "Delete the selected objects and any cables attached to selected devices?",
                "Confirm deletion", MessageBoxButton.YesNo) != MessageBoxResult.Yes) return;

            var before = _data.Clone();
            bool changesLinks = devices.Length > 0 || cables.Count > 0;
            if (changesLinks) TopologyConsoleWindow.BeforeCableEdit(_data);
            foreach (var device in devices) TopologyCloudHost.Disconnect(_data, device, "Device removed.");
            _data.Devices.RemoveAll(device => _selectedDevices.Contains(device.Id));
            _data.Links.RemoveAll(cables.Contains);
            _data.CanvasLabels.RemoveAll(label => _clipboardLabels.Contains(label.Id));
            _data.DrawingShapes.RemoveAll(shape => _clipboardShapes.Contains(shape.Id));
            _selectedDevices.Clear();
            _selectionDeviceId = _selectionLinkId = _selectionShapeId = null;
            ClearClipboardAnnotationSelection();
            Record(before); Refresh();
            if (changesLinks) TopologyConsoleWindow.AfterCableEdit(_data);
        }

        private void ClearClipboardAnnotationSelection()
        {
            _clipboardLabels.Clear();
            _clipboardShapes.Clear();
            _selectedCables.Clear();
            CurrentTopologyView?.UpdateCanvasSelection();
        }

        private void CopyTopologySelection(TopologyCanvasLabel? label = null)
        {
            var devices = new HashSet<string>(_selectedDevices);
            foreach (var cable in _data.Links.Where(link => _selectedCables.Contains(link.Id)))
            {
                devices.Add(cable.FromId);
                devices.Add(cable.ToId);
            }
            var shapes = new HashSet<string>(_clipboardShapes);
            if (_selectionDeviceId != null) devices.Add(_selectionDeviceId);
            if (_selectionShapeId != null) shapes.Add(_selectionShapeId);
            int count = label == null
                ? TopologyDesignerClipboard.Copy(_data, devices, _clipboardLabels, shapes)
                : TopologyDesignerClipboard.Copy(_data, new(), new() { label.Id }, new());
            _toolStatus.Text = count == 0 ? "Select devices, cables, text labels, or drawing shapes to copy."
                : $"Copied {count} object(s). Paste in this or another Topology Designer window.";
        }

        private void PasteTopologySelection()
        {
            if (_itemsLocked)
            {
                _toolStatus.Text = "Unlock equipment before pasting.";
                return;
            }
            var copy = TopologyDesignerClipboard.PreparePaste(_data);
            if (copy == null)
            {
                _toolStatus.Text = "Copy a topology selection first.";
                return;
            }

            var before = _data.Clone();
            if (copy.Links.Count > 0) TopologyConsoleWindow.BeforeCableEdit(_data);
            _data.Devices.AddRange(copy.Devices);
            _data.Links.AddRange(copy.Links);
            (_data.CanvasLabels ??= new()).AddRange(copy.CanvasLabels);
            (_data.DrawingShapes ??= new()).AddRange(copy.DrawingShapes);

            _selectionShapeId = null;
            _selectionLinkId = null;
            _selectionDeviceId = copy.Devices.Count == 1 ? copy.Devices[0].Id : null;
            _selectedDevices.Clear();
            _selectedDevices.UnionWith(copy.Devices.Select(d => d.Id));
            _clipboardLabels.Clear();
            _clipboardLabels.UnionWith(copy.CanvasLabels.Select(l => l.Id));
            _clipboardShapes.Clear();
            _clipboardShapes.UnionWith(copy.DrawingShapes.Select(s => s.Id));
            _selectedCables.Clear();
            Record(before);
            Refresh();
            if (copy.Links.Count > 0) TopologyConsoleWindow.AfterCableEdit(_data);
            _toolStatus.Text = $"Pasted {copy.Devices.Count} device(s), {copy.Links.Count} cable(s), " +
                $"and {copy.CanvasLabels.Count + copy.DrawingShapes.Count} annotation(s).";
        }

        private void AddDevice()
        {
            if (_itemsLocked) return;
            var d = new TopologyDevice { Name = $"Device{_data.Devices.Count + 1}", X = 40 + _data.Devices.Count * 115, Y = 80 };
            d.Interfaces = DefaultInterfaces(d.Kind);
            if (!DeviceDialog(d, false)) return;
            if(d.Kind=="Cloud"){d.Cli.Cloud.Mode="EthernetBridge";TopologyCloud.PreparePhysicalDhcp(d);}
            TopologyDevicePower.Off(d,_data);
            var before = _data.Clone(); _data.Devices.Add(d); _selectionDeviceId = d.Id;
            Record(before); Refresh();
        }
        private void EditDevice()
        {
            if (_itemsLocked) return;
            var d = _data.Devices.FirstOrDefault(x => x.Id == _selectionDeviceId);
            if (d == null) return;
            // Edit a copy so cancel never mutates the diagram.
            var copy = new TopologyDevice { Id = d.Id, Name = d.Name, UseDisplayName = d.UseDisplayName, Kind = d.Kind, ComponentModel = d.ComponentModel, X = d.X, Y = d.Y,
                Interfaces = (d.Interfaces ?? DefaultInterfaces(d.ComponentKind)).ToList() };
            if (!DeviceDialog(copy, true)) return;
            var used = _data.Links.Where(l => l.FromId == d.Id || l.ToId == d.Id)
                .Select(l => l.FromId == d.Id ? l.FromInterface : l.ToInterface)
                .Where(x => !string.IsNullOrWhiteSpace(x));
            if (used.Any(p => !copy.Interfaces.Contains(p, StringComparer.OrdinalIgnoreCase)))
            { MessageBox.Show(this, "An interface currently used by a connection cannot be removed."); return; }
            var before = _data.Clone();
            d.Name = copy.Name; d.UseDisplayName = copy.UseDisplayName; d.Kind = copy.Kind; d.ComponentModel = copy.ComponentModel; d.X = copy.X; d.Y = copy.Y; d.Interfaces = copy.Interfaces;
            Record(before); Refresh();
        }
        // R82b: Shift-select or Ctrl+A followed by Delete or right-click Delete.
        // Remove all connected cables in one undo unit, preserving the existing link lifecycle.
        private void DeleteSelectedDevices()
        {
            if (_itemsLocked) return;
            var ids = _selectedDevices.Where(id => _data.Devices.Any(d => d.Id == id)).ToHashSet(StringComparer.OrdinalIgnoreCase);
            if (ids.Count == 0) return;
            string names = string.Join(", ", _data.Devices.Where(d => ids.Contains(d.Id)).Select(d => d.Name));
            if (MessageBox.Show(this, $"Delete {ids.Count} selected device(s) ({names}) and all their connections?",
                "Confirm deletion", MessageBoxButton.YesNo) != MessageBoxResult.Yes) return;
            var before = _data.Clone();
            TopologyConsoleWindow.BeforeCableEdit(_data);
            _data.Devices.RemoveAll(d => ids.Contains(d.Id));
            _data.Links.RemoveAll(l => ids.Contains(l.FromId) || ids.Contains(l.ToId));
            _selectedDevices.Clear();
            _selectionDeviceId = null; _selectionLinkId = null;
            Record(before); Refresh(); TopologyConsoleWindow.AfterCableEdit(_data);
        }
        private void DeleteDevice()
        {
            if (_itemsLocked) return;
            var d = _data.Devices.FirstOrDefault(x => x.Id == _selectionDeviceId);
            if (d == null) return;
            if (MessageBox.Show(this, $"Delete {d.Name} and its connections?", "Confirm deletion", MessageBoxButton.YesNo) != MessageBoxResult.Yes) return;
            var before = _data.Clone();
            TopologyConsoleWindow.BeforeCableEdit(_data);
            TopologyCloudHost.Disconnect(_data,d,"Device removed.");
            _data.Devices.Remove(d);
            _data.Links.RemoveAll(l => l.FromId == d.Id || l.ToId == d.Id);
            _selectionDeviceId = null; Record(before); Refresh(); TopologyConsoleWindow.AfterCableEdit(_data);
        }
        private void AddLink()
        {
            if (_itemsLocked) return;
            if (_data.Devices.Count < 2) { MessageBox.Show(this, "Add at least two devices first."); return; }
            var dialog = new Window { Title = "Add connection", Owner = this, Width = 430, Height = 395, WindowStartupLocation = WindowStartupLocation.CenterOwner };
            var form = new StackPanel { Margin = new Thickness(16) }; dialog.Content = form;
            form.Children.Add(new TextBlock { Text = "From device" });
            var from = new ComboBox { ItemsSource = _data.Devices, DisplayMemberPath = "Name", SelectedIndex = 0 }; form.Children.Add(from);
            form.Children.Add(new TextBlock { Text = "To device", Margin = new Thickness(0, 10, 0, 0) });
            var to = new ComboBox { ItemsSource = _data.Devices, DisplayMemberPath = "Name", SelectedIndex = 1 }; form.Children.Add(to);
            form.Children.Add(new TextBlock { Text = "Link label", Margin = new Thickness(0, 10, 0, 0) });
            var label = new TextBox { Text = "Ethernet" }; form.Children.Add(label);
            form.Children.Add(new TextBlock { Text = "Source interface", Margin = new Thickness(0, 8, 0, 0) });
            var fromPort = new ComboBox(); form.Children.Add(fromPort);
            form.Children.Add(new TextBlock { Text = "Destination interface", Margin = new Thickness(0, 8, 0, 0) });
            var toPort = new ComboBox(); form.Children.Add(toPort);
            void Ports(ComboBox deviceBox, ComboBox portBox)
            {
                var dev = deviceBox.SelectedItem as TopologyDevice;
                portBox.ItemsSource = dev == null ? new List<string>() : TopologyConnectionRules.AvailablePorts(_data, dev).ToList();
                portBox.SelectedIndex = portBox.Items.Count > 0 ? 0 : -1;
            }
            from.SelectionChanged += (_, _) => Ports(from, fromPort);
            to.SelectionChanged += (_, _) => Ports(to, toPort);
            Ports(from, fromPort); Ports(to, toPort);
            MakeButton(form, "Add link", () =>
            {
                var a = from.SelectedItem as TopologyDevice; var b = to.SelectedItem as TopologyDevice;
                if (a == null || b == null || a.Id == b.Id) { MessageBox.Show(dialog, "Choose two different devices."); return; }
                if (fromPort.SelectedItem is not string fp || toPort.SelectedItem is not string tp)
                { MessageBox.Show(dialog, "Select available interfaces at both endpoints."); return; }
                if (TopologyConnectionRules.Validate(_data, a.Id, fp, b.Id, tp) is string error)
                { MessageBox.Show(dialog, error); return; }
                if (!TrySelectSerialClockEnd(a, fp, b, tp, out var dceAtFrom, dialog)) return;
                dialog.Tag = new TopologyLink { FromId = a.Id, ToId = b.Id, FromInterface = fp, ToInterface = tp,
                    SerialDceAtFrom = dceAtFrom, Label = TopologyConnectionRules.IsSerial(fp) && (string.IsNullOrWhiteSpace(label.Text) || label.Text == "Ethernet") ? "Serial" :
                        string.IsNullOrWhiteSpace(label.Text) ? "Ethernet" : label.Text.Trim() };
                dialog.DialogResult = true;
            });
            if (dialog.ShowDialog() == true && dialog.Tag is TopologyLink link)
            { var before = _data.Clone();
                TopologyConsoleWindow.BeforeCableEdit(_data);
                _data.Links.Add(link); _selectionLinkId = link.Id;
                _selectionDeviceId = null; Record(before); Refresh();
                TopologyConsoleWindow.AfterCableEdit(_data); }
        }
        private void DeleteLink()
        {
            if (_itemsLocked) return;
            var link = _data.Links.FirstOrDefault(x => x.Id == _selectionLinkId);
            if (link == null) return;
            var before = _data.Clone();
            TopologyConsoleWindow.BeforeCableEdit(_data);
            _data.Links.Remove(link);
            _selectionLinkId = null; Record(before); Refresh();
            TopologyConsoleWindow.AfterCableEdit(_data);
        }
        private void EditLink()
        {
            if (_itemsLocked) return;
            var link = _data.Links.FirstOrDefault(l => l.Id == _selectionLinkId);
            if (link == null) return;
            var dialog = new Window { Title = "Edit connection", Owner = this, Width = 410, SizeToContent = SizeToContent.Height,
                WindowStartupLocation = WindowStartupLocation.CenterOwner };
            var form = new StackPanel { Margin = new Thickness(15) }; dialog.Content = form;
            var from = _data.Devices.First(d => d.Id == link.FromId);
            var to = _data.Devices.First(d => d.Id == link.ToId);
            form.Children.Add(new TextBlock { Text = from.Name + " source interface" });
            var sourcePort = new ComboBox { ItemsSource = TopologyConnectionRules.AvailablePorts(_data, from, link.Id).ToList(), SelectedItem = link.FromInterface }; form.Children.Add(sourcePort);
            form.Children.Add(new TextBlock { Text = to.Name + " destination interface", Margin = new Thickness(0, 12, 0, 0) });
            var targetPort = new ComboBox { ItemsSource = TopologyConnectionRules.AvailablePorts(_data, to, link.Id).ToList(), SelectedItem = link.ToInterface }; form.Children.Add(targetPort);
            form.Children.Add(new TextBlock { Text = "Label", Margin = new Thickness(0, 12, 0, 0) });
            var label = new TextBox { Text = link.Label }; form.Children.Add(label);
            var clockHeading = new TextBlock { Text = "Serial cable clock source", Margin = new Thickness(0, 12, 0, 0) };
            var clock = new ComboBox
            {
                ItemsSource = link.SerialDceAtFrom == null && TopologyConnectionRules.IsSerial(link.FromInterface)
                    ? new[] { from.Name + " (DCE)", to.Name + " (DCE)", "Legacy implicit clocking" }
                    : new[] { from.Name + " (DCE)", to.Name + " (DCE)" },
                SelectedIndex = link.SerialDceAtFrom switch { true => 0, false => 1,
                    _ => TopologyConnectionRules.IsSerial(link.FromInterface) ? 2 : 0 }
            };
            form.Children.Add(clockHeading); form.Children.Add(clock);
            void UpdateClockVisibility()
            {
                bool serial = sourcePort.SelectedItem is string fp && targetPort.SelectedItem is string tp &&
                    TopologyConnectionRules.IsSerial(fp) && TopologyConnectionRules.IsSerial(tp);
                clockHeading.Visibility = clock.Visibility = serial ? Visibility.Visible : Visibility.Collapsed;
            }
            sourcePort.SelectionChanged += (_, _) => UpdateClockVisibility();
            targetPort.SelectionChanged += (_, _) => UpdateClockVisibility();
            UpdateClockVisibility();
            MakeButton(form, "Save", () =>
            {
                if (sourcePort.SelectedItem is not string fp || targetPort.SelectedItem is not string tp)
                { MessageBox.Show(dialog, "Choose both interfaces."); return; }
                if (TopologyConnectionRules.Validate(_data, from.Id, fp, to.Id, tp, link.Id) is string error)
                { MessageBox.Show(dialog, error); return; }
                bool? dceAtFrom = clock.Visibility == Visibility.Visible && clock.SelectedIndex < 2
                    ? clock.SelectedIndex == 0 : null;
                dialog.Tag = (fp, tp, label.Text, dceAtFrom); dialog.DialogResult = true;
            });
            if (dialog.ShowDialog() != true || dialog.Tag is not ValueTuple<string,string,string,bool?> v) return;
            var before = _data.Clone();
            bool cableChanged = link.FromInterface != v.Item1 || link.ToInterface != v.Item2 ||
                link.SerialDceAtFrom != v.Item4;
            if (cableChanged) TopologyConsoleWindow.BeforeCableEdit(_data);
            link.FromInterface = v.Item1; link.ToInterface = v.Item2;
            link.SerialDceAtFrom = v.Item4;
            link.Label = v.Item3.Trim(); Record(before); Refresh();
            if (cableChanged) TopologyConsoleWindow.AfterCableEdit(_data);
        }
        private bool Validate()
        {
            if (_data.Devices.Count == 0) { MessageBox.Show(this, "Add at least one device before saving."); return false; }
            return true;
        }
    }
}



