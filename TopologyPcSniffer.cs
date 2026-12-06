using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Data;
using System.Windows.Media;
using System.Windows.Shapes;
using System.Windows.Threading;

namespace CertExamStudio_V2._0;

internal sealed class TopologyPcSniffer : UserControl, IDisposable
{
    private sealed record PacketRow(string Time, string Protocol, string Source, string Destination,
        SimulatedSpanJournal.Frame Frame);

    private readonly NetworkTopologyData _topology;
    private readonly string _deviceId;
    private readonly ObservableCollection<PacketRow> _packets = new();
    private readonly DispatcherTimer _timer = new() { Interval = TimeSpan.FromMilliseconds(250) };

    internal TopologyPcSniffer(NetworkTopologyData topology, TopologyDevice device)
    {
        _topology = topology;
        _deviceId = device.Id;
        const string allPorts = "All interfaces";
        const int capacity = 256;
        long lastSeen = SimulatedSpanJournal.LatestId(topology);
        var port = new ComboBox { MinWidth = 130, Margin = new Thickness(4) };
        port.ItemsSource = new[] { allPorts }.Concat(device.Interfaces).ToArray();
        port.SelectedIndex = 0;
        var protocol = new TextBox { MinWidth = 100, Margin = new Thickness(4) };
        var capture = new CheckBox { Content = "Capture", IsChecked = true, VerticalAlignment = VerticalAlignment.Center,
            Margin = new Thickness(4) };
        var clear = new Button { Content = "Clear", Padding = new Thickness(10, 2, 10, 2), Margin = new Thickness(4) };
        var status = new TextBlock { Margin = new Thickness(4, 4, 4, 8), TextWrapping = TextWrapping.Wrap };
        var protocolFilters = new Button { Content = "Protocol filters", Margin = new Thickness(4),
            Padding = new Thickness(8, 2, 8, 2) };
        var hiddenProtocols = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var knownProtocols = new HashSet<string>(["STP", "RSTP", "DTP", "ICMP", "ICMPv6"], StringComparer.OrdinalIgnoreCase);
        var export = new Button { Content = "Export TSV", Margin = new Thickness(4), Padding = new Thickness(8, 2, 8, 2) };
        export.ToolTip = "Export visible frames for Log Analysis PBQ";
        var controls = new WrapPanel();
        controls.Children.Add(capture);
        controls.Children.Add(new Label { Content = "_Interface", Target = port });
        controls.Children.Add(port);
        controls.Children.Add(new Label { Content = "_Protocol", Target = protocol });
        controls.Children.Add(protocol);
        controls.Children.Add(protocolFilters);
        controls.Children.Add(clear);
        controls.Children.Add(export);

        var list = new DataGrid { AutoGenerateColumns = false, IsReadOnly = true,
            SelectionMode = DataGridSelectionMode.Single, ItemsSource = _packets };
        foreach (var column in new[] { ("Time", "Time"), ("Protocol", "Protocol"),
            ("Source", "Source"), ("Destination", "Destination") })
            list.Columns.Add(new DataGridTextColumn { Header = column.Item1, Binding = new Binding(column.Item2) });

        var layout = new Grid();
        layout.RowDefinitions.Add(new() { Height = new GridLength(3, GridUnitType.Star) });
        layout.RowDefinitions.Add(new() { Height = GridLength.Auto });
        layout.RowDefinitions.Add(new() { Height = new GridLength(2, GridUnitType.Star) });
        layout.Children.Add(list);
        var divider = new GridSplitter { Height = 7, HorizontalAlignment = HorizontalAlignment.Stretch,
            Background = Brushes.AliceBlue, ResizeBehavior = GridResizeBehavior.PreviousAndNext };
        Grid.SetRow(divider, 1);
        layout.Children.Add(divider);
        var inspector = new StackPanel { Margin = new Thickness(8) };
        var scroll = new ScrollViewer { Content = inspector, VerticalScrollBarVisibility = ScrollBarVisibility.Auto };
        Grid.SetRow(scroll, 2);
        layout.Children.Add(scroll);

        var root = new DockPanel();
        DockPanel.SetDock(controls, Dock.Top);
        DockPanel.SetDock(status, Dock.Top);
        root.Children.Add(controls);
        root.Children.Add(status);
        root.Children.Add(layout);
        Content = root;

        var view = CollectionViewSource.GetDefaultView(_packets);
        view.Filter = item => item is PacketRow row &&
            (port.SelectedIndex == 0 || Equals(port.SelectedItem, row.Frame.DestinationPort)) &&
            !hiddenProtocols.Contains(row.Protocol) &&
            row.Protocol.Contains(protocol.Text.Trim(), StringComparison.OrdinalIgnoreCase);
        protocolFilters.Click += (_, _) =>
        {
            var menu = new ContextMenu { PlacementTarget = protocolFilters,
                Placement = System.Windows.Controls.Primitives.PlacementMode.Bottom };
            void SetAll(bool visible)
            {
                hiddenProtocols.Clear();
                if (!visible) hiddenProtocols.UnionWith(knownProtocols);
                view.Refresh();
            }
            var showAll = new MenuItem { Header = "Show all protocols" };
            showAll.Click += (_, _) => SetAll(true);
            var hideAll = new MenuItem { Header = "Hide listed protocols" };
            hideAll.Click += (_, _) => SetAll(false);
            menu.Items.Add(showAll);
            menu.Items.Add(hideAll);
            menu.Items.Add(new Separator());
            foreach (var name in knownProtocols.OrderBy(name => name, StringComparer.OrdinalIgnoreCase))
            {
                var item = new MenuItem { Header = name, IsCheckable = true, StaysOpenOnClick = true,
                    IsChecked = !hiddenProtocols.Contains(name) };
                item.Click += (_, _) =>
                {
                    if (item.IsChecked) hiddenProtocols.Remove(name);
                    else hiddenProtocols.Add(name);
                    view.Refresh();
                };
                menu.Items.Add(item);
            }
            menu.IsOpen = true;
        };
        export.Click += (_, _) =>
        {
            var visible = view.Cast<PacketRow>().Select(row => row.Frame).ToArray();
            if (visible.Length == 0)
            {
                MessageBox.Show(Window.GetWindow(this), "There are no visible frames to export.", "Packet Sniffer");
                return;
            }
            var picker = new Microsoft.Win32.SaveFileDialog { Filter = "Tab-separated logs|*.tsv",
                DefaultExt = ".tsv", FileName = "span-capture.tsv" };
            if (picker.ShowDialog(Window.GetWindow(this)) != true) return;
            try
            {
                System.IO.File.WriteAllLines(picker.FileName, SimulatedSpanJournal.LogAnalysisTsv(visible));
            }
            catch (Exception ex) when (ex is System.IO.IOException or UnauthorizedAccessException)
            {
                MessageBox.Show(Window.GetWindow(this), ex.Message, "Packet Sniffer", MessageBoxButton.OK, MessageBoxImage.Error);
            }
        };
        port.SelectionChanged += (_, _) => view.Refresh();
        protocol.TextChanged += (_, _) => view.Refresh();
        list.SelectionChanged += (_, _) => ShowLayout(inspector, (list.SelectedItem as PacketRow)?.Frame);
        ShowLayout(inspector, null);

        void UpdateStatus() => status.Text = capture.IsChecked != true
            ? $"Capture paused · {_packets.Count}/{capacity} frames"
            : $"Listening for incoming frames · {_packets.Count}/{capacity} stored";

        clear.Click += (_, _) =>
        {
            _packets.Clear();
            lastSeen = SimulatedSpanJournal.LatestId(topology);
            UpdateStatus();
        };
        capture.Unchecked += (_, _) =>
        {
            SimulatedSpanJournal.SetPcCapture(_topology, _deviceId, false);
            UpdateStatus();
        };
        capture.Checked += (_, _) =>
        {
            SimulatedSpanJournal.SetPcCapture(_topology, _deviceId, true);
            lastSeen = SimulatedSpanJournal.LatestId(topology);
            UpdateStatus();
        };
        _timer.Tick += (_, _) =>
        {
            long latest = SimulatedSpanJournal.LatestId(topology);
            if (capture.IsChecked == true && latest != lastSeen)
            {
                foreach (var frame in SimulatedSpanJournal.ReceiveSince(topology, device.Id, lastSeen).TakeLast(capacity))
                {
                    if (_packets.Count == capacity) _packets.RemoveAt(0);
                    knownProtocols.Add(frame.Protocol);
                    _packets.Add(new(frame.Time.ToString("HH:mm:ss.fff"), frame.Protocol,
                        Address(frame.SourceIp, frame.SourceDevice), Address(frame.DestinationIp, frame.DestinationDevice), frame));
                }
                lastSeen = latest;
            }
            UpdateStatus();
        };
        UpdateStatus();
        SimulatedSpanJournal.SetPcCapture(_topology, _deviceId, true);
        _timer.Start();
    }

    private static string Address(string address, string fallback) => string.IsNullOrWhiteSpace(address) ? fallback : address;

    private static void ShowLayout(StackPanel inspector, SimulatedSpanJournal.Frame? frame)
    {
        inspector.Children.Clear();
        inspector.Children.Add(new TextBlock { Text = "Packet layout", FontWeight = FontWeights.SemiBold, FontSize = 15 });
        if (frame == null)
        {
            inspector.Children.Add(new TextBlock { Text = "Select a frame to inspect its layers.", Margin = new Thickness(0, 5, 0, 0) });
            return;
        }

        AddLayer(inspector, "Link observation", ("From", $"{frame.SourceDevice} / {frame.SourcePort}"),
            ("Received on", $"{frame.DestinationDevice} / {frame.DestinationPort}"));
        if (frame.Ethernet is { } ethernet)
        {
            AddLayer(inspector, "Ethernet 802.3", ("Destination MAC", ethernet.DestinationMac),
                ("Source MAC (bridge)", ethernet.SourceMac));
            AddLayer(inspector, "LLC", ("Encapsulation", ethernet.Llc));
            foreach (var row in ethernet.Fields.Chunk(3))
                AddLayer(inspector, ethernet.ProtocolName, row);
        }
        if (IPAddress.TryParse(frame.SourceIp, out var source) || IPAddress.TryParse(frame.DestinationIp, out source))
            AddLayer(inspector, source.AddressFamily == AddressFamily.InterNetworkV6 ? "IPv6" : "IPv4",
                ("Source address", Address(frame.SourceIp, "Unavailable")),
                ("Destination address", Address(frame.DestinationIp, "Unavailable")));

        var fields = new List<(string Label, string Value)> { ("Observation", frame.Description) };
        if (frame.ProbeId > 0) fields.Add(("Probe ID", frame.ProbeId.ToString()));
        AddLayer(inspector, frame.Protocol, fields.ToArray());
        inspector.Children.Add(new TextBlock { Text = "Simulated fields only. Raw bytes and unmodeled header fields are unavailable.",
            TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 6, 0, 0) });
    }

    private static void AddLayer(StackPanel inspector, string name, params (string Label, string Value)[] fields)
    {
        inspector.Children.Add(new TextBlock { Text = name, FontWeight = FontWeights.SemiBold,
            Margin = new Thickness(0, 8, 0, 3) });
        var row = new System.Windows.Controls.Primitives.UniformGrid { Columns = fields.Length };
        foreach (var (label, value) in fields)
        {
            var contents = new StackPanel();
            contents.Children.Add(new TextBlock { Text = label, FontWeight = FontWeights.SemiBold });
            contents.Children.Add(new TextBlock { Text = value, TextWrapping = TextWrapping.Wrap });
            row.Children.Add(new Border { Child = contents, BorderBrush = Brushes.LightSteelBlue, Background = Brushes.AliceBlue,
                BorderThickness = new Thickness(1), Padding = new Thickness(7), Margin = new Thickness(0, 0, 3, 0) });
        }
        inspector.Children.Add(row);
    }

    internal static FrameworkElement CreateIcon()
    {
        var art = new Canvas { Width = 32, Height = 28 };
        void Face(string geometry, Brush fill) =>
            art.Children.Add(new Path { Data = Geometry.Parse(geometry), Fill = fill });
        Face("M1,10 L12,3 31,9 20,16 Z", new LinearGradientBrush(Colors.SteelBlue, Colors.LightSkyBlue, 35));
        Face("M1,10 L20,16 20,26 1,20 Z", new LinearGradientBrush(Colors.DarkSlateGray, Colors.SteelBlue, 70));
        Face("M20,16 L31,9 31,19 20,26 Z", Brushes.MidnightBlue);
        Face("M4,13 L16,17 16,22 4,18 Z", Brushes.DarkSlateBlue);
        Face("M6,16 L8,17 10,16 12,19 14,18 14,20 12,21 10,18 8,19 6,18 Z", Brushes.Aquamarine);
        Face("M23,17 L28,14 28,17 23,20 Z", Brushes.LightSkyBlue);
        return new Viewbox { Width = 24, Height = 21, Child = art };
    }

    public void Dispose()
    {
        _timer.Stop();
        SimulatedSpanJournal.SetPcCapture(_topology, _deviceId, false);
    }
}

