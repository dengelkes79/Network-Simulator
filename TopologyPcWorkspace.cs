using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Automation;
using System.Windows.Media;

namespace CertExamStudio_V2._0;

internal sealed class TopologyPcWorkspace : UserControl, IDisposable
{
    private readonly StackPanel _tools = new();
    private readonly ContentControl _body = new();
    private readonly TextBlock _title = new() { FontSize = 19, FontWeight = FontWeights.SemiBold };
    private readonly Button _close = new() { Content = "Close tool", Padding = new Thickness(9, 3, 9, 3) };
    private readonly Dictionary<string, FrameworkElement> _openTools = new();
    private string? _activeTool;

    internal TopologyPcWorkspace()
    {
        var layout = new Grid();
        layout.ColumnDefinitions.Add(new() { Width = new GridLength(156) });
        layout.ColumnDefinitions.Add(new() { Width = new GridLength(1, GridUnitType.Star) });
        layout.Children.Add(new ScrollViewer
        {
            Content = _tools, Padding = new Thickness(8),
            Background = Brushes.AliceBlue, VerticalScrollBarVisibility = ScrollBarVisibility.Auto
        });

        var content = new DockPanel { Margin = new Thickness(12) };
        Grid.SetColumn(content, 1);
        layout.Children.Add(content);
        var header = new DockPanel { Margin = new Thickness(0, 0, 0, 9) };
        DockPanel.SetDock(header, Dock.Top);
        DockPanel.SetDock(_close, Dock.Right);
        header.Children.Add(_close);
        header.Children.Add(_title);
        content.Children.Add(header);
        content.Children.Add(_body);
        _close.Click += (_, _) => { if (_activeTool is { } tool) CloseTool(tool); };
        Content = layout;
        ShowHome();
    }

    internal void AddAction(string name, Action action, FrameworkElement? icon = null)
    {
        var button = new Button
        {
            Content = name, HorizontalContentAlignment = HorizontalAlignment.Left,
            Padding = new Thickness(8, 6, 5, 6), Margin = new Thickness(0, 0, 0, 4)
        };
        if (icon != null)
        {
            var label = new StackPanel { Orientation = Orientation.Horizontal };
            icon.Margin = new Thickness(0, 0, 5, 0);
            label.Children.Add(icon);
            label.Children.Add(new TextBlock { Text = name, VerticalAlignment = VerticalAlignment.Center });
            button.Content = label;
            AutomationProperties.SetName(button, name);
        }
        button.Click += (_, _) => action();
        _tools.Children.Add(button);
    }

    internal void AddTool(string name, Func<FrameworkElement> create, FrameworkElement? icon = null) =>
        AddAction(name, () =>
        {
            if (!_openTools.TryGetValue(name, out var view))
                _openTools.Add(name, view = create());
            _activeTool = name;
            _title.Text = name;
            _close.Visibility = Visibility.Visible;
            _body.Content = view;
        }, icon);

    internal void CloseTool(string name)
    {
        if (_openTools.Remove(name, out var view) && view is IDisposable disposable)
            disposable.Dispose();
        if (_activeTool == name) ShowHome();
    }

    private void ShowHome()
    {
        _activeTool = null;
        _title.Text = "Desktop";
        _close.Visibility = Visibility.Collapsed;
        _body.Content = new TextBlock { Text = "Select a tool to get started.", TextWrapping = TextWrapping.Wrap };
    }

    public void Dispose()
    {
        foreach (var view in _openTools.Values)
            if (view is IDisposable disposable) disposable.Dispose();
        _openTools.Clear();
    }
}

internal sealed class TopologyPcTrafficView : UserControl, IDisposable
{
    private readonly NetworkTopologyData _topology;
    private readonly TopologyDevice _device;
    private readonly TextBox _destination = new();
    private readonly TextBox _count = new() { Text = "20" };
    private readonly TextBox _interval = new() { Text = "1000" };
    private readonly Button _start = new() { Content = "Start", Padding = new Thickness(12, 4, 12, 4) };
    private readonly Button _stop = new() { Content = "Stop", IsEnabled = false, Padding = new Thickness(12, 4, 12, 4), Margin = new Thickness(7, 0, 0, 0) };
    private readonly TextBlock _status = new() { Margin = new Thickness(0, 6, 0, 6), TextWrapping = TextWrapping.Wrap };
    private readonly TextBox _results = new()
    {
        IsReadOnly = true, IsUndoEnabled = false, FontFamily = new FontFamily("Consolas"),
        VerticalScrollBarVisibility = ScrollBarVisibility.Auto, HorizontalScrollBarVisibility = ScrollBarVisibility.Auto
    };
    private CancellationTokenSource? _run;
    private bool _disposed;

    internal TopologyPcTrafficView(NetworkTopologyData topology, TopologyDevice device)
    {
        _topology = topology;
        _device = device;
        var root = new DockPanel { LastChildFill = true };
        var settings = new StackPanel();
        DockPanel.SetDock(settings, Dock.Top);
        root.Children.Add(settings);
        settings.Children.Add(new TextBlock
        {
            Text = "Send ICMP probes through the simulated topology. Filter SPAN Capture by Traffic Generator to see them.",
            TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 0, 0, 6)
        });

        static StackPanel Field(string label, TextBox input)
        {
            var field = new StackPanel();
            field.Children.Add(new TextBlock { Text = label, Margin = new Thickness(0, 3, 0, 2) });
            AutomationProperties.SetName(input, label);
            field.Children.Add(input);
            return field;
        }
        settings.Children.Add(Field("Destination IP address", _destination));
        var timing = new Grid();
        timing.ColumnDefinitions.Add(new() { Width = new GridLength(1, GridUnitType.Star) });
        timing.ColumnDefinitions.Add(new() { Width = new GridLength(1, GridUnitType.Star) });
        var count = Field("Probe count", _count);
        count.Margin = new Thickness(0, 0, 8, 0);
        timing.Children.Add(count);
        var interval = Field("Interval (ms)", _interval);
        Grid.SetColumn(interval, 1);
        timing.Children.Add(interval);
        settings.Children.Add(timing);
        var buttons = new StackPanel { Orientation = Orientation.Horizontal, Margin = new Thickness(0, 8, 0, 0) };
        buttons.Children.Add(_start);
        buttons.Children.Add(_stop);
        settings.Children.Add(buttons);
        settings.Children.Add(_status);
        root.Children.Add(_results);
        Content = root;

        _start.Click += async (_, _) => await StartAsync();
        _stop.Click += (_, _) => _run?.Cancel();
    }

    private async Task StartAsync()
    {
        if (_run != null || _disposed) return;
        string? error = TopologyPcTraffic.Parse(_destination.Text, _count.Text, _interval.Text, out var traffic);
        if (traffic == null)
        {
            _status.Foreground = Brushes.Firebrick;
            _status.Text = error;
            return;
        }

        using var run = new CancellationTokenSource();
        _run = run;
        SetRunning(true);
        _results.Clear();
        _status.Foreground = Brushes.Black;
        _status.Text = "Running…";
        int sent = 0, received = 0;
        string outcome = "Complete";
        try
        {
            await traffic.RunAsync(_topology, _device, probe =>
            {
                sent = probe.Sequence;
                if (probe.Replied) received++;
                _results.AppendText($"{probe.Time:HH:mm:ss.fff}  #{sent}  " +
                    (probe.Replied ? $"Reply from {traffic.Destination}" : "Request timed out") + Environment.NewLine);
                if (_results.IsVisible) _results.ScrollToEnd();
            }, run.Token);
        }
        catch (OperationCanceledException) when (run.IsCancellationRequested) { outcome = "Stopped"; }
        catch (InvalidOperationException) when (!_topology.Devices.Contains(_device) || !TopologyDevicePower.Ready(_device))
        {
            outcome = "Source PC unavailable";
        }
        catch (Exception ex)
        {
            AppDiagnostics.Record("PC traffic generator", ex);
            outcome = "Traffic generation failed";
        }
        finally
        {
            _run = null;
            if (!_disposed)
            {
                SetRunning(false);
                _status.Text = $"{outcome}. Sent {sent} · Received {received} · Lost {sent - received}.";
            }
        }
    }

    private void SetRunning(bool running)
    {
        _start.IsEnabled = _destination.IsEnabled = _count.IsEnabled = _interval.IsEnabled = !running;
        _stop.IsEnabled = running;
    }

    public void Dispose()
    {
        _disposed = true;
        _run?.Cancel();
    }
}
