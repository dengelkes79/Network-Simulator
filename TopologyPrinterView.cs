using System;
using System.Collections.Generic;
using System.Linq;
using System.Windows.Data;
using System.Runtime.CompilerServices;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Threading;

namespace CertExamStudio_V2._0;

internal static class TopologyPrinterView
{
    private static readonly ConditionalWeakTable<TopologyDevice, List<string>> AddedPrinters = new();

    private sealed record InstalledPrinter(string Name, string Address);

    internal static void OpenClient(Window owner, NetworkTopologyData topology, TopologyDevice source)
    {
        var saved = AddedPrinters.GetOrCreateValue(source);
        var panel = new DockPanel { Margin = new Thickness(20) };
        var dialog = new Window
        {
            Title = source.DisplayHostname + " — Printers", Owner = owner,
            Width = 580, Height = 430, MinWidth = 485, MinHeight = 340,
            WindowStartupLocation = WindowStartupLocation.CenterOwner, Content = panel
        };

        var header = new StackPanel();
        DockPanel.SetDock(header, Dock.Top);
        panel.Children.Add(header);
        header.Children.Add(new TextBlock { Text = "Printers", FontSize = 24, Margin = new Thickness(0, 0, 0, 12) });
        header.Children.Add(new TextBlock { Text = "Add a printer by IPv4 address" });
        var addRow = new DockPanel { Margin = new Thickness(0, 5, 0, 14) };
        header.Children.Add(addRow);
        var add = new Button { Content = "Add Printer", Padding = new Thickness(10, 5, 10, 5), Margin = new Thickness(8, 0, 0, 0) };
        DockPanel.SetDock(add, Dock.Right);
        addRow.Children.Add(add);
        var address = new TextBox { VerticalContentAlignment = VerticalAlignment.Center };
        addRow.Children.Add(address);

        var footer = new StackPanel { Margin = new Thickness(0, 12, 0, 0) };
        DockPanel.SetDock(footer, Dock.Bottom);
        panel.Children.Add(footer);
        var actions = new StackPanel { Orientation = Orientation.Horizontal };
        var print = new Button { Content = "Print Test Page", Padding = new Thickness(10, 5, 10, 5) };
        var remove = new Button { Content = "Remove Printer", Padding = new Thickness(10, 5, 10, 5), Margin = new Thickness(8, 0, 0, 0) };
        actions.Children.Add(print);
        actions.Children.Add(remove);
        footer.Children.Add(actions);
        var status = new TextBlock { TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 8, 0, 0) };
        footer.Children.Add(status);

        var columns = new GridView();
        columns.Columns.Add(new GridViewColumn { Header = "Printer", Width = 240, DisplayMemberBinding = new Binding(nameof(InstalledPrinter.Name)) });
        columns.Columns.Add(new GridViewColumn { Header = "IPv4 address", Width = 150, DisplayMemberBinding = new Binding(nameof(InstalledPrinter.Address)) });
        var printers = new ListView { View = columns, SelectionMode = SelectionMode.Single };
        panel.Children.Add(printers);

        void Refresh(string? selectedAddress)
        {
            var entries = saved.Select(ip => new InstalledPrinter(
                topology.Devices.FirstOrDefault(device => device.Kind == "Printer" &&
                    device.Cli.Running.Values.Any(port => port.Address == ip))?.DisplayHostname ?? "Network printer",
                ip)).ToArray();
            printers.ItemsSource = entries;
            printers.SelectedItem = entries.FirstOrDefault(entry => entry.Address == selectedAddress) ?? entries.FirstOrDefault();
            print.IsEnabled = remove.IsEnabled = printers.SelectedItem != null;
        }

        printers.SelectionChanged += (_, _) =>
        {
            print.IsEnabled = remove.IsEnabled = printers.SelectedItem != null;
            status.Text = "";
        };
        add.Click += (_, _) =>
        {
            string ip = address.Text.Trim();
            if (!TopologyStaticRouting.ParseIp(ip, out uint value) || value == 0 || value >> 24 >= 224)
            {
                status.Text = "Enter a unicast IPv4 address.";
                return;
            }
            bool exists = saved.Contains(ip);
            if (!exists) saved.Add(ip);
            Refresh(ip);
            address.Clear();
            status.Text = exists ? $"Printer {ip} is already installed." : $"Printer {ip} added.";
        };
        remove.Click += (_, _) =>
        {
            if (printers.SelectedItem is not InstalledPrinter printer) return;
            saved.Remove(printer.Address);
            Refresh(null);
            status.Text = $"Printer {printer.Address} removed from this PC.";
        };
        print.Click += (_, _) =>
        {
            if (printers.SelectedItem is not InstalledPrinter printer) return;
            var page = TopologyPrinter.PrintTestPage(topology, source, printer.Address, out string error);
            status.Text = page == null ? error : $"Job {page.Number} completed on {page.Printer}.";
        };
        Refresh(null);
        if (saved.Count == 0) status.Text = "No printers installed.";
        dialog.Show();
    }

    internal static void AddPrinterTabs(Window owner, TabControl tabs, NetworkTopologyData topology, TopologyDevice printer)
    {
        var jobs = new ListBox();
        var pages = new ListBox { MinWidth = 150 };
        var preview = new TextBlock
        {
            TextWrapping = TextWrapping.Wrap, Margin = new Thickness(28), FontSize = 17,
            Text = "Printed pages appear here."
        };
        var sheet = new Border
        {
            Background = Brushes.White, BorderBrush = Brushes.LightGray, BorderThickness = new Thickness(1),
            Margin = new Thickness(12), MinHeight = 240, Child = preview
        };
        var tray = new DockPanel { Margin = new Thickness(10) };
        DockPanel.SetDock(pages, Dock.Left);
        tray.Children.Add(pages);
        tray.Children.Add(new ScrollViewer { Content = sheet });
        tabs.Items.Add(new TabItem { Header = "Print Queue", Content = jobs });
        tabs.Items.Add(new TabItem { Header = "Output Tray", Content = tray });

        pages.SelectionChanged += (_, _) =>
        {
            preview.Text = pages.SelectedItem is TopologyPrinter.Page page
                ? $"Printer Test Page\n\nPrinter   {page.Printer}\nAddress   {page.Address}\nSource PC   {page.Source}\nJob   {page.Number}\nPrinted   {page.PrintedAt:g}"
                : "Printed pages appear here.";
        };
        pages.ItemTemplate = PageTemplate();
        long last = 0;
        var timer = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(500) };
        timer.Tick += (_, _) =>
        {
            var output = TopologyPrinter.Output(topology, printer);
            if (output.Count == 0 || output[^1].Number == last) return;
            last = output[^1].Number;
            jobs.Items.Clear();
            foreach (var page in output)
                jobs.Items.Add($"Job {page.Number}  •  {page.Source}  •  Completed");
            pages.ItemsSource = output;
            pages.SelectedIndex = output.Count - 1;
        };
        timer.Start();
        owner.Closed += (_, _) => timer.Stop();
    }

    private static DataTemplate PageTemplate()
    {
        var text = new FrameworkElementFactory(typeof(TextBlock));
        text.SetBinding(TextBlock.TextProperty, new System.Windows.Data.Binding(nameof(TopologyPrinter.Page.Number)) { StringFormat = "Test page {0}" });
        return new DataTemplate { VisualTree = text };
    }
}
