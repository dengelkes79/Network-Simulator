using System;
using System.Linq;
using System.Windows;
using System.Windows.Controls;

namespace CertExamStudio_V2._0;

// Explicit simulation actions are separate from the passive capture viewer.
internal sealed class TopologySimulationControls : Window
{
    private sealed record BfdPort(TopologyDevice Device, string Port)
    {
        public string Label => Device.DisplayHostname + " / " + Port;
    }

    internal TopologySimulationControls(NetworkTopologyData topology)
    {
        Title="Simulation controls";Width=520;Height=630;WindowStartupLocation=WindowStartupLocation.CenterOwner;
        var panel=new StackPanel {Margin=new Thickness(18)};
        Content = new ScrollViewer { Content = panel, VerticalScrollBarVisibility = ScrollBarVisibility.Auto };
        panel.Children.Add(new TextBlock {Text="EIGRP transport speed",Margin=new Thickness(0,0,0,6)});
        var speed=new ComboBox {ItemsSource=new[]{"Normal (350 ms)","Slow (1750 ms)","Debug (3500 ms)"},
            SelectedIndex=TopologyEigrpRouting.GetTransportInterval(topology) switch {>=3500=>2,>=1750=>1,_=>0}};
        panel.Children.Add(speed);
        speed.SelectionChanged+=(_,_)=>TopologyEigrpRouting.SetTransportInterval(topology,speed.SelectedIndex switch {2=>3500,1=>1750,_=>350});
        panel.Children.Add(new TextBlock {Text="Hello fault injection (Visual Studio debugger only)",Margin=new Thickness(0,18,0,6)});
        var target=new TextBox {Text="172.20.23.2",ToolTip="EIGRP neighbor IPv4 address"};panel.Children.Add(target);
        var bilateral=new CheckBox {Content="Bidirectional link fault",Margin=new Thickness(0,8,0,8)};panel.Children.Add(bilateral);
        var status=new TextBlock {Text=System.Diagnostics.Debugger.IsAttached?"Select an action to change the simulation.":"Requires Visual Studio debugger"};
        var actions=new StackPanel {Orientation=Orientation.Horizontal};panel.Children.Add(actions);
        foreach(bool suppress in new[]{true,false})
        {
            bool enabled=suppress;
            var button=new Button {Content=enabled?"Suppress Hellos":"Restore Hellos",Margin=new Thickness(0,0,8,8),Padding=new Thickness(8,4,8,4),IsEnabled=System.Diagnostics.Debugger.IsAttached};
            button.Click+=(_,_)=>
            {
                if(!System.Diagnostics.Debugger.IsAttached)return;
                if(!TopologyStaticRouting.ParseIp(target.Text.Trim(),out uint hop)){status.Text="Enter a valid IPv4 address.";return;}
                TopologyEigrpRouting.SetHelloSuppression(topology,hop,enabled,bilateral.IsChecked==true);
                status.Text=enabled?"Hello loss ON":"Hello loss OFF";
            };
            actions.Children.Add(button);
        }
        panel.Children.Add(status);
        panel.Children.Add(new TextBlock {Text="BFD control packet loss",Margin=new Thickness(0,16,0,6)});
        var ports = new ComboBox
        {
            ItemsSource = topology.Devices.SelectMany(device => device.Cli.Running
                .Where(port => port.Value.BfdInterval > 0)
                .Select(port => new BfdPort(device, port.Key))).ToArray(),
            DisplayMemberPath = nameof(BfdPort.Label)
        };
        panel.Children.Add(ports);
        var bfdActions = new StackPanel { Orientation = Orientation.Horizontal };
        panel.Children.Add(bfdActions);
        var bfdSummary = new TextBlock { Margin = new Thickness(8), TextWrapping = TextWrapping.Wrap };
        panel.Children.Add(new GroupBox { Header = "Active BFD transmit suppressions", Content = bfdSummary });

        void ShowBfdSummary()
        {
            var active = topology.Devices
                .SelectMany(device => device.Cli.Running
                    .Where(port => TopologyBfd.IsTransmitSuppressed(topology, device, port.Key))
                    .Select(port => $"{device.DisplayHostname} / {port.Key}  |  VRF " +
                        (port.Value.Vrf.Length == 0 ? "Global" : port.Value.Vrf)))
                .OrderBy(label => label, StringComparer.OrdinalIgnoreCase)
                .ToArray();
            bfdSummary.Text = active.Length == 0 ? "No active suppressions." : string.Join("\n", active);
        }

        var bfdStatus = new TextBlock { Margin = new Thickness(8), TextWrapping = TextWrapping.Wrap };
        void ShowBfdStatus()
        {
            if (ports.SelectedItem is not BfdPort selected)
            {
                bfdStatus.Text = "Select a BFD interface to view its settings.";
                return;
            }

            if (!selected.Device.Cli.Running.TryGetValue(selected.Port, out var config) || config.BfdInterval == 0)
            {
                bfdStatus.Text = selected.Label + "\nBFD is disabled on this interface.";
                return;
            }

            string vrf = config.Vrf.Length == 0 ? "Global" : config.Vrf;
            string transmit = TopologyBfd.IsTransmitSuppressed(topology, selected.Device, selected.Port)
                ? "Suppressed" : "Enabled";
            bfdStatus.Text = $"{selected.Label}  |  VRF {vrf}\n" +
                $"BFD transmit: {transmit}\n" +
                $"Configured transmit interval: {config.BfdInterval} ms\n" +
                $"Configured minimum receive interval: {config.BfdMinReceive} ms\n" +
                $"Configured detection multiplier: {config.BfdMultiplier}";
        }
        ports.SelectionChanged += (_, _) => ShowBfdStatus();
        Activated += (_, _) =>
        {
            ShowBfdSummary();
            ShowBfdStatus();
        };
        ShowBfdSummary();
        ShowBfdStatus();
        foreach (bool suppress in new[] { true, false })
        {
            var button = new Button
            {
                Content = suppress ? "Suppress BFD transmit" : "Restore BFD transmit",
                Margin = new Thickness(0, 8, 8, 8)
            };
            button.Click += (_, _) =>
            {
                if (ports.SelectedItem is not BfdPort selected) return;
                TopologyBfd.SetTransmitLoss(topology, selected.Device, selected.Port, suppress);
                ShowBfdSummary();
                ShowBfdStatus();
            };
            bfdActions.Children.Add(button);
        }
        panel.Children.Add(new GroupBox { Header = "Current BFD settings", Content = bfdStatus });
    }
}
