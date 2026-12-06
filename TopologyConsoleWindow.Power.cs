using System;
using System.Linq;
using System.Collections.Generic;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Threading;

namespace CertExamStudio_V2._0;
public sealed partial class TopologyConsoleWindow
{
    internal static void StartAllDevices(NetworkTopologyData topology, Action? changed)
    {
        foreach(var device in topology.Devices.Where(d => TopologyDevicePower.Supported(d) && !d.PoweredOn).ToArray())
        {
            var console = FindOpen(topology, device.Id, directOnly: true);
            if(console != null)
            {
                console.SetDevicePower(true);
                continue;
            }
            // Keep power-on independent of whether a console is visible.
            // Match the existing background boot completion used when a console closes.
            var engine = new TopologyCliEngine(device, topology);
            engine.BeginPowerOn();
            int generation = device.PowerGeneration;
            var timer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(3) };
            timer.Tick += (_, _) =>
            {
                timer.Stop();
                if(topology.Devices.Contains(device) && device.PoweredOn &&
                    device.PowerGeneration == generation && engine.BootInProgress)
                {
                    engine.FinishBoot();
                    changed?.Invoke();
                }
            };
            timer.Start();
        }
    }
    private TopologyDevice? _powerDevice;
    private bool _waitingForOtherBoot;
    private Window? _physicalWindow=null;
    public void ShowPhysicalDevice()
    {
        if(_deviceTabs==null||_physicalTab==null||_standaloneRemote)return;
        _deviceTabs.SelectedItem=_physicalTab;
        if(WindowState==WindowState.Minimized)WindowState=WindowState.Normal;
        Activate();RefreshDeviceConfigState();
    }
    private UIElement CreatePhysicalTab()
    {
        var device=_consoleDevice;
        var root=new StackPanel {Margin=new Thickness(22)};
        root.Children.Add(new TextBlock {Text="Physical — "+device.Name,FontSize=24,FontWeight=FontWeights.SemiBold});
        bool modular=TopologyConnectionRules.ModularRouter(device.ComponentModel);
        if(modular)root.Children.Add(new TextBlock {Text=TopologyConnectionRules.RouterLabel(device.ComponentModel),FontSize=16});
        var face=new WrapPanel {Background=new SolidColorBrush(Color.FromRgb(40,46,52)),Margin=new Thickness(0,18,0,18)};
        void RefreshJacks()
        {
            face.Children.Clear();
            foreach(string port in device.Interfaces.Where(p=>!p.StartsWith("Loopback",StringComparison.OrdinalIgnoreCase)))
            {
            var jack=new StackPanel {Margin=new Thickness(12)};
            jack.Children.Add(new Border {Width=42,Height=28,Background=Brushes.Black,BorderBrush=Brushes.Silver,BorderThickness=new Thickness(3)});
            jack.Children.Add(new TextBlock {Text=port,Foreground=Brushes.White,Margin=new Thickness(0,5,0,0)});face.Children.Add(jack);
            }
            if(!modular)return;
            for(int slot=0;slot<5;slot++)
            {
                if(TopologyConnectionRules.SerialCards(device.ComponentModel,slot).Length==0)continue;
                string label=slot==4?"NM slot 1":$"WAN slot {slot}";
                string? card=device.SerialCards.GetValueOrDefault(slot);
                var bay=new Border
                {
                    Width=slot==4?156:112, MinHeight=52, Margin=new Thickness(8,10,8,10),
                    Padding=new Thickness(6), BorderThickness=new Thickness(2),
                    BorderBrush=Brushes.Silver, Background=card==null?Brushes.Black:Brushes.DarkSlateGray
                };
                var details=new StackPanel();
                details.Children.Add(new TextBlock {Text=label,Foreground=Brushes.White,FontWeight=FontWeights.SemiBold});
                details.Children.Add(new TextBlock {Text=card??"Empty",Foreground=Brushes.White});
                bay.Child=details;
                face.Children.Add(bay);
            }
        }
        RefreshJacks();
        root.Children.Add(face);
        var status=new TextBlock {FontSize=16,Margin=new Thickness(0,0,0,12)};root.Children.Add(status);
        var power=new Button {Content="Power On",HorizontalAlignment=HorizontalAlignment.Left,Padding=new Thickness(22,10,22,10)};root.Children.Add(power);
        if(modular && _linkedTopology is { } topology)
        {
            root.Children.Add(new TextBlock {Text="Serial cards — power off to install or remove",Margin=new Thickness(0,14,0,6)});
            for(int slot=0;slot<5;slot++)
            {
                int currentSlot=slot;
                var supported=TopologyConnectionRules.SerialCards(device.ComponentModel,slot);
                if(supported.Length==0)continue;
                var row=new StackPanel {Orientation=Orientation.Horizontal,Margin=new Thickness(0,3,0,3)};
                row.Children.Add(new TextBlock {Text=slot==4?"NM slot 1":$"WAN slot {slot}",Width=100,VerticalAlignment=VerticalAlignment.Center});
                var choices=new ComboBox {Width=130,ItemsSource=new[]{"Empty"}.Concat(supported),
                    SelectedItem=device.SerialCards.GetValueOrDefault(slot)??"Empty"};
                row.Children.Add(choices);
                var apply=new Button {Content="Apply card",Margin=new Thickness(8,0,0,0)};
                row.Children.Add(apply);
                apply.Click+=(_,_)=>RunTerminalAction("Change serial card",()=>
                {
                    string card=(string)choices.SelectedItem;
                    var error=TopologyConnectionRules.SetSerialCard(topology,device,currentSlot,card=="Empty"?"":card);
                    if(error!=null){MessageBox.Show(this,error,"Physical device");return;}
                    RefreshJacks();
                    _configurationChanged?.Invoke();
                    NotifyPeerConsoles();
                    RefreshDeviceConfigState();
                });
                _configRefreshers.Add(()=>apply.IsEnabled=choices.IsEnabled=!device.PoweredOn&&!_context.CanReturn&&_remoteSession==null);
                root.Children.Add(row);
            }
        }
        root.Children.Add(new TextBlock {Text="Power-on loads startup configuration. Save running configuration to NVRAM before powering off to retain your changes.",TextWrapping=TextWrapping.Wrap,Margin=new Thickness(0,16,0,0)});
        power.Click+=(_,_)=>RunTerminalAction("Physical power switch",()=>{SetDevicePower(!device.PoweredOn);RefreshDeviceConfigState();});
        _configRefreshers.Add(()=>
        {
            status.Text="State: "+(!device.PoweredOn?"Powered off":device.Cli.IsBooting?"Booting":"Powered on");
            power.Content=device.PoweredOn?"Power Off":"Power On";
            power.IsEnabled=!_context.CanReturn&&_remoteSession==null;
        });
        return new ScrollViewer {Content=root,VerticalScrollBarVisibility=ScrollBarVisibility.Auto};
    }
    private void SetDevicePower(bool on)
    {
        if(_powerDevice==null||_standaloneRemote)return;
        if(_context.CanReturn || _remoteSession!=null){MessageBox.Show(this,"Return to the local console before operating its power switch.","Physical device");return;}
        if(on)
        {
            if(_powerDevice.PoweredOn)return;
            _awaitingBootReturn=false;_initialSetupStep=0;_cli.BeginPowerOn();
            _terminal.AppendText("\nPower switch: ON\n");StartBoot();
        }
        else
        {
            if(!_powerDevice.PoweredOn)return;
            CancelTerminalBatch();++_physicalPingGeneration;_physicalPingStop?.Cancel();_pingTimer?.Stop();_pingTimer=null;
            _bootTimer?.Stop();_bootTimer=null;_awaitingBootReturn=false;_initialSetupStep=0;
            _cli.PowerOff();_terminal.IsReadOnly=true;
            _terminal.AppendText("\nPower switch: OFF\nDevice is powered off.\n");_inputStart=_terminal.Text.Length;MoveEnd();
        }
        _configurationChanged?.Invoke();NotifyPeerConsoles();
    }
}
