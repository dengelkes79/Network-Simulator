using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;

namespace CertExamStudio_V2._0;

public sealed partial class TopologyConsoleWindow
{
    private readonly TopologyDevice _consoleDevice;
    private TextBlock? _deviceIdentity, _configStatus, _configFeedback;
    private TextBox? _displayNameEdit, _hostnameEdit, _configOutput;
    private ListBox? _configNavigation;
    private TabControl? _deviceTabs;
    private TabItem? _physicalTab;
    private ContentControl? _configPage;
    private readonly List<Button> _configReadyButtons=new();
    private readonly Dictionary<string,FrameworkElement> _configPages=new();
    private readonly List<Action> _configRefreshers=new();
    private bool _configRefreshing, _configApplying, _configSelected;

    private string ConsoleIdentityCaption()=>_consoleDevice.Name==_cli.Hostname
        ?_consoleDevice.Name:_consoleDevice.Name+" ["+_cli.Hostname+"]";

    private bool ConfigIdle=>!_standaloneRemote&&_context.DeviceId==_deviceId&&_remoteSession==null&&
        !_awaitingBootReturn&&!_waitingForOtherBoot&&_initialSetupStep==0&&!AwaitingSecret&&
        !_context.LoggingIn&&!_cli.AwaitingConfirmation&&!_cli.AwaitingMotdBanner&&
        _pasteCommands.Count==0&&!_pumpingPaste&&_pingTimer==null&&!_traceRunning&&Current.Length==0;
    private bool ConfigCliReady=>ConfigIdle&&!_configApplying&&_cli.LocalConfigBlockReason.Length==0;

    private UIElement CreateDeviceConsoleBody()
    {
        if(_standaloneRemote||!TopologyDevicePower.Supported(_consoleDevice))return _terminal;
        var host=new DockPanel();
        _deviceIdentity=new TextBlock {Margin=new Thickness(10,5,10,5),TextWrapping=TextWrapping.Wrap};
        DockPanel.SetDock(_deviceIdentity,Dock.Top);host.Children.Add(_deviceIdentity);
        var tabs=new TabControl();_deviceTabs=tabs;
        var cliTab=new TabItem {Header="CLI",Content=_terminal};
        var configTab=new TabItem {Header="Config",Content=CreateDeviceConfigPanel()};
        _physicalTab=new TabItem {Header="Physical",Content=CreatePhysicalTab()};
        tabs.Items.Add(_physicalTab);tabs.Items.Add(configTab);tabs.Items.Add(cliTab);tabs.SelectedItem=cliTab;
        tabs.SelectionChanged+=(_,e)=>
        {
            if(e.Source!=tabs)return;
            _configSelected=tabs.SelectedItem==configTab;
            RefreshDeviceConfigState();
            if(_configSelected)SyncConfigConsole();
            if(tabs.SelectedItem==cliTab)Dispatcher.BeginInvoke(new Action(()=>_terminal.Focus()));
        };
        host.Children.Add(tabs);RefreshDeviceConfigState();return host;
    }

    private UIElement CreateDeviceConfigPanel()
    {
        var root=new Grid {Margin=new Thickness(8)};
        root.RowDefinitions.Add(new RowDefinition {Height=GridLength.Auto});
        root.RowDefinitions.Add(new RowDefinition {Height=new GridLength(1,GridUnitType.Star),MinHeight=100});
        root.RowDefinitions.Add(new RowDefinition {Height=new GridLength(5)});
        root.RowDefinitions.Add(new RowDefinition {Height=new GridLength(180),MinHeight=85});
        var status=new StackPanel();
        _configStatus=new TextBlock {TextWrapping=TextWrapping.Wrap,Margin=new Thickness(2,0,2,4)};
        _configFeedback=new TextBlock {TextWrapping=TextWrapping.Wrap,Foreground=Brushes.DarkRed,Margin=new Thickness(2,0,2,4)};
        status.Children.Add(_configStatus);status.Children.Add(_configFeedback);root.Children.Add(status);
        var settings=new Grid();settings.ColumnDefinitions.Add(new ColumnDefinition {Width=new GridLength(180)});settings.ColumnDefinitions.Add(new ColumnDefinition {Width=new GridLength(1,GridUnitType.Star)});
        Grid.SetRow(settings,1);root.Children.Add(settings);
        _configNavigation=new ListBox {Margin=new Thickness(0,0,8,0)};
        _configPage=new ContentControl();Grid.SetColumn(_configPage,1);
        settings.Children.Add(_configNavigation);settings.Children.Add(_configPage);
        void Page(string key,string label,FrameworkElement page)
        {
            _configPages[key]=page;
            _configNavigation.Items.Add(new ListBoxItem {Content=label,Tag=key,Padding=new Thickness(5)});
        }
        Page("global","Global Settings",CreateGlobalConfigPage());
        foreach(string port in _consoleDevice.Interfaces.Concat(_consoleDevice.Cli.Running.Keys).Distinct(StringComparer.OrdinalIgnoreCase))
            Page(port,port,CreateInterfaceConfigPage(port));
        _configNavigation.SelectionChanged+=(_,_)=>
        {
            if(_configNavigation.SelectedItem is ListBoxItem item&&_configPages.TryGetValue((string)item.Tag,out var page))_configPage.Content=page;
            RefreshDeviceConfigState();
        };
        _configNavigation.SelectedIndex=0;
        var consoleHost=new DockPanel();Grid.SetRow(consoleHost,3);root.Children.Add(consoleHost);
        var heading=new DockPanel {Margin=new Thickness(0,8,0,4)};DockPanel.SetDock(heading,Dock.Top);consoleHost.Children.Add(heading);
        heading.Children.Add(new TextBlock {Text="CLI console (read-only)",TextWrapping=TextWrapping.Wrap,FontWeight=FontWeights.SemiBold,VerticalAlignment=VerticalAlignment.Center});
        _configOutput=new TextBox {IsReadOnly=true,AcceptsReturn=true,TextWrapping=TextWrapping.NoWrap,FontFamily=new FontFamily("Consolas"),FontSize=12,VerticalScrollBarVisibility=ScrollBarVisibility.Auto,HorizontalScrollBarVisibility=ScrollBarVisibility.Auto};
        var splitter=new GridSplitter {Height=5,HorizontalAlignment=HorizontalAlignment.Stretch,VerticalAlignment=VerticalAlignment.Stretch,ResizeDirection=GridResizeDirection.Rows,ResizeBehavior=GridResizeBehavior.PreviousAndNext,Background=Brushes.LightGray};
        Grid.SetRow(splitter,2);root.Children.Add(splitter);
        consoleHost.Children.Add(_configOutput);
        _configOutput.Background=_terminal.Background;_configOutput.Foreground=_terminal.Foreground;
        _terminal.TextChanged+=(_,_)=>SyncConfigConsole();
        _configOutput.Loaded+=(_,_)=>_configOutput.ScrollToEnd();SyncConfigConsole();
        return root;
    }

    private TextBox ConfigField(StackPanel panel,string label,string value)
    {
        panel.Children.Add(new TextBlock {Text=label,Margin=new Thickness(0,7,0,3)});
        var edit=new TextBox {Text=value,MaxLength=63,Padding=new Thickness(4)};panel.Children.Add(edit);return edit;
    }
    private void AutoConfigText(TextBox edit,Func<string> read,Func<bool> apply,bool live=true,Func<bool>? enabled=null)
    {
        bool dirty=false;
        edit.TextChanged+=(_,_)=>{if(!_configRefreshing)dirty=true;};
        void Commit()
        {
            if(_configRefreshing||_configApplying||!dirty)return;
            if(edit.Text.Trim()==read()){dirty=false;return;}
            if(live&&!ConfigCliReady){ConfigMessage("Finish startup or the pending CLI operation before applying this edit.");return;}
            if(apply())dirty=false;
            RefreshDeviceConfigState();
        }
        edit.LostKeyboardFocus+=(_,_)=>RunTerminalAction("Apply Config field",Commit);
        edit.PreviewKeyDown+=(_,e)=>{if(e.Key==Key.Enter){e.Handled=true;RunTerminalAction("Apply Config field",Commit);}};
        _configRefreshers.Add(()=>
        {
            edit.IsEnabled=(!live||ConfigCliReady)&&(enabled?.Invoke()??true);
            if(dirty&&edit.Text.Trim()==read())dirty=false;
            if(!dirty&&!edit.IsKeyboardFocusWithin)edit.Text=read();
        });
    }
    private void ConfigButton(Panel panel,string title,Action action,Func<bool>? enabled=null)
    {
        var button=new Button {Content=title,Padding=new Thickness(8,4,8,4),Margin=new Thickness(0,6,7,4)};
        _configReadyButtons.Add(button);panel.Children.Add(button);
        _configRefreshers.Add(()=>button.IsEnabled=ConfigCliReady&&(enabled?.Invoke()??true));
        button.Click+=(_,_)=>RunTerminalAction(title,()=>{if(!ConfigCliReady)return;action();RefreshDeviceConfigState();});
    }
    private static ScrollViewer ConfigScroll(StackPanel panel)=>new() {Content=panel,VerticalScrollBarVisibility=ScrollBarVisibility.Auto};

    private FrameworkElement CreateGlobalConfigPage()
    {
        var panel=new StackPanel {Margin=new Thickness(5)};
        panel.Children.Add(new TextBlock {Text="Global Settings",FontSize=18,FontWeight=FontWeights.SemiBold});
        panel.Children.Add(new TextBlock {Text="Press Enter or leave a field to apply. Display Name and CLI Hostname are independent.",TextWrapping=TextWrapping.Wrap,Margin=new Thickness(0,6,0,0)});
        _displayNameEdit=ConfigField(panel,"Display Name",_consoleDevice.Name);
        AutoConfigText(_displayNameEdit,()=>_consoleDevice.Name,ApplyConfigDisplayName,false);
        _hostnameEdit=ConfigField(panel,"CLI Hostname",_cli.Hostname);
        AutoConfigText(_hostnameEdit,()=>_cli.Hostname,()=>
        {
            string name=_hostnameEdit.Text.Trim();
            if(!TopologyDeviceConfigCommands.ValidHostname(name)){ConfigMessage("Use 1 to 63 letters, digits, hyphens or underscores for the hostname.");return false;}
            return RunDeviceConfigCommands(new[]{"hostname "+name},true);
        });
        void Row(string title,Action<WrapPanel> add)
        {
            var row=new WrapPanel();row.Children.Add(new TextBlock {Text=title,Width=110,VerticalAlignment=VerticalAlignment.Center});add(row);panel.Children.Add(row);
        }
        Row("NVRAM",row=>
        {
            ConfigButton(row,"Erase…",()=>
            {
                if(MessageBox.Show(this,"Erase startup configuration? Running configuration stays active.","Erase NVRAM",MessageBoxButton.YesNo,MessageBoxImage.Question)!=MessageBoxResult.Yes)return;
                bool ok=_cli.EraseLocalStartup(out string transcript);RecordConfigOperation(transcript,ok);
            });
            ConfigButton(row,"Save Startup",()=>RunDeviceConfigCommands(new[]{"copy running-config startup-config"},false));
        });
        Row("Startup Config",row=>
        {
            ConfigButton(row,"Load…",LoadStartupConfig);
            ConfigButton(row,"Export…",()=>ExportConfiguration(true));
            ConfigButton(row,"View Startup",()=>RunDeviceConfigCommands(new[]{"show startup-config"},false));
        });
        Row("Running Config",row=>
        {
            ConfigButton(row,"Export…",()=>ExportConfiguration(false));
            ConfigButton(row,"Merge…",ImportRunningConfig);
            ConfigButton(row,"View Running",()=>RunDeviceConfigCommands(new[]{"show running-config"},false));
        });
        panel.Children.Add(new TextBlock {Text="Device: "+_consoleDevice.Kind+"   Model: "+_consoleDevice.ComponentModel+"\nID: "+_deviceId,TextWrapping=TextWrapping.Wrap,Margin=new Thickness(0,8,0,0)});
        return ConfigScroll(panel);
    }
    private bool ApplyConfigDisplayName()
    {
        string name=_displayNameEdit!.Text.Trim();
        if(name.Length==0||name.Any(char.IsControl)){ConfigMessage("Enter a display name without control characters.");return false;}
        if(_linkedTopology?.Devices.Any(d=>d.Id!=_deviceId&&d.Name.Equals(name,StringComparison.OrdinalIgnoreCase))==true)
        {ConfigMessage("Another device already has that display name.");return false;}
        _consoleDevice.Name=name;_consoleDevice.UseDisplayName=true;ConfigMessage("");_configurationChanged?.Invoke();return true;
    }

    private FrameworkElement CreateInterfaceConfigPage(string port)
    {
        var panel=new StackPanel {Margin=new Thickness(5)};
        panel.Children.Add(new TextBlock {Text=port,TextWrapping=TextWrapping.Wrap,FontSize=18,FontWeight=FontWeights.SemiBold});
        TopologyCliInterface Nic()=>_consoleDevice.Cli.Running.GetValueOrDefault(port)??new();
        var state=new TextBlock {TextWrapping=TextWrapping.Wrap,Margin=new Thickness(0,6,0,6)};panel.Children.Add(state);
        var on=new CheckBox {Content="Port On",Margin=new Thickness(0,3,0,6)};panel.Children.Add(on);
        _configRefreshers.Add(()=>
        {
            on.IsEnabled=ConfigCliReady&&TopologyDeviceConfigCommands.KnownPort(_consoleDevice,port);on.IsChecked=Nic().AdminUp;
            bool up=_consoleDevice.PoweredOn&&!_consoleDevice.Cli.IsBooting&&Nic().AdminUp&&
                (port.StartsWith("Loopback",StringComparison.OrdinalIgnoreCase)||_linkedTopology!=null&&(port.StartsWith("Vlan",StringComparison.OrdinalIgnoreCase)?TopologyVlans.SviUp(_linkedTopology,_consoleDevice,port):TopologyLinkRuntime.IsOperational(_linkedTopology,_consoleDevice,port)));
            state.Text="Administrative: "+(Nic().AdminUp?"On":"Off")+"   Link: "+(up?"Up":"Down")+"\nMAC: "+_consoleDevice.MacAddressFor(port);
        });
        on.Click+=(_,_)=>RunTerminalAction("Set interface state",()=>
        {
            if(!_configRefreshing&&ConfigCliReady)RunDeviceConfigCommands(new[]{"interface "+port,on.IsChecked==true?"no shutdown":"shutdown"},true);
            RefreshDeviceConfigState();
        });
        if(TopologyDeviceConfigCommands.NexusEthernet(_consoleDevice,port))
        {
            var routed=new CheckBox {Content="Routed Port (no switchport)",Margin=new Thickness(0,0,0,6)};panel.Children.Add(routed);
            _configRefreshers.Add(()=>{routed.IsEnabled=ConfigCliReady&&TopologyDeviceConfigCommands.KnownPort(_consoleDevice,port);routed.IsChecked=Nic().RoutedPort;});
            panel.Children.Add(new TextBlock {Text="Changing port mode clears IPv4 settings and OSPF/IS IS interface bindings, following the Nexus CLI behavior.",TextWrapping=TextWrapping.Wrap,Margin=new Thickness(0,0,0,6)});
            routed.Click+=(_,_)=>RunTerminalAction("Set Nexus port mode",()=>
            {
                if(!_configRefreshing&&ConfigCliReady)RunDeviceConfigCommands(new[]{"interface "+port,routed.IsChecked==true?"no switchport":"switchport"},true);
                RefreshDeviceConfigState();
            });
        }
        string Address()=>Nic().Address=="unassigned"?"":Nic().Address;
        var address=ConfigField(panel,"IPv4 Address",Address());
        var mask=ConfigField(panel,"Subnet Mask",Nic().Mask);
        bool CanAddress()=>TopologyDeviceConfigCommands.SupportsAddress(_consoleDevice,port);
        bool ApplyAddress()
        {
            string ip=address.Text.Trim(),bits=mask.Text.Trim();
            if(ip==Address()&&bits==Nic().Mask)return true;
            var commands=TopologyDeviceConfigCommands.Address(_consoleDevice,port,ip,bits,out string error);
            if(error.Length>0){ConfigMessage(port+": "+error);return false;}
            return RunDeviceConfigCommands(commands,true);
        }
        AutoConfigText(address,Address,ApplyAddress,true,CanAddress);
        AutoConfigText(mask,()=>Nic().Mask,ApplyAddress,true,CanAddress);
        var actions=new WrapPanel();panel.Children.Add(actions);
        ConfigButton(actions,"Remove IPv4",()=>
        {
            if(RunDeviceConfigCommands(new[]{"interface "+port,"no ip address"},true))
            {address.Text="";mask.Text="";}
        },CanAddress);
        panel.Children.Add(new TextBlock {Text="IPv4 edits apply when both fields are complete. Removing an address is explicit. Nexus Ethernet requires Routed Port; Layer 2 switches use VLAN interfaces. Speed and duplex editing are outside this increment.",TextWrapping=TextWrapping.Wrap,Margin=new Thickness(0,6,0,0)});
        return ConfigScroll(panel);
    }

    private void SyncConfigConsole()
    {
        if(_configOutput==null)return;
        _configOutput.Text=_terminal.Text;_configOutput.ScrollToEnd();
    }
    private void ExportConfiguration(bool startup)
    {
        string config=_cli.ExportLocalConfiguration(startup);
        if(config.Length==0){ConfigMessage("Startup configuration is not present.");return;}
        var dialog=new Microsoft.Win32.SaveFileDialog {Title="Export "+(startup?"startup":"running")+" configuration",Filter="Configuration (*.cfg)|*.cfg|Text files (*.txt)|*.txt|All files (*.*)|*.*",FileName=_cli.LocalConfigurationFileName(startup)};
        if(dialog.ShowDialog(this)==true){File.WriteAllText(dialog.FileName,config);ConfigMessage("Configuration exported.");}
    }
    private void LoadStartupConfig()
    {
        var dialog=new Microsoft.Win32.OpenFileDialog {Title="Replace startup configuration (running stays active)",Filter="Cisco configuration (*.txt;*.cfg;*.conf)|*.txt;*.cfg;*.conf|All files (*.*)|*.*"};
        if(dialog.ShowDialog(this)!=true)return;
        if(new FileInfo(dialog.FileName).Length>1024*1024){ConfigMessage("Configuration files must be 1 MB or smaller.");return;}
        bool ok=_cli.LoadLocalStartup(File.ReadAllText(dialog.FileName),out string transcript);
        RecordConfigOperation(transcript,ok);
    }
    private void RecordConfigOperation(string transcript,bool success)
    {
        _terminal.AppendText("\n"+transcript+"\n");AppendPrompt();ConfigMessage(success?transcript:transcript.Split('\n').FirstOrDefault(x=>x.StartsWith('%'))??transcript);
        _configurationChanged?.Invoke();NotifyPeerConsoles();RefreshDeviceConfigState();
    }
    private void ImportRunningConfig()
    {
        var dialog=new Microsoft.Win32.OpenFileDialog {Title="Merge Cisco text into running configuration",Filter="Cisco configuration (*.txt;*.cfg;*.conf)|*.txt;*.cfg;*.conf|All files (*.*)|*.*"};
        if(dialog.ShowDialog(this)!=true)return;
        if(new FileInfo(dialog.FileName).Length>1024*1024){ConfigMessage("Configuration files must be 1 MB or smaller.");return;}
        var commands=_cli.PrepareLocalConfigImport(File.ReadAllText(dialog.FileName),out string error);
        if(error.Length>0){ConfigMessage(error);return;}
        bool success=RunDeviceConfigCommands(commands,true);
        if(success)ConfigMessage("Imported into running configuration. Use Save Startup to retain it after reload.");
        else ConfigMessage((_configFeedback?.Text??"")+" Import stopped at the first rejected command; earlier commands remain applied. Review the read-only console.");
    }

    private void ConfigMessage(string message){if(_configFeedback!=null)_configFeedback.Text=message;}
    private bool RunDeviceConfigCommands(IEnumerable<string> commands,bool configuration)
    {
        if(!ConfigCliReady){ConfigMessage("Finish the pending CLI operation before editing Config.");return false;}
        _configApplying=true;
        try
        {
            bool success=_cli.ExecuteLocalConfigAction(commands,configuration,out string transcript);
            _terminal.AppendText("\n"+transcript+"\n");AppendPrompt();
            ConfigMessage(success?"":transcript.Split('\n').FirstOrDefault(x=>x.StartsWith('%'))??"Configuration change failed.");
            _configurationChanged?.Invoke();NotifyPeerConsoles();return success;
        }
        finally {_configApplying=false;}
    }

    private void RefreshDeviceConfigState()
    {
        if(_deviceIdentity==null||_configRefreshing||_configApplying)return;
        // Selecting Config is an alternative to pressing Return after boot, not a boot bypass.
        if(_configSelected&&_awaitingBootReturn&&_consoleDevice.PoweredOn&&!_cli.BootInProgress&&!_consoleDevice.Cli.IsBooting)
        {
            _awaitingBootReturn=false;_cli.AcknowledgeBootReturn();
            _terminal.AppendText("\nConsole opened through Config.\n");AppendPrompt();
        }
        _configRefreshing=true;
        try
        {
            _deviceIdentity.Text="Topology: "+_consoleDevice.Name+"    CLI: "+_cli.Hostname;UpdateLoggingTitle();
            // Add newly created CLI interfaces without replacing existing pages or their pending edits.
            foreach(string port in _consoleDevice.Interfaces.Concat(_consoleDevice.Cli.Running.Keys).Distinct(StringComparer.OrdinalIgnoreCase).ToArray())
                if(!_configPages.ContainsKey(port))
                {_configPages[port]=CreateInterfaceConfigPage(port);_configNavigation?.Items.Add(new ListBoxItem {Content=port,Tag=port,Padding=new Thickness(5)});}
            if(_configNavigation!=null&&TopologyConnectionRules.ModularRouter(_consoleDevice.ComponentModel))
            {
                foreach(var item in _configNavigation.Items.OfType<ListBoxItem>())
                {
                    if(item.Tag is not string port||!TopologyConnectionRules.IsSerial(port))continue;
                    item.Visibility=_consoleDevice.Interfaces.Contains(port)?Visibility.Visible:Visibility.Collapsed;
                    if(item.IsSelected&&item.Visibility==Visibility.Collapsed)_configNavigation.SelectedIndex=0;
                }
            }
            foreach(var refresh in _configRefreshers.ToArray())refresh();
            if(_configStatus!=null)_configStatus.Text=ConfigCliReady?"Ready. Fields apply on Enter or focus change; the read-only console appears below.":
                !_consoleDevice.PoweredOn?"Device is powered off. Display Name remains available.":
                _cli.BootInProgress||_consoleDevice.Cli.IsBooting||_awaitingBootReturn||_waitingForOtherBoot?"Device is starting. Finish boot and setup in CLI.":
                _cli.LocalConfigBlockReason.Length>0?_cli.LocalConfigBlockReason:"Finish the current operation or return to the local CLI before editing configuration.";
        }
        finally {_configRefreshing=false;}
    }
}
