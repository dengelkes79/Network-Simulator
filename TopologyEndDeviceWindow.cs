using System;
using System.Collections.Generic;
using System.Linq;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Win32;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Threading;

namespace CertExamStudio_V2._0;

internal static class TopologyRemoteLogin
{
    internal static bool TryCommand(Window owner, NetworkTopologyData? topology, string sourceId, string command,
        bool allowed, Action? changed, Action? completed=null, Action<Window>? trackWindow=null)
    {
        var words = command.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
        if (!allowed || topology == null || words.Length == 0 ||
            !words[0].Equals("ssh", StringComparison.OrdinalIgnoreCase) && !words[0].Equals("telnet", StringComparison.OrdinalIgnoreCase)) return false;
        var source = topology.Devices.FirstOrDefault(d => d.Id == sourceId);
        if (source == null) {completed?.Invoke();return true;}
        // Live connections open their session window synchronously. The login form
        // can open a simulated console later, so it also registers that window.
        var existing = trackWindow == null ? null : owner.OwnedWindows.Cast<Window>().ToHashSet();
        string protocol = words[0].ToLowerInvariant();
        if (protocol == "ssh" && TopologyHostShell.TrySshCommand(command,out string sshUsername,out string sshAddress))
        {
            string address=sshAddress,username=sshUsername;
            if(TopologyCloudBridge.HandlesTcp(topology,source,address))
                TopologyLiveSshWindow.OpenBridge(owner,topology,source,address,username,completed);
            else if(TopologyCloudHost.TryAuthorizeLiveTcp(topology,source,address,22,out bool handled,out string error))
                TopologyLiveSshWindow.Open(owner,address,username,completed);
            else if(handled){MessageBox.Show(owner,error,"Live SSH through Cloud",MessageBoxButton.OK,MessageBoxImage.Warning);completed?.Invoke();}
            else Show(owner, topology, source, changed, protocol, address, username, completed, trackWindow);
        }
        else if (protocol == "telnet" && words.Length == 2)
        {
            string address=words[1];
            if(TopologyCloudBridge.HandlesTcp(topology,source,address))
                TopologyLiveTelnetWindow.OpenBridge(owner,topology,source,address,completed);
            else if(TopologyCloudHost.TryAuthorizeLiveTcp(topology,source,address,23,out bool handled,out string error))
                TopologyLiveTelnetWindow.Open(owner,address,completed);
            else if(handled){MessageBox.Show(owner,error,"Live Telnet through Cloud",MessageBoxButton.OK,MessageBoxImage.Warning);completed?.Invoke();}
            else Show(owner, topology, source, changed, protocol, address, "", completed, trackWindow);
        }
        else {MessageBox.Show(owner, "Use ssh -l <username> <destination>, ssh <username>@<destination>, or telnet <destination>.", "Remote connection");completed?.Invoke();}
        if (existing != null)
            foreach (Window child in owner.OwnedWindows)
                if (!existing.Contains(child)) trackWindow!(child);
        return true;
    }

    internal static void Show(Window owner, NetworkTopologyData topology, TopologyDevice source, Action? changed,
        string protocol = "ssh", string address = "", string username = "", Action? completed = null,
        Action<Window>? trackWindow = null)
    {
        var dialog = new Window { Title = "Remote access — " + source.DisplayHostname, Owner = owner,
            Width = 430, Height = 420, ResizeMode = ResizeMode.NoResize, WindowStartupLocation = WindowStartupLocation.CenterOwner };
        bool connected = false;
        dialog.Content = CreateView(owner, topology, source, changed, protocol, address, username, completed,
            onConnected: () => { connected = true; dialog.Close(); }, trackWindow: trackWindow, onCancel: dialog.Close);
        dialog.PreviewKeyDown += (_, e) => { if (e.Key == Key.Escape) { e.Handled = true; dialog.Close(); } };
        dialog.Closed += (_, _) => { if (!connected) completed?.Invoke(); };
        dialog.Show();
    }

    internal static FrameworkElement CreateView(Window owner, NetworkTopologyData topology, TopologyDevice source,
        Action? changed, string protocol = "ssh", string address = "", string username = "", Action? completed = null,
        Action? onConnected = null, Action<Window>? trackWindow = null, Action? onCancel = null)
    {
        var panel = new StackPanel { Margin = new Thickness(18), MaxWidth = 500, HorizontalAlignment = HorizontalAlignment.Stretch };
        var protocols = new ComboBox { ItemsSource = new[] { "SSH", "Telnet" }, SelectedIndex = protocol == "ssh" ? 0 : 1 };
        panel.Children.Add(new TextBlock { Text = "Protocol" }); panel.Children.Add(protocols);
        TextBox Field(string label, string value)
        {
            panel.Children.Add(new TextBlock { Text = label, Margin = new Thickness(0, 10, 0, 3) });
            var field = new TextBox { Text = value };
            panel.Children.Add(field);
            return field;
        }
        var destination = Field("Destination IPv4 address or local host name", address);
        var user = Field("Username (for local login)", username);
        panel.Children.Add(new TextBlock { Text = "Password", Margin = new Thickness(0, 10, 0, 3) });
        var password = new PasswordBox(); panel.Children.Add(password);
        panel.Unloaded += (_, _) => password.Clear();
        var status = new TextBlock { TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 8, 0, 0) };
        panel.Children.Add(status);
        var buttons = new StackPanel { Orientation = Orientation.Horizontal, HorizontalAlignment = HorizontalAlignment.Right, Margin = new Thickness(0, 12, 0, 0) };
        panel.Children.Add(buttons);
        var connect = new Button { Content = "Connect", IsDefault = true, Padding = new Thickness(15, 5, 15, 5) };
        buttons.Children.Add(connect);
        if (onCancel != null)
        {
            var cancel = new Button { Content = "Cancel", Padding = new Thickness(15, 5, 15, 5), Margin = new Thickness(8, 0, 0, 0) };
            cancel.Click += (_, _) => onCancel();
            buttons.Children.Add(cancel);
        }
        connect.Click += (_, _) =>
        {
            string selected = protocols.SelectedIndex == 0 ? "ssh" : "telnet";
            string host = destination.Text.Trim();
            string login = user.Text.Trim();
            var existing = trackWindow == null ? null : owner.OwnedWindows.Cast<Window>().ToHashSet();
            TopologyConsoleWindow? terminal = null;
            try
            {
                if (TopologyCloudBridge.HandlesTcp(topology, source, host))
                {
                    if (selected == "ssh")
                        TopologyLiveSshWindow.OpenBridge(owner, topology, source, host, login, completed, password.Password);
                    else
                        TopologyLiveTelnetWindow.OpenBridge(owner, topology, source, host, completed);
                }
                else
                {
                    if (!TopologyRemoteAccess.TryOpen(topology, source, host, selected, login, password.Password,
                        out var session, out var message) || session == null)
                    {
                        status.Foreground = Brushes.Firebrick;
                        status.Text = message;
                        return;
                    }
                    try
                    {
                        terminal = new TopologyConsoleWindow(session.Target, topology, changed, session) { Owner = owner };
                        terminal.Show();
                        terminal.Closed += (_, _) => completed?.Invoke();
                    }
                    catch
                    {
                        terminal?.Close();
                        session.Dispose();
                        throw;
                    }
                }
                if (existing != null)
                    foreach (Window child in owner.OwnedWindows)
                        if (!existing.Contains(child)) trackWindow!(child);
                status.Foreground = Brushes.DarkGreen;
                status.Text = "Remote session opened.";
                onConnected?.Invoke();
            }
            catch (Exception ex)
            {
                AppDiagnostics.Record("Opening remote console", ex);
                status.Foreground = Brushes.Firebrick;
                status.Text = "Unable to open the remote console. Please try again.";
            }
            finally { password.Clear(); }
        };
        return new ScrollViewer { Content = panel, VerticalScrollBarVisibility = ScrollBarVisibility.Auto };
    }
}

internal sealed class TopologyEndDeviceWindow : Window
{
    private static readonly List<TopologyEndDeviceWindow> Windows = new();
    private readonly NetworkTopologyData _topology;
    private readonly TopologyDevice _device;
    private string _exportIdentity;
    internal static void Open(NetworkTopologyData topology, TopologyDevice device, Action? changed, string exportIdentity="")
    {
        var old = Windows.FirstOrDefault(w => ReferenceEquals(w._topology, topology) && w._device.Id == device.Id);
        if (old != null && ReferenceEquals(old._device, device)) { old._exportIdentity=exportIdentity;old.Activate(); return; }
        old?.Close();
        var window = new TopologyEndDeviceWindow(topology, device, changed, exportIdentity); window.Show();
    }
    internal static void CloseForTopology(NetworkTopologyData topology)
    { foreach (var window in Windows.Where(w => ReferenceEquals(w._topology, topology)).ToArray()) window.Close(); }

    private TopologyEndDeviceWindow(NetworkTopologyData topology, TopologyDevice device, Action? changed, string exportIdentity)
    {
        _topology = topology; _device = device; _exportIdentity=exportIdentity;
        if (TopologyWireless.AccessPoint(device) || TopologyWirelessController.Supported(device))
        {
            bool isController = TopologyWirelessController.Supported(device);
            Title = device.DisplayHostname + (isController ? " — Wireless LAN Controller" : " — Wireless Access Point");
            Width = isController ? 610 : 490;
            Height = isController ? 710 : 630;
            MinWidth = 390;
            MinHeight = 330;
            WindowStartupLocation = WindowStartupLocation.CenterScreen;
            if (isController)
            {
                var settings = new TabItem { Header = "Controller", Content = TopologyWirelessView.CreateController(topology, device, changed) };
                var console = new TabItem { Header = "Console", Content = TopologyWirelessView.CreateControllerConsole(topology, device, changed) };
                var controllerTabs = new TabControl { Items = { settings, console } };
                controllerTabs.SelectionChanged += (_, args) =>
                {
                    if (ReferenceEquals(args.Source, controllerTabs) && args.AddedItems.Contains(settings))
                        settings.Content = TopologyWirelessView.CreateController(topology, device, changed);
                };
                Content = controllerTabs;
            }
            else Content = TopologyWirelessView.CreateAccessPoint(topology, device, changed);
            var apSimulation = TopologySimulationScheduler.Acquire(topology);
            Windows.Add(this);
            Closed += (_, _) => { apSimulation.Dispose(); Windows.Remove(this); };
            return;
        }
        bool isPrinter = device.Kind == "Printer";
        bool isWebServer = TopologyWebServer.Supported(device);
        bool isMailServer = TopologyMailServer.Supported(device);
        bool isDhcpServer = TopologyDhcpServer.IsDedicatedServer(device);
        bool hasDesktop = !isDhcpServer && !isPrinter && device.Kind != "SyslogCollector";
        bool supportsIpv6Config = hasDesktop;
        string deviceType = isPrinter ? "Printer" : isDhcpServer ? "Windows DHCP Server" : isWebServer ? "Web Server" : isMailServer ? "Mail Server" : "End Device";
        Title = device.DisplayHostname + " — " + deviceType;
        Width = hasDesktop ? 840 : 700; Height = hasDesktop ? 610 : 570; MinWidth = 550; MinHeight = 450;
        WindowStartupLocation = WindowStartupLocation.CenterScreen; Background = Brushes.WhiteSmoke;
        var tabs = new TabControl { Margin = new Thickness(12) }; Content = tabs;
        var config = new TabItem { Header = "Config" };
        tabs.Items.Add(config);
        tabs.SelectedItem = config;
        if (TopologyAaaServer.Supported(device))
            tabs.Items.Add(new TabItem { Header = "AAA", Content = TopologyAaaServerView.Create(device, changed) });
        if (device.Kind == "SyslogCollector")
        {
            var logs = TopologySyslogView.Create(topology, device, this, changed, () => _exportIdentity);
            tabs.Items.Add(logs);
            tabs.SelectedItem = logs;
        }
        var form = new StackPanel { Margin = new Thickness(18), MaxWidth = 500, HorizontalAlignment = HorizontalAlignment.Left };
        config.Content = new ScrollViewer { Content = form, VerticalScrollBarVisibility = ScrollBarVisibility.Auto };
        form.Children.Add(new TextBlock { Text = "Hostname" });
        var hostname = new TextBox { Text = device.DisplayHostname, MinWidth = 390 };
        form.Children.Add(hostname);
        var renameStatus = new TextBlock { TextWrapping = TextWrapping.Wrap };
        var rename = new Button { Content = "Save Hostname", Margin = new Thickness(0, 6, 0, 6), HorizontalAlignment = HorizontalAlignment.Left, Padding = new Thickness(12, 5, 12, 5) };
        form.Children.Add(rename); form.Children.Add(renameStatus);
        rename.Click += (_, _) =>
        {
            var error = TopologyHostShell.Rename(topology, device, hostname.Text.Trim());
            renameStatus.Foreground = error == null ? Brushes.DarkGreen : Brushes.Firebrick;
            renameStatus.Text = error ?? "Hostname saved.";
            if(error == null){Title=device.DisplayHostname+" — "+deviceType;changed?.Invoke();}
        };
        form.Children.Add(new TextBlock { Text = "Interface", Margin = new Thickness(0, 8, 0, 3) });
        var ports = new ComboBox { ItemsSource = device.Interfaces, SelectedIndex = 0, MinWidth = 390 };
        form.Children.Add(ports);
        TabControl? addressTabs = null;
        if (supportsIpv6Config)
        {
            addressTabs = new TabControl { Margin = new Thickness(0, 12, 0, 0) };
            form.Children.Add(addressTabs);
            form = new StackPanel { Margin = new Thickness(12) };
            addressTabs.Items.Add(new TabItem { Header = "IPv4", Content = form });
            addressTabs.SelectedIndex = 0;
        }
        else
            form.Children.Add(new TextBlock { Text = "IPv4 configuration", FontSize = 20, Margin = new Thickness(0, 12, 0, 4) });
        TextBox Field(string label)
        { form.Children.Add(new TextBlock { Text = label, Margin = new Thickness(0, 10, 0, 3) }); var field = new TextBox(); form.Children.Add(field); return field; }
        form.Children.Add(new TextBlock { Text = "Addressing", Margin = new Thickness(0, 10, 0, 3) });
        var mode = new ComboBox { ItemsSource = isDhcpServer ? new[] { "Static" } : new[] { "Static", "DHCP" }, SelectedIndex = 0 }; form.Children.Add(mode);
        var address = Field("IPv4 address"); var mask = Field("Subnet mask"); var gateway = Field("Default gateway"); var dns = Field("DNS server");
        var enabled = new CheckBox { Content = "Interface enabled", IsChecked = true, Margin = new Thickness(0, 12, 0, 8) }; form.Children.Add(enabled);
        var status = new TextBlock { TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 7, 0, 0) };
        bool dhcpBusy=false,windowClosed=false,dhcpError=false;
        var dhcpLifetime=new CancellationTokenSource();
        void LoadPort()
        {
            if(dhcpBusy)return;
            dhcpError=false;
            if (ports.SelectedItem is not string port) return;
            var saved = device.Cli.Running.GetValueOrDefault(port);
            address.Text = saved?.Address is { } ip && ip != "unassigned" ? ip : "";
            mask.Text = saved?.Mask ?? "255.255.255.0"; gateway.Text = device.Cli.DefaultGateway; dns.Text = device.Cli.HostDnsServer;
            enabled.IsChecked = saved?.AdminUp ?? true; mode.SelectedIndex = saved?.DhcpEnabled == true ? 1 : 0;
            address.IsReadOnly = mask.IsReadOnly = gateway.IsReadOnly = dns.IsReadOnly = mode.SelectedIndex == 1; status.Text = "";
        }
        mode.SelectionChanged += (_, _) => { address.IsReadOnly = mask.IsReadOnly = gateway.IsReadOnly = dns.IsReadOnly = mode.SelectedIndex == 1; };
        ports.SelectionChanged += (_, _) => LoadPort(); LoadPort();
        tabs.SelectionChanged += (_, e) => { if (ReferenceEquals(e.Source, tabs) && tabs.SelectedItem == config) LoadPort(); };
        Activated += (_, _) => { if (tabs.SelectedItem == config) LoadPort(); };
        var apply = new Button { Content = "Apply", Padding = new Thickness(22, 6, 22, 6), HorizontalAlignment = HorizontalAlignment.Left };
        var buttons = new StackPanel { Orientation = Orientation.Horizontal }; form.Children.Add(buttons);
        buttons.Children.Add(apply);
        var renew = new Button { Content = "Renew DHCP", Padding = new Thickness(12, 6, 12, 6), Margin = new Thickness(8, 0, 0, 0) };
        var release = new Button { Content = "Release DHCP", Padding = new Thickness(12, 6, 12, 6), Margin = new Thickness(8, 0, 0, 0) };
        if (!isDhcpServer) { buttons.Children.Add(renew); buttons.Children.Add(release); }
        form.Children.Add(status);
        void Busy(bool value)
        {
            dhcpBusy=value;
            foreach(var control in new Control[]{apply,renew,release,ports,mode,enabled,address,mask,gateway,dns})control.IsEnabled=!value;
        }
        apply.Click += async (_, _) =>
        {
            if(dhcpBusy)return;
            if (!topology.Devices.Contains(device)) { status.Text = "Device state changed. Reopen its desktop."; return; }
            if (ports.SelectedItem is not string port) return;
            bool dhcp=mode.SelectedIndex==1;Busy(true);dhcpError=false;
            status.Text=dhcp?"Requesting DHCP lease…":"Applying IPv4 configuration…";
            try
            {
                var error=dhcp?TopologyDhcpServer.EnableClient(topology,device,port,enabled.IsChecked==true)
                    :TopologyEndDevice.Configure(device,port,address.Text.Trim(),mask.Text.Trim(),gateway.Text.Trim(),dns.Text.Trim(),enabled.IsChecked==true,topology);
                if(dhcp&&enabled.IsChecked==true&&TopologyCloudPhysicalDhcp.Handles(topology,device,port))
                    error=await TopologyDhcpServer.ClientActionAsync(topology,device,port,true,dhcpLifetime.Token);
                if(windowClosed)return;
                Busy(false);if(dhcp)LoadPort();dhcpError=error!=null;
                status.Foreground=error==null?Brushes.DarkGreen:Brushes.Firebrick;status.Text=error??"IPv4 configuration saved.";
                if(error==null||dhcp)changed?.Invoke();
            }
            finally{if(!windowClosed)Busy(false);}
        };
        async Task DhcpAction(bool renewLease)
        {
            if(dhcpBusy)return;
            if (!topology.Devices.Contains(device)) { status.Text = "Device state changed. Reopen its desktop."; return; }
            if (ports.SelectedItem is not string port || device.Cli.Running.GetValueOrDefault(port)?.DhcpEnabled != true)
            { status.Text = "Select DHCP and click Apply first."; return; }
            Busy(true);dhcpError=false;status.Foreground=Brushes.DimGray;
            status.Text=renewLease?"Requesting DHCP lease…":"Releasing DHCP lease…";
            try
            {
                var error=await TopologyDhcpServer.ClientActionAsync(topology,device,port,renewLease,dhcpLifetime.Token);
                if(windowClosed)return;
                Busy(false);LoadPort();dhcpError=error!=null;status.Foreground=error==null?Brushes.DarkGreen:Brushes.Firebrick;
                status.Text=error??(renewLease?"DHCP lease renewed.":"DHCP lease released. Click Renew DHCP to request an address.");changed?.Invoke();
            }
            finally{if(!windowClosed)Busy(false);}
        }
        renew.Click += async (_, _) => await DhcpAction(true); release.Click += async (_, _) => await DhcpAction(false);
        var leaseTimer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(1) };
        leaseTimer.Tick += (_, _) =>
        {
            if (dhcpBusy||!topology.Devices.Contains(device)) return;
            if (ports.SelectedItem is not string port || mode.SelectedIndex != 1 || device.Cli.Running.GetValueOrDefault(port)?.DhcpEnabled != true) return;
            var nic = device.Cli.Running[port]; address.Text = nic.Address; mask.Text = nic.Mask;
            gateway.Text = device.Cli.DefaultGateway; dns.Text = device.Cli.HostDnsServer;
            if(dhcpError)return;
            status.Foreground = nic.Address == "unassigned" ? Brushes.Firebrick : Brushes.DarkGreen;
            status.Text = TopologyDhcpServer.DescribeClient(device, port).Trim();
        };
        var simulation=TopologySimulationScheduler.Acquire(topology);
        Closed+=(_,_)=>simulation.Dispose();
        leaseTimer.Start(); Closed += (_, _) => {windowClosed=true;leaseTimer.Stop();dhcpLifetime.Cancel();dhcpLifetime.Dispose();};
        if (isPrinter) TopologyPrinterView.AddPrinterTabs(this, tabs, topology, device);
        if (isWebServer) AddHttpTab(tabs, topology, device, changed);
        if (isDhcpServer) TopologyDhcpServiceTab.Add(this, tabs, topology, device, changed);
        if (addressTabs != null)
        {
            var ipv6Tab = new TabItem { Header = "IPv6" };
            addressTabs.Items.Add(ipv6Tab);
            AddIpv6Config(addressTabs, ipv6Tab, ports, () => dhcpBusy, changed);
        }
        if (hasDesktop)
        {
            var desktop = new TabItem { Header = "Desktop" };
            tabs.Items.Add(desktop);
            tabs.SelectedItem = desktop;
            var workspace = new TopologyPcWorkspace();
            desktop.Content = workspace;
            bool dnsHost = TopologyDnsServer.Supported(device);
            if (dnsHost) TopologyDnsServiceTab.Add(tabs, topology, device, changed);
            void NotifyChange()
            {
                Title = device.DisplayHostname + " — " + deviceType;
                hostname.Text = device.DisplayHostname;
                changed?.Invoke();
            }

            workspace.AddAction("IP Configuration", () => { tabs.SelectedItem = config; ports.Focus(); });
            if (TopologyWireless.Client(device))
                workspace.AddTool("Wi-Fi", () => TopologyWirelessView.CreateClient(topology, device, changed));
            void Terminal(string name, bool bash)
            {
                workspace.AddTool(name, () => new TopologyHostCommandView(this, topology, device,
                    NotifyChange, () => workspace.CloseTool(name), bash));
            }
            Terminal(dnsHost ? "Linux Terminal" : "Command Prompt", false);
            if (!dnsHost) Terminal("Bash Terminal", true);
            if (device.Kind is "PC" or "Workstation" or "Laptop" or "ThinClient")
            {
                workspace.AddTool("Web Browser", () => CreateWebBrowser(topology, device, changed));
                workspace.AddTool("Packet Sniffer", () => new TopologyPcSniffer(topology, device), TopologyPcSniffer.CreateIcon());
            }
            if (TopologyMailServer.Client(device))
                workspace.AddTool("Email", () => TopologyMailView.ClientView(topology, device, changed));
            workspace.AddTool("SSH / Telnet", () => TopologyRemoteLogin.CreateView(this, topology, device, changed));
            if (TopologyPcTraffic.Supported(device))
                workspace.AddTool("Traffic Generator", () => new TopologyPcTrafficView(topology, device));
            if (TopologyPrinter.CanPrint(device))
                workspace.AddAction("Printers", () => TopologyPrinterView.OpenClient(this, topology, device));
            Closed += (_, _) => workspace.Dispose();
        }
        if (isMailServer)
        {
            var services = TopologyMailView.ServerTab(topology, device, changed);
            tabs.Items.Add(services);
            tabs.SelectedItem = services;
        }
        Activated += (_, _) => { Title=device.DisplayHostname+" — "+deviceType; hostname.Text=device.DisplayHostname; };
        Windows.Add(this); Closed += (_, _) => Windows.Remove(this);
    }
    private static FrameworkElement CreateWebBrowser(NetworkTopologyData topology, TopologyDevice device, Action? changed)
    {
        var browser = new DockPanel();
        var toolbar = new Grid { Margin = new Thickness(0, 0, 0, 8) };
        toolbar.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        toolbar.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        toolbar.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

        var address = new TextBox { MaxLength = 2048, MinWidth = 120 };
        var label = new Label { Content = "_Address", Target = address, VerticalAlignment = VerticalAlignment.Center };
        System.Windows.Automation.AutomationProperties.SetLabeledBy(address, label);
        var go = new Button { Content = "_Go", MinWidth = 56, Margin = new Thickness(8, 0, 0, 0) };
        Grid.SetColumn(address, 1);
        Grid.SetColumn(go, 2);
        toolbar.Children.Add(label);
        toolbar.Children.Add(address);
        toolbar.Children.Add(go);
        DockPanel.SetDock(toolbar, Dock.Top);
        browser.Children.Add(toolbar);

        var status = new TextBlock { Text = "Enter a simulated HTTP address or a wireless controller HTTPS address.", TextWrapping = TextWrapping.Wrap,
            Margin = new Thickness(0, 0, 0, 8) };
        DockPanel.SetDock(status, Dock.Top);
        browser.Children.Add(status);
        var page = new TextBox { IsReadOnly = true, TextWrapping = TextWrapping.Wrap,
            VerticalScrollBarVisibility = ScrollBarVisibility.Auto, Padding = new Thickness(8) };
        System.Windows.Automation.AutomationProperties.SetName(page, "Web page");
        var content = new ContentControl { Content = page, HorizontalContentAlignment = HorizontalAlignment.Stretch,
            VerticalContentAlignment = VerticalAlignment.Stretch };
        browser.Children.Add(content);

        void Navigate()
        {
            string destination = address.Text;
            var response = TopologyWebServer.Request(topology, device, destination, controllerManagement: true);
            status.Text = response.Status;
            page.Text = response.Page ?? "";
            content.Content = response.Controller is { } controller
                ? TopologyWirelessView.CreateBrowserPortal(topology, controller, changed, () =>
                    ReferenceEquals(TopologyWebServer.Request(topology, device, destination, controllerManagement: true)
                        .Controller, controller))
                : page;
        }

        go.Click += (_, _) => Navigate();
        address.KeyDown += (_, args) =>
        {
            if (args.Key != Key.Enter) return;
            args.Handled = true;
            Navigate();
        };
        return browser;
    }

    private static void AddHttpTab(TabControl tabs, NetworkTopologyData topology, TopologyDevice device, Action? changed)
    {
        var form = new StackPanel { Margin = new Thickness(18) };
        var tab = new TabItem { Header = "HTTP", Content = form };
        var enabled = new CheckBox { Content = "Enable HTTP on TCP port 80", IsChecked = device.Cli.WebServer.Enabled };
        var page = new TextBox { Text = device.Cli.WebServer.Page, AcceptsReturn = true, TextWrapping = TextWrapping.Wrap,
            Height = 180, MaxLength = TopologyWebServer.MaximumPageLength, VerticalScrollBarVisibility = ScrollBarVisibility.Auto };
        var save = new Button { Content = "Apply", HorizontalAlignment = HorizontalAlignment.Left, Padding = new Thickness(12, 4, 12, 4),
            Margin = new Thickness(0, 10, 0, 0) };
        var status = new TextBlock { TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 6, 0, 0) };
        form.Children.Add(enabled);
        form.Children.Add(new TextBlock { Text = "Test page (plain text)", Margin = new Thickness(0, 12, 0, 4) });
        form.Children.Add(page);
        form.Children.Add(save);
        form.Children.Add(status);
        save.Click += (_, _) =>
        {
            var error = TopologyWebServer.Configure(topology, device, enabled.IsChecked == true, page.Text);
            status.Foreground = error == null ? Brushes.DarkGreen : Brushes.Firebrick;
            status.Text = error ?? "HTTP settings saved.";
            if (error == null) changed?.Invoke();
        };
        tabs.Items.Add(tab);
    }

    private void AddIpv6Config(TabControl addressTabs, TabItem tab, ComboBox ports, Func<bool> ipv4Busy, Action? changed)
    {
        var panel = new StackPanel { Margin = new Thickness(12) };
        tab.Content = panel;
        panel.Children.Add(new TextBlock { Text = "Addressing" });
        var mode = new ComboBox { ItemsSource = new[] { "Unconfigured", "Static", "Automatic (SLAAC or DHCPv6)" } };
        panel.Children.Add(mode);
        var staticFields = new StackPanel();
        panel.Children.Add(staticFields);
        TextBox Field(string label)
        {
            staticFields.Children.Add(new TextBlock { Text = label, Margin = new Thickness(0, 10, 0, 3) });
            var field = new TextBox();
            staticFields.Children.Add(field);
            return field;
        }
        var address = Field("IPv6 address and prefix length");
        var gateway = Field("IPv6 default gateway (optional)");
        var learned = new TextBlock { TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 10, 0, 6) };
        panel.Children.Add(learned);
        var buttons = new StackPanel { Orientation = Orientation.Horizontal, Margin = new Thickness(0, 8, 0, 0) };
        panel.Children.Add(buttons);
        var apply = new Button { Content = "Apply", Padding = new Thickness(22, 6, 22, 6) };
        var refresh = new Button { Content = "Refresh", Padding = new Thickness(12, 6, 12, 6), Margin = new Thickness(8, 0, 0, 0) };
        buttons.Children.Add(apply);
        buttons.Children.Add(refresh);
        var status = new TextBlock { TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 7, 0, 0) };
        panel.Children.Add(status);

        void ShowLearned(string port, bool observe)
        {
            learned.Text = "";
            status.Text = "";
            if (mode.SelectedIndex != 2 || _device.Cli.Running.GetValueOrDefault(port)?.Ipv6Autoconfig != true) return;
            var state = TopologyIpv6StaticForwarding.Discover(_topology, _device, port, observe);
            string global = state.Address == null ? "unassigned" : $"{state.Address}/64";
            learned.Text = (state.Managed ? "Address source: DHCPv6\n" : "") + $"IPv6 address: {global}\nLink-local address: {state.LinkLocal?.ToString() ?? "unassigned"}" +
                $"\nDefault gateway: {state.Gateway?.ToString() ?? "none"}" +
                (state.DnsServer.Length == 0 ? "" : $"\nDHCPv6 DNS server: {state.DnsServer}") +
                (state.Domain.Length == 0 ? "" : $"\nDHCPv6 DNS suffix: {state.Domain}");
            if (state.DhcpError.Length != 0)
            {
                status.Foreground = Brushes.Firebrick;
                status.Text = state.DhcpError;
            }
        }
        void LoadPort(bool observe = false)
        {
            if (!_topology.Devices.Contains(_device) || ports.SelectedItem is not string port) return;
            var nic = _device.Cli.Running.GetValueOrDefault(port);
            address.Text = nic?.Ipv6Address ?? "";
            gateway.Text = nic?.Ipv6HostGateway ?? "";
            mode.SelectedIndex = nic?.Ipv6Autoconfig == true ? 2 : address.Text.Length != 0 ? 1 : 0;
            ShowLearned(port, observe);
        }
        mode.SelectionChanged += (_, _) =>
        {
            staticFields.Visibility = mode.SelectedIndex == 1 ? Visibility.Visible : Visibility.Collapsed;
            if (ports.SelectedItem is string port) ShowLearned(port, observe: false);
        };
        ports.SelectionChanged += (_, _) => LoadPort();
        addressTabs.SelectionChanged += (_, e) =>
        {
            if (ReferenceEquals(e.Source, addressTabs) && ReferenceEquals(addressTabs.SelectedItem, tab)) LoadPort();
        };
        Activated += (_, _) => { if (tab.IsSelected) LoadPort(); };
        refresh.Click += (_, _) => LoadPort(observe: true);
        apply.Click += (_, _) =>
        {
            if (ports.SelectedItem is not string port) return;
            if (ipv4Busy()) { status.Text = "Wait for the IPv4 DHCP operation to finish."; return; }
            var error = TopologyHostShell.SaveIpv6(_topology, _device, port, mode.SelectedIndex == 2,
                mode.SelectedIndex == 1 ? address.Text.Trim() : null, gateway.Text.Trim());
            if (error == null)
            {
                LoadPort();
                changed?.Invoke();
            }
            if (error != null)
            {
                status.Foreground = Brushes.Firebrick;
                status.Text = error;
            }
            else if (status.Text.Length == 0)
            {
                status.Foreground = Brushes.DarkGreen;
                status.Text = "IPv6 configuration saved.";
            }
        };
        LoadPort();
    }

}

internal sealed class TopologyHostCommandView : UserControl, IDisposable
{
    private readonly NetworkTopologyData _topology;
    private readonly TopologyDevice _device;
    private readonly Action? _changed;
    private readonly TextBox _terminal;
    private readonly TopologyHostShell _shell;
    private readonly Window _owner;
    private readonly Action _close;
    private readonly TopologyHostTerminalBuffer _buffer = new();
    private readonly Queue<string> _pasteCommands = new();
    private string _pasteDraft="";
    private readonly List<string> _history = new();
    private string _draft = "";
    private int _historyIndex;
    private bool _rendering, _closed, _pasteActive;
    private readonly CancellationTokenSource _lifetime=new();
    private CancellationTokenSource _commandCancel=new();
    internal TopologyHostCommandView(Window owner, NetworkTopologyData topology, TopologyDevice device,
        Action? changed, Action close, bool bash = false)
    {
        _owner = owner; _close = close; _topology = topology; _device = device; _changed = changed;
        _shell = new(topology, device, bash);
        var root = new DockPanel { LastChildFill = true };
        Content = root;
        var save = new Button { Content = "Save Output…", Margin = new Thickness(0, 0, 0, 8),
            HorizontalAlignment = HorizontalAlignment.Right, Padding = new Thickness(8, 3, 8, 3) };
        DockPanel.SetDock(save, Dock.Top);
        root.Children.Add(save);
        _terminal = new TextBox { Background = Brushes.Black, Foreground = Brushes.White, CaretBrush = Brushes.White,
            FontFamily = new FontFamily("Consolas"), FontSize = 14, BorderBrush = Brushes.Gray, BorderThickness = new Thickness(1), Padding = new Thickness(5),
            AcceptsReturn = true, IsUndoEnabled = false, AllowDrop = false, TextWrapping = TextWrapping.NoWrap,
            VerticalScrollBarVisibility = ScrollBarVisibility.Auto, HorizontalScrollBarVisibility = ScrollBarVisibility.Auto };
        root.Children.Add(_terminal);
        _buffer.Write((bash ? "CertExam Studio Bash Terminal (simulated)" : TopologyDnsServer.Supported(device)?"CertExam Studio Linux DNS Terminal (simulated)":"CertExam Studio PC Command Line")+"\nType ? or help for available commands.");
        _buffer.Prompt = _shell.Prompt; Render();
        _terminal.TextChanged += (_,_)=>
        {
            if (_rendering) return;
            if (!_buffer.AcceptEdit(_terminal.Text)) Render();
        };
        _terminal.PreviewTextInput += (_,e)=>
        { if(_buffer.IsRunning){e.Handled=true;return;} if (_terminal.SelectionStart < _buffer.InputStart) _terminal.Select(_terminal.Text.Length,0); };
        _terminal.PreviewKeyDown += OnKeyDown;
        _terminal.CommandBindings.Add(new CommandBinding(ApplicationCommands.Paste,(_,e)=>{ PasteFromClipboard();e.Handled=true; },(_,e)=>{e.CanExecute=!_buffer.IsRunning;e.Handled=true;}));
        _terminal.CommandBindings.Add(new CommandBinding(ApplicationCommands.Cut,(_,e)=>
        {
            if (!_buffer.IsRunning && _terminal.SelectionStart >= _buffer.InputStart && _terminal.SelectionLength > 0)
            {
                try { Clipboard.SetText(_terminal.SelectedText); }
                catch(Exception ex) { AppDiagnostics.Record("Host clipboard cut",ex);return; }
                int start=_terminal.SelectionStart-_buffer.InputStart;
                _buffer.ReplaceInput(_buffer.Input.Remove(start,_terminal.SelectionLength));Render(_buffer.InputStart+start);
            }
            e.Handled=true;
        },(_,e)=>{e.CanExecute=!_buffer.IsRunning && _terminal.SelectionStart>=_buffer.InputStart && _terminal.SelectionLength>0;e.Handled=true;}));
        var context = new ContextMenu();
        context.Items.Add(new MenuItem { Header = "Copy", Command = ApplicationCommands.Copy, CommandTarget = _terminal });
        context.Items.Add(new MenuItem { Header = "Paste", Command = ApplicationCommands.Paste, CommandTarget = _terminal });
        var select = new MenuItem { Header = "Select all text" };select.Click+=(_,_)=>_terminal.SelectAll();context.Items.Add(select);
        _terminal.ContextMenu=context;
        DataObject.AddPastingHandler(_terminal,(_,e)=>
        {
            if(e.SourceDataObject.GetData(DataFormats.UnicodeText) is string text)PasteText(text);
            e.CancelCommand();
        });
        save.Click += (_,_)=>
        {
            var dialog=new SaveFileDialog { Title="Save host command output",Filter="Log files (*.log)|*.log",FileName=device.Name+"_Host_"+DateTime.Now.ToString("yyyyMMdd_HHmmss")+".log" };
            if(dialog.ShowDialog(_owner)!=true)return;
            try { File.WriteAllText(dialog.FileName,_buffer.Text); }
            catch(Exception ex){MessageBox.Show(_owner,ex.Message,"Save output");}
        };
        Loaded += (_, _) => { _terminal.Focus(); _terminal.CaretIndex = _terminal.Text.Length; };
    }

    public void Dispose()
    {
        if (_closed) return;
        _closed = true;
        _pasteCommands.Clear();
        _lifetime.Cancel();
        _commandCancel.Dispose();
        _lifetime.Dispose();
    }

    private void Render(int? start=null,int length=0,bool follow=true)
    {
        _rendering=true;
        try
        {
            _terminal.IsReadOnly=_buffer.IsRunning;
            _terminal.Text=_buffer.Text;
            int position=Math.Clamp(start??_terminal.Text.Length,0,_terminal.Text.Length);
            _terminal.Select(position,Math.Clamp(length,0,_terminal.Text.Length-position));
            if(follow)_terminal.ScrollToEnd();
        }
        finally{_rendering=false;}
    }
    private void Write(string text)
    {
        bool editing=_buffer.IsRunning || _terminal.SelectionStart>=_buffer.InputStart;
        int position=editing?_terminal.SelectionStart-_buffer.InputStart:_terminal.SelectionStart;
        int length=_terminal.SelectionLength;
        _buffer.Write(text);Render(editing?_buffer.InputStart+position:position,length,editing);
    }
    private async void Submit()
    {
        if(!_buffer.TryBeginCommand(out string command)){if(!_buffer.IsRunning)Render();return;}
        Render();
        if (!TopologyDot1x.Sensitive(command) && !TopologySnmp.IsPollCommand(command) && !TopologyYangManagement.IsRequest(command)) _history.Add(command);
        _historyIndex=_history.Count;_draft="";
        try
        {
            _commandCancel.Dispose();_commandCancel=CancellationTokenSource.CreateLinkedTokenSource(_lifetime.Token);
            var result=await _shell.ExecuteAsync(command,_commandCancel.Token, line => { if (!_closed) Write(line); });if(_closed)return;_buffer.Prompt=_shell.Prompt;
            if(result.Changed)_changed?.Invoke();
            if(result.Close){_close();return;}
            if(result.Clear)_buffer.Clear();
            _buffer.Write(result.Output);Render();
            if(result.RemoteCommand!=null)
            {
                var completion=new TaskCompletionSource<bool>();
                var remoteWindows = new HashSet<Window>();
                void Track(Window window)
                {
                    if (remoteWindows.Add(window))
                        window.Closed += (_, _) => remoteWindows.Remove(window);
                }
                if(TopologyRemoteLogin.TryCommand(_owner,_topology,_device.Id,result.RemoteCommand,true,_changed,
                    ()=>completion.TrySetResult(true),Track))
                {
                    using var registration=_commandCancel.Token.Register(()=>Dispatcher.BeginInvoke(new Action(()=>
                    {
                        completion.TrySetCanceled();
                        foreach (var child in remoteWindows.ToArray()) child.Close();
                    })));
                    await completion.Task;
                }
            }
            if (result.Ping is { } ping)
                await _shell.RunPingAsync(ping, line => { if (!_closed) Write(line); }, _commandCancel.Token);
        }
        catch(OperationCanceledException){if(!_closed)Write("^C");}
        catch(Exception ex){AppDiagnostics.Record("Host command prompt",ex);if(!_closed)Write("Command failed after a simulator error.");}
        finally
        {
            _buffer.CompleteCommand();
            if(!_closed){Render();if(_pasteActive)_ = Dispatcher.BeginInvoke(new Action(DrainPaste));}
        }
    }
    private void OnKeyDown(object sender,KeyEventArgs e)
    {
        bool control=Keyboard.Modifiers.HasFlag(ModifierKeys.Control),shift=Keyboard.Modifiers.HasFlag(ModifierKeys.Shift);
        if(control && e.Key==Key.C)
        {
            if(_terminal.SelectionLength>0)return;
            if(_buffer.IsRunning){CancelForeground();e.Handled=true;return;}
            {_buffer.ReplaceInput(_buffer.Input+"^C");_buffer.Commit();Render();}
            e.Handled=true;return;
        }
        if(_buffer.IsRunning)
        {
            if(control && e.Key==Key.A){_terminal.SelectAll();e.Handled=true;return;}
            if(e.Key is not (Key.PageUp or Key.PageDown or Key.Up or Key.Down or Key.Left or Key.Right or Key.Home or Key.End))e.Handled=true;
            return;
        }
        if(control && e.Key==Key.V){PasteFromClipboard();e.Handled=true;return;}
        if(control && e.Key==Key.A){_terminal.Select(_buffer.InputStart,_buffer.Input.Length);e.Handled=true;return;}
        if(control && e.Key==Key.L){string input=_buffer.Input;_buffer.Clear();_buffer.ReplaceInput(input);Render();e.Handled=true;return;}
        if(e.Key==Key.Enter){Submit();e.Handled=true;return;}
        if(e.Key==Key.Escape){_buffer.ReplaceInput("");Render();e.Handled=true;return;}
        if(e.Key is Key.Up or Key.Down && !shift && !control)
        {
            if(e.Key==Key.Up && _historyIndex>0)
            {if(_historyIndex==_history.Count)_draft=_buffer.Input;_buffer.ReplaceInput(_history[--_historyIndex]);}
            else if(e.Key==Key.Down && _historyIndex<_history.Count)
            {_historyIndex++;_buffer.ReplaceInput(_historyIndex==_history.Count?_draft:_history[_historyIndex]);}
            Render();e.Handled=true;return;
        }
        if(e.Key==Key.Tab)
        {
            string input=_buffer.Input;
            if(!input.Contains(' '))
            {
                var matches=_shell.TerminalCompletions(input);
                if(matches.Length==1)_buffer.ReplaceInput(matches[0]+" ");
                else if(matches.Length>1)_buffer.Write(string.Join("  ",matches));
                Render();
            }
            e.Handled=true;return;
        }
        if(e.Key==Key.Home && !control)
        {int end=Math.Max(_buffer.InputStart,_terminal.CaretIndex);_terminal.Select(_buffer.InputStart,shift?end-_buffer.InputStart:0);e.Handled=true;return;}
        if(e.Key==Key.End && !shift)
        {_terminal.Select(_terminal.Text.Length,0);e.Handled=true;return;}
        if(e.Key==Key.Left && _terminal.CaretIndex<=_buffer.InputStart && !control)
        {_terminal.CaretIndex=_buffer.InputStart;e.Handled=true;return;}
        if(e.Key==Key.Back && (_terminal.SelectionStart<_buffer.InputStart || _terminal.SelectionLength==0 && _terminal.CaretIndex<=_buffer.InputStart) ||
            e.Key==Key.Delete && _terminal.SelectionStart<_buffer.InputStart || control && e.Key==Key.X && _terminal.SelectionStart<_buffer.InputStart)
        {e.Handled=true;return;}
    }
    private void PasteFromClipboard()
    {
        if(_buffer.IsRunning)return;
        try{if(Clipboard.ContainsText())PasteText(Clipboard.GetText());}
        catch(Exception ex){AppDiagnostics.Record("Host clipboard paste",ex);Write("The clipboard is unavailable.");}
    }
    private void PasteText(string text)
    {
        if(_buffer.IsRunning || _closed)return;
        text=new string(text.Replace("\r\n","\n").Replace('\r','\n').Where(c=>c=='\n'||c=='\t'||!char.IsControl(c)).ToArray()).Replace('\t',' ');
        int start=_terminal.SelectionStart>=_buffer.InputStart?Math.Clamp(_terminal.SelectionStart-_buffer.InputStart,0,_buffer.Input.Length):_buffer.Input.Length;
        int length=_terminal.SelectionStart>=_buffer.InputStart?Math.Min(_terminal.SelectionLength,_buffer.Input.Length-start):0;
        string combined=_buffer.Input[..start]+text+_buffer.Input[(start+length)..];
        var lines=combined.Split('\n');
        if(lines.Length==1){_buffer.ReplaceInput(combined);Render(_buffer.InputStart+start+text.Length);return;}
        foreach(string line in lines.Take(lines.Length-1))_pasteCommands.Enqueue(line);
        _pasteDraft=lines[^1];_pasteActive=true;DrainPaste();
    }
    private void CancelForeground()
    { _pasteCommands.Clear();_pasteDraft="";_pasteActive=false;_commandCancel.Cancel(); }
    private void DrainPaste()
    {
        if(_closed || _buffer.IsRunning || !_pasteActive)return;
        if(_pasteCommands.Count>0)
        {
            _buffer.ReplaceInput(_pasteCommands.Dequeue());Submit();
            if(!_buffer.IsRunning)Dispatcher.BeginInvoke(new Action(DrainPaste));
        }
        else {_buffer.ReplaceInput(_pasteDraft);_pasteDraft="";_pasteActive=false;Render();}
    }

}



