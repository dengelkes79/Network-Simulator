using System;
using System.Collections.Generic;
using System.Linq;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;

namespace CertExamStudio_V2._0;

internal static class TopologyWirelessView
{
    internal static FrameworkElement CreateAccessPoint(NetworkTopologyData topology, TopologyDevice device, Action? changed)
    {
        var form = new StackPanel { Margin = new Thickness(18) };
        var current = device.Cli.Wireless;
        var management = device.Cli.Running.GetValueOrDefault(TopologyWireless.Uplink);
        var controllerAddress = new TextBox { Text = device.Cli.WirelessControllerAddress };
        var address = new TextBox { Text = management?.Address == "unassigned" ? "" : management?.Address ?? "" };
        var mask = new TextBox { Text = string.IsNullOrEmpty(management?.Mask) ? "255.255.255.0" : management.Mask };
        var mode = new CheckBox { Content = "Lightweight AP", IsChecked = controllerAddress.Text.Length > 0 };
        var modeStatus = new TextBlock { TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 8, 0, 0) };
        var applyMode = new Button { Content = "Apply AP mode", HorizontalAlignment = HorizontalAlignment.Left,
            Margin = new Thickness(0, 8, 0, 0) };
        var refresh = new Button { Content = "Refresh join status", HorizontalAlignment = HorizontalAlignment.Left,
            Margin = new Thickness(0, 8, 0, 0) };
        form.Children.Add(mode);
        AddField(form, "Controller management IPv4", controllerAddress);
        AddField(form, "AP management IPv4", address);
        AddField(form, "Management subnet mask", mask);
        form.Children.Add(applyMode);
        form.Children.Add(refresh);
        form.Children.Add(modeStatus);
        var autonomous = new StackPanel { Margin = new Thickness(0, 16, 0, 0) };
        form.Children.Add(autonomous);
        var enabled = new CheckBox { Content = "Enable wireless radio", IsChecked = current.Enabled };
        var ssid = new TextBox { Text = current.Ssid, MaxLength = 32 };
        var passphrase = new PasswordBox { MaxLength = 63 };
        var save = new Button { Content = "_Apply", HorizontalAlignment = HorizontalAlignment.Left, MinWidth = 75 };
        var status = new TextBlock { TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 8, 0, 0) };

        autonomous.Children.Add(enabled);
        AddField(autonomous, "_SSID", ssid);
        AddField(autonomous, "WPA2-PSK _passphrase", passphrase);
        autonomous.Children.Add(new TextBlock { Text = "Leave the passphrase blank to keep the existing key for the same SSID.",
            TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 4, 0, 10) });
        autonomous.Children.Add(save);
        autonomous.Children.Add(status);

        void RefreshMode()
        {
            bool managed = device.Cli.WirelessControllerAddress.Length > 0;
            autonomous.Visibility = managed ? Visibility.Collapsed : Visibility.Visible;
            var controller = TopologyWirelessController.JoinedController(topology, device);
            modeStatus.Text = !managed ? "Mode: Autonomous" : controller != null ?
                $"Joined {controller.DisplayHostname}. Configure the WLAN on the controller." :
                $"Waiting to join {device.Cli.WirelessControllerAddress}. Check the management addresses and cable path.";
        }

        refresh.Click += (_, _) => RefreshMode();
        applyMode.Click += (_, _) =>
        {
            bool managed = mode.IsChecked == true;
            string target = controllerAddress.Text.Trim();
            string? error = managed && target.Length == 0 ? "Enter the controller management IPv4 address." :
                TopologyWirelessController.SetAccessPointMode(topology, device, managed ? target : "",
                    address.Text.Trim(), mask.Text.Trim());
            if (error != null) { modeStatus.Text = error; return; }
            RefreshMode();
            changed?.Invoke();
        };

        save.Click += (_, _) =>
        {
            string? error = TopologyWireless.Configure(topology, device, enabled.IsChecked == true, ssid.Text, passphrase.Password);
            SetStatus(status, error, "Wireless settings saved.");
            if (error != null) return;
            passphrase.Clear();
            changed?.Invoke();
        };
        RefreshMode();
        return new ScrollViewer { Content = form, VerticalScrollBarVisibility = ScrollBarVisibility.Auto };
    }

    internal static FrameworkElement CreateBrowserPortal(NetworkTopologyData topology, TopologyDevice device,
        Action? changed, Func<bool> managementReachable)
    {
        var ink = new SolidColorBrush(Color.FromRgb(20, 38, 57));
        var accent = new SolidColorBrush(Color.FromRgb(49, 76, 117));
        var surface = new SolidColorBrush(Color.FromRgb(240, 244, 249));

        var portal = new DockPanel { Background = surface };
        var header = new DockPanel { Background = ink, LastChildFill = true };
        var signOut = new Button
        {
            Content = "Sign out", Padding = new Thickness(12, 5, 12, 5), Margin = new Thickness(0, 12, 16, 12),
            Visibility = Visibility.Collapsed
        };
        DockPanel.SetDock(signOut, Dock.Right);
        header.Children.Add(signOut);
        header.Children.Add(new TextBlock
        {
            Text = device.DisplayHostname + "  /  Wireless management", Padding = new Thickness(18, 14, 12, 14),
            FontSize = 18, FontWeight = FontWeights.SemiBold, Foreground = Brushes.White, TextWrapping = TextWrapping.Wrap
        });
        DockPanel.SetDock(header, Dock.Top);
        portal.Children.Add(header);

        var content = new ContentControl
        {
            HorizontalContentAlignment = HorizontalAlignment.Stretch,
            VerticalContentAlignment = VerticalAlignment.Stretch
        };
        portal.Children.Add(content);

        TextBlock Caption(string value) => new()
        {
            Text = value, Foreground = ink, TextWrapping = TextWrapping.Wrap,
            Margin = new Thickness(0, 4, 0, 4)
        };

        void ShowCard(string title, StackPanel body)
        {
            body.Children.Insert(0, new TextBlock
            {
                Text = title, FontSize = 23, FontWeight = FontWeights.SemiBold, Foreground = ink,
                TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 0, 0, 10)
            });
            var card = new Border
            {
                Child = body, Background = Brushes.White, BorderBrush = Brushes.LightSteelBlue,
                BorderThickness = new Thickness(1), CornerRadius = new CornerRadius(8), MaxWidth = 515,
                Padding = new Thickness(22), Margin = new Thickness(18, 22, 18, 22)
            };
            content.Content = new ScrollViewer { Content = card, VerticalScrollBarVisibility = ScrollBarVisibility.Auto };
        }

        Button ActionButton(string title) => new()
        {
            Content = title, Background = accent, Foreground = Brushes.White, Padding = new Thickness(14, 6, 14, 6),
            Margin = new Thickness(0, 10, 8, 0), HorizontalAlignment = HorizontalAlignment.Left
        };

        bool CheckConnection(TextBlock status)
        {
            if (managementReachable()) return true;
            SetStatus(status, "Management connection lost. Browse to the controller again.", "");
            return false;
        }

        void ShowDashboard(TopologyWirelessAdministrator administrator)
        {
            signOut.Visibility = Visibility.Visible;
            content.Content = CreateController(topology, device, () =>
            {
                if (!managementReachable()) ShowReconnect();
                changed?.Invoke();
            }, () => ReferenceEquals(device.Cli.WirelessController.WebAdministrator, administrator) &&
                managementReachable());
        }

        void ShowReconnect()
        {
            signOut.Visibility = Visibility.Collapsed;
            var card = new StackPanel();
            string ip = device.Cli.Running.GetValueOrDefault(TopologyWireless.Uplink)?.Address ?? "unassigned";
            card.Children.Add(Caption($"Settings saved. Open https://{ip}/ when the management network is reachable."));
            ShowCard("Reconnect to the controller", card);
        }

        void ShowSignIn()
        {
            signOut.Visibility = Visibility.Collapsed;
            var card = new StackPanel();
            var username = new TextBox { MaxLength = 32 };
            var password = new PasswordBox { MaxLength = 128 };
            var status = Caption("");
            var submit = ActionButton("_Sign in");
            AddField(card, "_Administrator", username);
            AddField(card, "_Password", password);
            card.Children.Add(submit);
            card.Children.Add(status);
            void Submit()
            {
                if (!CheckConnection(status)) return;
                var administrator = device.Cli.WirelessController.WebAdministrator;
                bool accepted = TopologyWirelessController.VerifyAdministrator(administrator, username.Text.Trim(), password.Password);
                password.Clear();
                if (accepted && administrator != null) ShowDashboard(administrator);
                else SetStatus(status, "The administrator name or password is incorrect.", "");
            }
            submit.Click += (_, _) => Submit();
            password.KeyDown += (_, args) =>
            {
                if (args.Key != Key.Enter) return;
                args.Handled = true;
                Submit();
            };
            ShowCard("Sign in to the controller", card);
        }

        void ShowSetup()
        {
            var settings = device.Cli.WirelessController;
            var management = device.Cli.Running.GetValueOrDefault(TopologyWireless.Uplink);
            var username = new TextBox { MaxLength = 32 };
            var password = new PasswordBox { MaxLength = 128 };
            var confirmation = new PasswordBox { MaxLength = 128 };
            var ip = new TextBox { Text = management?.Address ?? "" };
            var mask = new TextBox { Text = management?.Mask ?? "" };
            var gateway = new TextBox { Text = device.Cli.DefaultGateway };
            var ssid = new TextBox { MaxLength = 32, Text = settings.Wlan.Ssid };
            var vlan = new TextBox { Text = settings.ClientVlan > 0 ? settings.ClientVlan.ToString() : "", MaxLength = 4 };
            var key = new PasswordBox { MaxLength = 63 };
            var enabled = new CheckBox { Content = "Enable WLAN", IsChecked = settings.Wlan.Enabled || settings.Wlan.Ssid.Length == 0 };
            var form = new StackPanel();
            var stepLabel = Caption("");
            var fields = new ContentControl { HorizontalContentAlignment = HorizontalAlignment.Stretch };
            var status = Caption("");
            var buttons = new StackPanel { Orientation = Orientation.Horizontal };
            var back = ActionButton("_Back");
            var next = ActionButton("_Continue");
            buttons.Children.Add(back);
            buttons.Children.Add(next);
            form.Children.Add(stepLabel);
            form.Children.Add(fields);
            form.Children.Add(buttons);
            form.Children.Add(status);

            var account = new StackPanel();
            AddField(account, "_Administrator name", username);
            AddField(account, "_Password", password);
            AddField(account, "_Confirm password", confirmation);

            var network = new StackPanel();
            network.Children.Add(Caption("Management uses untagged traffic on Ethernet0."));
            AddField(network, "Management _IPv4", ip);
            AddField(network, "Subnet _mask", mask);
            AddField(network, "Default _gateway", gateway);

            var wlan = new StackPanel();
            wlan.Children.Add(Caption("Traffic is centrally switched. Client DHCP uses the tagged VLAN."));
            AddField(wlan, "_SSID", ssid);
            AddField(wlan, "Client _VLAN", vlan);
            if (settings.Wlan.Radius == null) AddField(wlan, "WPA2-PSK _passphrase", key);
            if (settings.Wlan.PskVerifier.Length > 0)
                wlan.Children.Add(Caption("Leave the passphrase blank to keep the key for the existing SSID."));
            enabled.Margin = new Thickness(0, 10, 0, 0);
            wlan.Children.Add(enabled);

            var review = Caption("");
            FrameworkElement[] steps = { account, network, wlan, review };
            string[] titles = { "Administrator", "Management network", "Wireless network", "Review settings" };
            int step = 0;

            void ShowStep()
            {
                stepLabel.Text = $"Step {step + 1} of {steps.Length} · {titles[step]}";
                fields.Content = steps[step];
                back.Visibility = step > 0 ? Visibility.Visible : Visibility.Collapsed;
                next.Content = step == 3 ? "_Apply setup" : "_Continue";
                SetStatus(status, null, "");
                if (step == 3)
                    review.Text = $"Administrator: {username.Text.Trim()}\n\n" +
                        $"Management IPv4: {ip.Text.Trim()}\nSubnet mask: {mask.Text.Trim()}\n" +
                        $"Default gateway: {(string.IsNullOrWhiteSpace(gateway.Text) ? "None" : gateway.Text.Trim())}\n\n" +
                        $"SSID: {ssid.Text}\nClient VLAN: {vlan.Text.Trim()}\n" +
                        $"Security: {(settings.Wlan.Radius == null ? "WPA2-PSK" : "WPA2-Enterprise")}\nWLAN: {(enabled.IsChecked == true ? "Enabled" : "Disabled")}";
            }

            back.Click += (_, _) => { step--; ShowStep(); };
            next.Click += (_, _) =>
            {
                if (!CheckConnection(status)) return;
                if (device.Cli.WirelessController.WebAdministrator != null)
                {
                    ShowSignIn();
                    return;
                }
                string name = username.Text.Trim();
                string address = ip.Text.Trim();
                string netmask = mask.Text.Trim();
                string defaultGateway = gateway.Text.Trim();
                int.TryParse(vlan.Text, out int clientVlan);
                bool wlanEnabled = enabled.IsChecked == true;
                string? error = step switch
                {
                    0 when password.Password != confirmation.Password => "The passwords do not match.",
                    0 => TopologyWirelessController.ValidateAdministrator(name, password.Password),
                    1 => TopologyWirelessController.ValidateControllerManagement(topology, device, address, netmask, defaultGateway),
                    2 when clientVlan is < 1 or > 4094 => "Enter a tagged client VLAN between 1 and 4094.",
                    2 => TopologyWireless.BuildSettings(device.Cli.WirelessController.Wlan, wlanEnabled, ssid.Text, key.Password, out _, settings.Wlan.Radius),
                    _ => TopologyWirelessController.CompleteWebSetup(topology, device, name, password.Password, address,
                        netmask, defaultGateway, clientVlan, wlanEnabled, ssid.Text, key.Password)
                };
                if (error != null)
                {
                    SetStatus(status, error, "");
                    return;
                }
                if (step < 3)
                {
                    step++;
                    ShowStep();
                    return;
                }
                password.Clear();
                confirmation.Clear();
                key.Clear();
                if (managementReachable()) ShowSignIn();
                else ShowReconnect();
                changed?.Invoke();
            };

            ShowStep();
            ShowCard("Set up wireless management", form);
        }

        signOut.Click += (_, _) => ShowSignIn();
        if (device.Cli.WirelessController.WebAdministrator == null) ShowSetup();
        else ShowSignIn();
        return portal;
    }

    internal static FrameworkElement CreateController(NetworkTopologyData topology, TopologyDevice device,
        Action? changed, Func<bool>? managementReachable = null)
    {
        var setup = device.Cli.WirelessController;
        var management = device.Cli.Running.GetValueOrDefault(TopologyWireless.Uplink);
        var address = new TextBox { Text = management?.Address == "unassigned" ? "" : management?.Address ?? "" };
        var mask = new TextBox { Text = string.IsNullOrEmpty(management?.Mask) ? "255.255.255.0" : management.Mask };
        var gateway = new TextBox { Text = device.Cli.DefaultGateway };
        var vlan = new TextBox { Text = setup.ClientVlan > 0 ? setup.ClientVlan.ToString() : "" };
        var ssid = new TextBox { Text = setup.Wlan.Ssid, MaxLength = 32 };
        var passphrase = new PasswordBox { MaxLength = 63 };
        var securityMode = new ComboBox { ItemsSource = new[] { "WPA2-PSK", "WPA2-Enterprise (802.1X)" },
            SelectedIndex = setup.Wlan.Radius == null ? 0 : 1 };
        var radiusAddress = new TextBox { Text = setup.Wlan.Radius?.Address ?? "" };
        var radiusKey = new PasswordBox { MaxLength = 128 };
        var enabled = new CheckBox { Content = "Enable WLAN", IsChecked = setup.Wlan.Enabled,
            Margin = new Thickness(0, 10, 0, 0) };

        var panel = new DockPanel { Margin = new Thickness(12) };
        var footer = new StackPanel { Margin = new Thickness(0, 10, 0, 0) };
        var apply = new Button { Content = "_Apply controller settings", HorizontalAlignment = HorizontalAlignment.Left,
            Padding = new Thickness(8, 3, 8, 3) };
        var status = new TextBlock { TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 5, 0, 0) };
        footer.Children.Add(apply);
        footer.Children.Add(status);
        DockPanel.SetDock(footer, Dock.Bottom);
        panel.Children.Add(footer);

        var sections = new TabControl();
        panel.Children.Add(sections);

        var monitor = new StackPanel();
        var summary = new TextBlock { TextWrapping = TextWrapping.Wrap };
        var refresh = new Button { Content = "_Refresh", HorizontalAlignment = HorizontalAlignment.Left,
            Margin = new Thickness(0, 8, 0, 0), Padding = new Thickness(8, 3, 8, 3) };
        var aps = new ListView { MinHeight = 58, MaxHeight = 180 };
        aps.View = new GridView
        {
            Columns =
            {
                MonitorColumn("AP", nameof(AccessPointStatus.Name), 135),
                MonitorColumn("Management IPv4", nameof(AccessPointStatus.Address), 150)
            }
        };
        var clients = new ListView { MinHeight = 58, MaxHeight = 180 };
        clients.View = new GridView
        {
            Columns =
            {
                MonitorColumn("Client", nameof(ClientStatus.Name), 115),
                MonitorColumn("AP", nameof(ClientStatus.AccessPoint), 115),
                MonitorColumn("IPv4 address", nameof(ClientStatus.Address), 135)
            }
        };
        monitor.Children.Add(summary);
        monitor.Children.Add(refresh);
        AddField(monitor, "Joined access points", aps);
        AddField(monitor, "Associated clients", clients);

        var general = new StackPanel();
        AddField(general, "_SSID", ssid);
        AddField(general, "Tagged client _VLAN", vlan);
        general.Children.Add(enabled);
        general.Children.Add(new TextBlock { Text = "Client traffic is centrally switched at the controller.",
            TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 8, 0, 0) });

        var security = new StackPanel();
        AddField(security, "Security _mode", securityMode);
        AddField(security, "WPA2-PSK _passphrase", passphrase);
        AddField(security, "RADIUS server _IPv4", radiusAddress);
        AddField(security, "RADIUS shared _secret", radiusKey);
        void RefreshSecurity()
        {
            bool enterprise = securityMode.SelectedIndex == 1;
            passphrase.IsEnabled = !enterprise;
            radiusAddress.IsEnabled = radiusKey.IsEnabled = enterprise;
        }
        securityMode.SelectionChanged += (_, _) => RefreshSecurity();
        RefreshSecurity();
        security.Children.Add(new TextBlock
        {
            Text = "Leave the PSK blank to keep it for this SSID, or leave the RADIUS secret blank to keep it for the same server.",
            TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 8, 0, 0)
        });
        var wlanSections = new TabControl();
        wlanSections.Items.Add(ControllerPage("General", general));
        wlanSections.Items.Add(ControllerPage("Security", security));

        var interfaces = new StackPanel();
        interfaces.Children.Add(new TextBlock
        {
            Text = "Ethernet0 carries untagged management traffic and the tagged client VLAN.",
            TextWrapping = TextWrapping.Wrap
        });
        AddField(interfaces, "Management _IPv4", address);
        AddField(interfaces, "Management subnet _mask", mask);
        AddField(interfaces, "Management default _gateway", gateway);

        sections.Items.Add(ControllerPage("Monitor", monitor));
        sections.Items.Add(new TabItem { Header = "WLAN", Content = wlanSections });
        sections.Items.Add(ControllerPage("Interfaces", interfaces));

        void RefreshMonitor()
        {
            var joined = topology.Devices
                .Where(ap => TopologyWirelessController.JoinedController(topology, ap) == device).ToArray();
            aps.ItemsSource = joined.Select(ap => new AccessPointStatus(ap.DisplayHostname,
                ap.Cli.Running[TopologyWireless.Uplink].Address)).ToArray();
            var stations = topology.Devices.Where(TopologyWireless.Client).Select(client =>
                (Client: client, AccessPoint: TopologyWireless.ConnectedAccessPoint(topology, client)))
                .Where(entry => entry.AccessPoint != null && joined.Contains(entry.AccessPoint))
                .Select(entry => new ClientStatus(entry.Client.DisplayHostname, entry.AccessPoint!.DisplayHostname,
                    entry.Client.Cli.Running.GetValueOrDefault(TopologyWireless.Wifi)?.Address ?? "unassigned")).ToArray();
            clients.ItemsSource = stations;
            var current = device.Cli.WirelessController;
            string ip = device.Cli.Running.GetValueOrDefault(TopologyWireless.Uplink)?.Address ?? "unassigned";
            string wlan = current.Wlan.Enabled ? current.Wlan.Ssid : "Disabled";
            summary.Text = $"{device.DisplayHostname} · Management IPv4 {ip}\n" +
                $"WLAN {wlan} · Access points {joined.Length} · Clients {stations.Length}";
        }

        bool CanManage()
        {
            if (managementReachable?.Invoke() != false) return true;
            SetStatus(status, "Management connection lost. Browse to the controller again.", "");
            return false;
        }

        refresh.Click += (_, _) =>
        {
            if (!CanManage()) return;
            SetStatus(status, null, "");
            RefreshMonitor();
        };
        apply.Click += (_, _) =>
        {
            if (!CanManage()) return;
            int.TryParse(vlan.Text, out int clientVlan);
            string? error = TopologyWirelessController.Configure(topology, device, address.Text.Trim(), mask.Text.Trim(),
                clientVlan, enabled.IsChecked == true, ssid.Text, passphrase.Password, gateway.Text.Trim(),
                securityMode.SelectedIndex == 1, radiusAddress.Text.Trim(), radiusKey.Password);
            SetStatus(status, error, "Controller settings saved.");
            if (error != null) return;
            passphrase.Clear();
            radiusKey.Clear();
            RefreshMonitor();
            changed?.Invoke();
        };
        if (managementReachable != null)
        {
            apply.Visibility = Visibility.Collapsed;
            sections.SelectionChanged += (_, args) =>
            {
                if (!ReferenceEquals(args.Source, sections)) return;
                bool monitoring = sections.SelectedIndex == 0;
                apply.Visibility = monitoring ? Visibility.Collapsed : Visibility.Visible;
                if (monitoring && CanManage()) RefreshMonitor();
            };
        }
        RefreshMonitor();
        return panel;
    }

    private sealed record AccessPointStatus(string Name, string Address);
    private sealed record ClientStatus(string Name, string AccessPoint, string Address);

    private static GridViewColumn MonitorColumn(string header, string property, double width) => new()
    {
        Header = header, Width = width, DisplayMemberBinding = new System.Windows.Data.Binding(property)
    };

    private static TabItem ControllerPage(string title, StackPanel form)
    {
        form.Margin = new Thickness(12);
        return new TabItem
        {
            Header = title,
            Content = new ScrollViewer { Content = form, VerticalScrollBarVisibility = ScrollBarVisibility.Auto }
        };
    }

    internal static FrameworkElement CreateControllerConsole(NetworkTopologyData topology, TopologyDevice device,
        Action? changed)
    {
        var panel = new DockPanel { Margin = new Thickness(12) };
        var input = new StackPanel();
        DockPanel.SetDock(input, Dock.Bottom);
        panel.Children.Add(input);

        var command = new TextBox { MaxLength = 200 };
        var passphrase = new PasswordBox { MaxLength = 63 };
        AddField(input, "_Command", command);
        AddField(input, "WPA2-PSK for the next set wlan command", passphrase);
        var run = new Button { Content = "_Run", HorizontalAlignment = HorizontalAlignment.Left,
            Margin = new Thickness(0, 8, 0, 0) };
        input.Children.Add(run);

        var output = new TextBox { IsReadOnly = true, TextWrapping = TextWrapping.Wrap,
            VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
            FontFamily = new FontFamily("Consolas"), Text = "Enter help to list controller commands." };
        panel.Children.Add(output);
        void Execute()
        {
            string line = command.Text.Trim();
            if (line.Length == 0) return;
            string result = TopologyWirelessController.ConsoleCommand(topology, device, line, passphrase.Password);
            output.AppendText($"\n\n{device.DisplayHostname}> {line}\n{result}");
            output.ScrollToEnd();
            command.Clear();
            passphrase.Clear();
            if (result.EndsWith("settings saved.", StringComparison.Ordinal)) changed?.Invoke();
        }
        run.Click += (_, _) => Execute();
        command.KeyDown += (_, args) =>
        {
            if (args.Key != Key.Enter) return;
            args.Handled = true;
            Execute();
        };
        return panel;
    }

    private sealed record NetworkChoice(TopologyDevice Device, string Label);

    internal static FrameworkElement CreateClient(NetworkTopologyData topology, TopologyDevice device, Action? changed)
    {
        var form = new StackPanel();
        var networks = new ComboBox { DisplayMemberPath = nameof(NetworkChoice.Label) };
        var username = new TextBox { MaxLength = 128, IsEnabled = false };
        var passphrase = new PasswordBox { MaxLength = 128 };
        var buttons = new StackPanel { Orientation = Orientation.Horizontal, Margin = new Thickness(0, 12, 0, 0) };
        var scan = new Button { Content = "_Scan", MinWidth = 60 };
        var join = new Button { Content = "_Join", MinWidth = 60, Margin = new Thickness(8, 0, 0, 0) };
        var leave = new Button { Content = "_Disconnect", MinWidth = 90, Margin = new Thickness(8, 0, 0, 0) };
        var status = new TextBlock { TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 8, 0, 0) };
        AddField(form, "_Network", networks);
        AddField(form, "802.1X _username", username);
        AddField(form, "Wireless _password or PSK", passphrase);
        networks.SelectionChanged += (_, _) => username.IsEnabled =
            networks.SelectedItem is NetworkChoice choice && TopologyWireless.Enterprise(topology, choice.Device);
        buttons.Children.Add(scan);
        buttons.Children.Add(join);
        buttons.Children.Add(leave);
        form.Children.Add(buttons);
        form.Children.Add(status);

        void Refresh()
        {
            var connected = TopologyWireless.ConnectedAccessPoint(topology, device);
            var selected = (networks.SelectedItem as NetworkChoice)?.Device ?? connected;
            var available = TopologyWireless.Scan(topology);
            networks.Items.Clear();
            foreach (var ap in available)
            {
                var item = new NetworkChoice(ap, $"{TopologyWireless.Ssid(topology, ap)} ({ap.DisplayHostname}, {(TopologyWireless.Enterprise(topology, ap) ? "WPA2-Enterprise" : "WPA2-PSK")})");
                networks.Items.Add(item);
                if (ap == selected) networks.SelectedItem = item;
            }
            if (networks.SelectedIndex < 0 && available.Length > 0) networks.SelectedIndex = 0;
            string message = connected != null ? $"Connected to {TopologyWireless.Ssid(topology, connected)} on WiFi0." :
                available.Length > 0 ? "WiFi0 is disconnected." : "No enabled wireless networks found.";
            SetStatus(status, null, message);
        }

        scan.Click += (_, _) => Refresh();
        join.Click += (_, _) =>
        {
            if (networks.SelectedItem is not NetworkChoice network)
            {
                SetStatus(status, "Select a wireless network to join.", "");
                return;
            }
            string? error = TopologyWireless.Join(topology, device, network.Device, passphrase.Password, username.Text);
            passphrase.Clear();
            if (error != null) { SetStatus(status, error, ""); return; }
            Refresh();
            changed?.Invoke();
        };
        leave.Click += (_, _) =>
        {
            TopologyWireless.Disconnect(topology, device);
            Refresh();
            changed?.Invoke();
        };
        Refresh();
        return form;
    }

    private static void AddField(Panel form, string title, Control input)
    {
        var label = new Label { Content = title, Target = input, Margin = new Thickness(0, 8, 0, 0) };
        System.Windows.Automation.AutomationProperties.SetLabeledBy(input, label);
        form.Children.Add(label);
        form.Children.Add(input);
    }

    private static void SetStatus(TextBlock status, string? error, string message)
    {
        status.Foreground = error == null ? Brushes.Black : Brushes.Firebrick;
        status.Text = error ?? message;
    }
}
