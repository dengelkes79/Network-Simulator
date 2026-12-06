using System;
using System.Linq;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Data;
using System.Windows.Media;

namespace CertExamStudio_V2._0;

internal static class TopologyDhcpServiceTab
{
    internal static void Add(Window owner, TabControl tabs, NetworkTopologyData topology, TopologyDevice device, Action? changed)
    {
        var tab = new TabItem { Header = "DHCP Service" };
        tabs.Items.Add(tab);
        var form = new StackPanel { Margin = new Thickness(16) };
        tab.Content = new ScrollViewer { Content = form, VerticalScrollBarVisibility = ScrollBarVisibility.Auto };
        form.Children.Add(new TextBlock { Text = "Windows Server DHCPv4", FontSize = 20 });
        var enabled = new CheckBox { Content = "DHCP service enabled", Margin = new Thickness(0, 8, 0, 12) };
        form.Children.Add(enabled);

        form.Children.Add(new TextBlock { Text = "IPv4 scopes" });
        var scopes = new ListBox { Height = 76, Margin = new Thickness(0, 4, 0, 6) };
        form.Children.Add(scopes);
        form.Children.Add(new TextBlock { Text = "Address leases" });
        var leases = new ListView { Height = 104, Margin = new Thickness(0, 4, 0, 8) };
        var leaseColumns = new GridView();
        leases.View = leaseColumns;
        foreach (var (header, property, width) in new[] {
            ("IPv4 address", "Address", 105), ("Client", "Client", 120), ("Scope", "Scope", 87), ("Expires (UTC)", "Expires", 152) })
            leaseColumns.Columns.Add(new GridViewColumn { Header = header, DisplayMemberBinding = new Binding(property), Width = width });
        form.Children.Add(leases);
        var refreshLeases = new Button { Content = "Refresh leases", HorizontalAlignment = HorizontalAlignment.Left,
            Padding = new Thickness(10, 4, 10, 4), Margin = new Thickness(0, 0, 0, 12) };
        form.Children.Add(refreshLeases);

        var fields = new System.Windows.Controls.Primitives.UniformGrid { Columns = 2 };
        form.Children.Add(fields);
        TextBox Field(string label)
        {
            var field = new TextBox { Margin = new Thickness(0, 3, 0, 0) };
            var pair = new StackPanel { Margin = new Thickness(0, 0, 8, 8) };
            pair.Children.Add(new Label { Content = label, Target = field, Padding = new Thickness(0) });
            pair.Children.Add(field);
            fields.Children.Add(pair);
            return field;
        }
        var name = Field("Scope name");
        var network = Field("Network address");
        var mask = Field("Subnet mask");
        var gateway = Field("Default gateway (optional)");
        var start = Field("Start IP address");
        var end = Field("End IP address");
        var exclusions = Field("Exclusions (comma-separated IPs or ranges)");
        var dns = Field("DNS server (optional)");
        var duration = Field("Lease duration (minutes)");
        var active = new CheckBox { Content = "Activate scope", VerticalAlignment = VerticalAlignment.Center };
        fields.Children.Add(active);
        var commands = new WrapPanel();
        form.Children.Add(commands);
        var status = new TextBlock { TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 9, 0, 0) };
        form.Children.Add(status);

        void Report(string message, bool error = false)
        {
            status.Text = message;
            status.Foreground = error ? Brushes.Firebrick : Brushes.DarkGreen;
        }

        void RefreshLeases()
        {
            DateTime utc = DateTime.UtcNow;
            var clients = topology.Devices.SelectMany(d => d.Interfaces.Select(port =>
                (Id: TopologyDhcpServer.ClientId(d, port), Label: d.DisplayHostname + "/" + port)))
                .ToLookup(client => client.Id, client => client.Label);
            leases.ItemsSource = device.Cli.DhcpBindings.Where(b => b.ExpiresUtc == null || b.ExpiresUtc > utc)
                .OrderBy(b => b.Pool).ThenBy(b => b.Address)
                .Select(b => new
                {
                    b.Address,
                    Client = clients[b.ClientId].FirstOrDefault() ?? b.ClientId,
                    Scope = b.Pool,
                    Expires = b.ExpiresUtc?.ToString("yyyy-MM-dd HH:mm:ss") ?? "Infinite"
                }).ToArray();
        }

        void RefreshScopes(string? selection)
        {
            enabled.IsChecked = device.Cli.Dhcp.Enabled;
            scopes.ItemsSource = device.Cli.Dhcp.Pools.OrderBy(entry => entry.Key).Select(entry =>
                new ScopeRow(entry.Key, $"{entry.Key}  ·  {entry.Value.Network}  ·  {(entry.Value.Active ? "Active" : "Inactive")}"))
                .ToArray();
            scopes.SelectedItem = scopes.Items.Cast<ScopeRow>().FirstOrDefault(row => row.Name == selection);
            RefreshLeases();
        }

        void LoadScope(string? selected)
        {
            var scope = selected != null && device.Cli.Dhcp.Pools.TryGetValue(selected, out var saved) ? saved : new TopologyDhcpPool();
            name.Text = selected ?? "";
            name.IsReadOnly = selected != null;
            network.Text = scope.Network;
            mask.Text = scope.Mask.Length == 0 ? "255.255.255.0" : scope.Mask;
            start.Text = scope.RangeStart;
            end.Text = scope.RangeEnd;
            gateway.Text = scope.DefaultRouters.FirstOrDefault() ?? "";
            dns.Text = scope.DnsServers.FirstOrDefault() ?? "";
            duration.Text = (scope.LeaseSeconds / 60).ToString();
            exclusions.Text = string.Join(", ", scope.Exclusions.Select(e => e.First == e.Last ? e.First : $"{e.First}-{e.Last}"));
            active.IsChecked = scope.Active;
        }

        void Button(string title, Action action)
        {
            var button = new Button { Content = title, Padding = new Thickness(10, 4, 10, 4), Margin = new Thickness(0, 0, 6, 4) };
            button.Click += (_, _) =>
            {
                if (topology.Devices.Contains(device)) action();
                else Report("Device state changed. Reopen the DHCP console.", true);
            };
            commands.Children.Add(button);
        }

        enabled.Click += (_, _) =>
        {
            if (!topology.Devices.Contains(device)) return;
            TopologyDhcpServer.SetDedicatedService(device, enabled.IsChecked == true);
            changed?.Invoke();
            Report(enabled.IsChecked == true ? "DHCP service enabled." : "DHCP service disabled.");
        };
        scopes.SelectionChanged += (_, _) => LoadScope((scopes.SelectedItem as ScopeRow)?.Name);
        Button("New scope", () => { scopes.SelectedItem = null; LoadScope(null); status.Text = ""; name.Focus(); });
        Button("Save scope", () =>
        {
            var scopeName = name.Text.Trim();
            if (scopes.SelectedItem == null && device.Cli.Dhcp.Pools.Keys.Any(key => key.Equals(scopeName, StringComparison.OrdinalIgnoreCase)))
            {
                Report("Select the existing scope to edit it.", true);
                return;
            }
            if (!int.TryParse(duration.Text, out int minutes) || minutes <= 0 || minutes > int.MaxValue / 60)
            {
                Report("Enter a valid positive lease duration in minutes.", true);
                return;
            }
            var scope = new TopologyDhcpPool
            {
                Network = network.Text.Trim(), Mask = mask.Text.Trim(), RangeStart = start.Text.Trim(), RangeEnd = end.Text.Trim(),
                Active = active.IsChecked == true, LeaseSeconds = minutes * 60
            };
            if (!string.IsNullOrWhiteSpace(gateway.Text)) scope.DefaultRouters.Add(gateway.Text.Trim());
            if (!string.IsNullOrWhiteSpace(dns.Text)) scope.DnsServers.Add(dns.Text.Trim());
            foreach (string entry in exclusions.Text.Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries))
            {
                var ends = entry.Split('-', 2, StringSplitOptions.TrimEntries);
                scope.Exclusions.Add(new() { First = ends[0], Last = ends[^1] });
            }
            string? error = TopologyDhcpServer.SaveScope(device, scopeName, scope);
            if (error != null) { Report(error, true); return; }
            RefreshScopes(scopeName);
            changed?.Invoke();
            Report("Scope saved.");
        });
        Button("Reservations…", () =>
        {
            if (scopes.SelectedItem is not ScopeRow scope) { Report("Select a saved scope.", true); return; }
            OpenReservations(owner, device, scope.Name, changed);
        });
        Button("Delete scope", () =>
        {
            if (scopes.SelectedItem is not ScopeRow scope) { Report("Select a scope to delete.", true); return; }
            if (MessageBox.Show(owner, $"Delete scope {scope.Name}?", "Delete DHCP scope", MessageBoxButton.YesNo) != MessageBoxResult.Yes) return;
            TopologyDhcpServer.RemoveScope(device, scope.Name);
            RefreshScopes(null);
            changed?.Invoke();
            Report("Scope deleted. Existing leases can remain valid until release or expiration.");
        });

        refreshLeases.Click += (_, _) => RefreshLeases();
        tabs.SelectionChanged += (_, e) => { if (ReferenceEquals(e.Source, tabs) && tabs.SelectedItem == tab) RefreshLeases(); };
        owner.Activated += (_, _) => { if (tabs.SelectedItem == tab) RefreshLeases(); };
        RefreshScopes(null);
        LoadScope(null);
    }

    private static void OpenReservations(Window owner, TopologyDevice device, string scopeName, Action? changed)
    {
        var dialog = new Window { Owner = owner, Title = $"{scopeName} DHCP reservations", Width = 550,
            SizeToContent = SizeToContent.Height, WindowStartupLocation = WindowStartupLocation.CenterOwner };
        var form = new StackPanel { Margin = new Thickness(16) };
        dialog.Content = form;
        var list = new ListBox { Height = 120 };
        form.Children.Add(list);

        TextBox Field(string label)
        {
            var input = new TextBox { Margin = new Thickness(0, 2, 0, 8) };
            form.Children.Add(new Label { Content = label, Target = input, Padding = new Thickness(0) });
            form.Children.Add(input);
            return input;
        }

        var name = Field("Reservation name");
        var address = Field("IPv4 address");
        var mac = Field("Client MAC address");
        var buttons = new WrapPanel();
        form.Children.Add(buttons);
        var status = new TextBlock { TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 8, 0, 0) };
        form.Children.Add(status);

        void Refresh()
        {
            list.ItemsSource = device.Cli.Dhcp.Pools[scopeName].Reservations
                .OrderBy(r => r.Name, StringComparer.OrdinalIgnoreCase)
                .Select(r => new ReservationRow(r)).ToArray();
        }
        list.SelectionChanged += (_, _) =>
        {
            var reservation = (list.SelectedItem as ReservationRow)?.Reservation;
            name.Text = reservation?.Name ?? "";
            address.Text = reservation?.Address ?? "";
            mac.Text = reservation?.Mac ?? "";
            status.Text = "";
        };

        void Button(string label, Action action)
        {
            var button = new Button { Content = label, Margin = new Thickness(0, 0, 6, 0), Padding = new Thickness(8, 4, 8, 4) };
            buttons.Children.Add(button);
            button.Click += (_, _) => action();
        }

        Button("New reservation", () => { list.SelectedItem = null; name.Text = address.Text = mac.Text = status.Text = ""; name.Focus(); });
        Button("Save reservation", () =>
        {
            var entry = new TopologyDhcpReservation(name.Text.Trim(), address.Text.Trim(), mac.Text.Trim());
            var error = TopologyDhcpServer.SaveReservation(device, scopeName, entry, (list.SelectedItem as ReservationRow)?.Reservation);
            if (error != null) { status.Text = error; return; }
            Refresh();
            changed?.Invoke();
            status.Text = "Reservation saved. The client can request its address on renewal.";
        });
        Button("Delete reservation", () =>
        {
            if (list.SelectedItem is not ReservationRow selected) { status.Text = "Select a reservation to delete."; return; }
            TopologyDhcpServer.DeleteReservation(device, scopeName, selected.Reservation);
            Refresh();
            changed?.Invoke();
            status.Text = "Reservation deleted.";
        });
        Refresh();
        dialog.ShowDialog();
    }

    private sealed record ReservationRow(TopologyDhcpReservation Reservation)
    {
        public override string ToString() => $"{Reservation.Name}   {Reservation.Address}   {Reservation.Mac}";
    }

    private sealed record ScopeRow(string Name, string Label)
    {
        public override string ToString() => Label;
    }
}
