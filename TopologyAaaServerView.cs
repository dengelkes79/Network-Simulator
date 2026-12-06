using System;
using System.Linq;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;

namespace CertExamStudio_V2._0;

internal static class TopologyAaaServerView
{
    internal static FrameworkElement Create(TopologyDevice device, Action? changed)
    {
        var settings = device.Cli.AaaServer;
        var panel = new StackPanel { Margin = new Thickness(18), MaxWidth = 480, HorizontalAlignment = HorizontalAlignment.Left };
        var profiles = new[]
        {
            (Name: "None", Profile: TopologyAaaServerProfile.None),
            (Name: "TACACS+", Profile: TopologyAaaServerProfile.TacacsPlus),
            (Name: "Generic RADIUS", Profile: TopologyAaaServerProfile.Radius),
            (Name: "Microsoft NPS", Profile: TopologyAaaServerProfile.MicrosoftNps)
        };
        var clients = new ComboBox();
        var users = new ComboBox();
        AddLabel("Server profile");
        var profile = new ComboBox { ItemsSource = profiles.Select(item => item.Name).ToArray(), MinWidth = 340,
            SelectedIndex = Math.Max(0, Array.FindIndex(profiles, item => item.Profile == settings.Profile)) };
        panel.Children.Add(profile);
        AddLabel("These profiles handle AAA requests within the simulated topology.");

        var status = new TextBlock { TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 8, 0, 0) };
        string? SaveProfile()
        {
            if (profile.SelectedIndex < 0) return "Choose an AAA profile.";
            settings.Profile = profiles[profile.SelectedIndex].Profile;
            return null;
        }
        Button("Save profile", SaveProfile, "Profile saved.");

        AddLabel("RADIUS or TACACS+ clients");
        panel.Children.Add(clients);
        var address = Text("Client IPv4 address");
        var secret = Password("Shared secret");
        Button("Save client", () => TopologyAaaServer.SetClient(settings, address.Text.Trim(), secret.Password), "Client saved.", secret.Clear);
        Button("Remove selected client", () => clients.SelectedItem is string selected && settings.Clients.Remove(selected)
            ? null : "Select an existing client.", "Client removed.");

        AddLabel("Lab users");
        panel.Children.Add(users);
        var username = Text("Username");
        var password = Password("Password");
        var privilege = Text("EXEC privilege");
        privilege.Text = "1";
        Button("Save user", () => int.TryParse(privilege.Text, out int value)
            ? TopologyAaaServer.SetUser(settings, username.Text.Trim(), password.Password, value)
            : "Enter an EXEC privilege from 0 to 15.", "User saved.", password.Clear);
        Button("Remove selected user", () => users.SelectedItem is string selected && settings.Users.Remove(selected)
            ? null : "Select an existing user.", "User removed.");

        var policy = Text("NPS allowed usernames (comma-separated)");
        policy.Text = string.Join(", ", settings.PolicyUsers.OrderBy(name => name));
        Button("Save NPS policy", () =>
        {
            settings.PolicyUsers.Clear();
            settings.PolicyUsers.UnionWith(policy.Text.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries));
            return null;
        }, "NPS policy saved.");

        panel.Children.Add(status);
        clients.SelectionChanged += (_, _) => { if (clients.SelectedItem is string selected) address.Text = selected; };
        users.SelectionChanged += (_, _) =>
        {
            if (users.SelectedItem is not string selected || !settings.Users.TryGetValue(selected, out var user)) return;
            username.Text = selected;
            privilege.Text = user.Privilege.ToString();
        };
        Refresh();
        return new ScrollViewer { Content = panel, VerticalScrollBarVisibility = ScrollBarVisibility.Auto };

        void Refresh()
        {
            clients.ItemsSource = settings.Clients.Keys.OrderBy(key => key).ToArray();
            users.ItemsSource = settings.Users.Keys.OrderBy(key => key).ToArray();
        }

        void AddLabel(string label) => panel.Children.Add(new TextBlock
        {
            Text = label, TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 8, 0, 3)
        });

        TextBox Text(string label)
        {
            AddLabel(label);
            var field = new TextBox();
            panel.Children.Add(field);
            return field;
        }

        PasswordBox Password(string label)
        {
            AddLabel(label);
            var field = new PasswordBox();
            panel.Children.Add(field);
            return field;
        }

        void Button(string label, Func<string?> apply, string success, Action? clearPassword = null)
        {
            var button = new Button { Content = label, HorizontalAlignment = HorizontalAlignment.Left,
                Padding = new Thickness(12, 4, 12, 4), Margin = new Thickness(0, 5, 0, 0) };
            panel.Children.Add(button);
            button.Click += (_, _) =>
            {
                string? error = apply();
                status.Text = error ?? success;
                status.Foreground = error == null ? Brushes.DarkGreen : Brushes.Firebrick;
                if (error != null) return;
                clearPassword?.Invoke();
                Refresh();
                changed?.Invoke();
            };
        }
    }
}
