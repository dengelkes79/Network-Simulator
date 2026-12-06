using System.IO;
using System.Media;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Threading;

namespace CertExamStudio_V2._0;

internal sealed class TopologyVoiceWindow : Window
{
    private static readonly Dictionary<(NetworkTopologyData, string), TopologyVoiceWindow> OpenWindows = new();
    private static readonly Dictionary<NetworkTopologyData, RingMonitor> Monitors = new();
    private readonly NetworkTopologyData _topology;
    private readonly TopologyDevice _device;
    private readonly Action _changed;
    private readonly TextBlock _status = new() { TextWrapping = TextWrapping.Wrap };
    private readonly TextBlock _error = new() { TextWrapping = TextWrapping.Wrap, Foreground = Brushes.DarkRed };
    private readonly Button _dial = new() { Content = "Dial" };
    private readonly Button _answer = new() { Content = "Answer" };
    private readonly Button _hangUp = new() { Content = "Hang up" };

    internal static void Open(NetworkTopologyData topology, TopologyDevice device, Action changed, Window owner)
    {
        var key = (topology, device.Id);
        if (OpenWindows.TryGetValue(key, out var view) && ReferenceEquals(view._device, device))
        {
            view.Activate();
            return;
        }
        view?.Close();
        var window = new TopologyVoiceWindow(topology, device, changed) { Owner = owner };
        OpenWindows[key] = window;
        window.Closed += (_, _) => OpenWindows.Remove(key);
        window.Show();
    }

    internal static void CloseForTopology(NetworkTopologyData topology)
    {
        if (Monitors.Remove(topology, out var monitor)) monitor.Stop();
        foreach (var window in OpenWindows.Where(x => x.Key.Item1 == topology).Select(x => x.Value).ToArray())
            window.Close();
        TopologyVoice.Reset(topology);
    }

    private TopologyVoiceWindow(NetworkTopologyData topology, TopologyDevice device, Action changed)
    {
        _topology = topology;
        _device = device;
        _changed = changed;
        Title = device.Name + (device.Kind == "IPPhone" ? " · IP Phone" : " · Call Manager");
        Width = 480;
        SizeToContent = SizeToContent.Height;
        MaxHeight = SystemParameters.WorkArea.Height;
        WindowStartupLocation = WindowStartupLocation.CenterOwner;
        var tabs = new TabControl { Margin = new Thickness(12) };
        Content = tabs;
        if (device.Kind == "IPPhone") tabs.Items.Add(new TabItem { Header = "Phone", Content = Phone() });
        else tabs.Items.Add(new TabItem { Header = "Extensions", Content = Directory() });
        tabs.Items.Add(new TabItem { Header = "Network settings", Content = Settings() });
        if (device.Kind == "IPPhone")
        {
            var timer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(1) };
            timer.Tick += (_, _) => Refresh();
            Closed += (_, _) => timer.Stop();
            Refresh();
            timer.Start();
        }
    }

    private static StackPanel Panel() => new() { Margin = new Thickness(14) };
    private static Button ButtonFor(string title, Action action)
    {
        var button = new Button { Content = title, Padding = new Thickness(10, 5, 10, 5), Margin = new Thickness(0, 5, 5, 0) };
        button.Click += (_, _) => action();
        return button;
    }
    private static TextBox Field(Panel panel, string label, string value)
    {
        panel.Children.Add(new Label { Content = label, Padding = new Thickness(0, 5, 0, 2) });
        var field = new TextBox { Text = value, Padding = new Thickness(4) };
        panel.Children.Add(field);
        return field;
    }

    private UIElement Settings()
    {
        var panel = Panel();
        var nic = _device.Cli.Running.GetValueOrDefault(TopologyVoice.Port);
        var address = Field(panel, "IPv4 address", nic?.Address == "unassigned" ? "" : nic?.Address ?? "");
        var mask = Field(panel, "Subnet mask", string.IsNullOrEmpty(nic?.Mask) ? "255.255.255.0" : nic.Mask);
        var gateway = Field(panel, "Default gateway", _device.Cli.DefaultGateway);
        TextBox? manager = _device.Kind == "IPPhone"
            ? Field(panel, "Call manager IPv4 address", _device.Cli.Voice.ManagerAddress) : null;
        var feedback = new TextBlock { TextWrapping = TextWrapping.Wrap };
        panel.Children.Add(ButtonFor("Save network settings", () =>
        {
            string remote = manager?.Text.Trim() ?? "";
            if (remote.Length > 0 && !TopologyGre.Address(remote, out _))
            {
                feedback.Text = "Enter a valid call manager IPv4 address.";
                return;
            }
            var error = TopologyEndDevice.Configure(_device, TopologyVoice.Port, address.Text.Trim(), mask.Text.Trim(),
                gateway.Text.Trim(), _device.Cli.HostDnsServer, true, _topology);
            if (error != null) { feedback.Text = error; return; }
            _device.Cli.Voice.ManagerAddress = remote;
            _changed();
            feedback.Text = "Settings saved.";
            if (manager != null) Refresh();
        }));
        var power = new CheckBox { Content = "Power on", IsChecked = _device.PoweredOn, Margin = new Thickness(0, 8, 0, 0) };
        power.Click += (_, _) =>
        {
            _device.PoweredOn = power.IsChecked == true;
            _changed();
            if (manager != null) Refresh();
        };
        panel.Children.Add(power);
        if (manager != null)
        {
            var poe = new CheckBox { Content = "Use switch PoE", IsChecked = _device.Cli.Voice.UsePoe };
            poe.Click += (_, _) => { _device.Cli.Voice.UsePoe = poe.IsChecked == true; _changed(); Refresh(); };
            panel.Children.Add(poe);
        }
        panel.Children.Add(feedback);
        return panel;
    }

    private UIElement Directory()
    {
        var panel = Panel();
        var config = _device.Cli.Voice;
        var enabled = new CheckBox { Content = "Enable call service", IsChecked = config.ServiceEnabled };
        enabled.Click += (_, _) => { config.ServiceEnabled = enabled.IsChecked == true; _changed(); };
        panel.Children.Add(enabled);
        panel.Children.Add(new Label { Content = "IP phone" });
        var phones = new ComboBox { DisplayMemberPath = "Name" };
        panel.Children.Add(phones);
        var number = Field(panel, "Assigned extension", "");
        number.MaxLength = 8;
        var feedback = new TextBlock { TextWrapping = TextWrapping.Wrap };
        phones.DropDownOpened += (_, _) =>
        {
            var selected = phones.SelectedItem;
            phones.ItemsSource = _topology.Devices.Where(d => d.Kind == "IPPhone").OrderBy(d => d.Name).ToArray();
            phones.SelectedItem = selected;
        };
        phones.SelectionChanged += (_, _) =>
            number.Text = phones.SelectedItem is TopologyDevice device ? config.Extensions.GetValueOrDefault(device.Id) ?? "" : "";
        panel.Children.Add(ButtonFor("Save assignment", () =>
        {
            if (phones.SelectedItem is not TopologyDevice phone || !_topology.Devices.Contains(phone))
            { feedback.Text = "Select a phone."; return; }
            string value = number.Text.Trim();
            if (value.Length > 0 && !TopologyVoice.ValidExtension(value))
            { feedback.Text = "Use 2–8 digits for the extension."; return; }
            if (value.Length > 0 && config.Extensions.Any(x => x.Key != phone.Id && x.Value == value && _topology.Devices.Any(d => d.Id == x.Key)))
            { feedback.Text = "That extension is already assigned."; return; }
            foreach (var stale in config.Extensions.Keys.Where(id => !_topology.Devices.Any(d => d.Id == id)).ToArray())
                config.Extensions.Remove(stale);
            if (value.Length == 0) config.Extensions.Remove(phone.Id);
            else config.Extensions[phone.Id] = value;
            _changed();
            feedback.Text = value.Length == 0 ? "Assignment removed." : $"{phone.Name} assigned extension {value}.";
        }));
        panel.Children.Add(feedback);
        return panel;
    }

    private UIElement Phone()
    {
        var panel = Panel();
        panel.Children.Add(new Border
        {
            Background = new SolidColorBrush(Color.FromRgb(225, 239, 248)), CornerRadius = new CornerRadius(8),
            Padding = new Thickness(13), Child = _status
        });
        var number = Field(panel, "Dial extension", "");
        number.MaxLength = 8;
        var keys = new System.Windows.Controls.Primitives.UniformGrid { Columns = 3 };
        foreach (char digit in "123456789")
            keys.Children.Add(ButtonFor(digit.ToString(), () => { if (number.Text.Length < 8) number.Text += digit; }));
        keys.Children.Add(ButtonFor("Clear", () => number.Clear()));
        keys.Children.Add(ButtonFor("0", () => { if (number.Text.Length < 8) number.Text += "0"; }));
        keys.Children.Add(ButtonFor("Back", () => { if (number.Text.Length > 0) number.Text = number.Text[..^1]; }));
        panel.Children.Add(keys);
        _dial.Click += (_, _) =>
        {
            _error.Text = TopologyVoice.Dial(_topology, _device, number.Text.Trim()) ?? "";
            if (_error.Text.Length == 0)
            {
                if (!Monitors.TryGetValue(_topology, out var monitor)) Monitors[_topology] = monitor = new RingMonitor(_topology);
                monitor.Start(_device);
            }
            Refresh();
        };
        _answer.Click += (_, _) => { _error.Text = TopologyVoice.Answer(_topology, _device) ?? ""; Refresh(); };
        _hangUp.Click += (_, _) => { TopologyVoice.HangUp(_topology, _device); _error.Text = ""; Refresh(); };
        var actions = new System.Windows.Controls.Primitives.UniformGrid { Columns = 3 };
        foreach (var button in new[] { _dial, _answer, _hangUp })
        {
            button.Padding = new Thickness(9, 6, 9, 6);
            button.Margin = new Thickness(0, 7, 5, 0);
            actions.Children.Add(button);
        }
        panel.Children.Add(actions);
        panel.Children.Add(_error);
        return panel;
    }


    private void Refresh()
    {
        var call = TopologyVoice.Current(_topology, _device);
        var registration = TopologyVoice.Register(_topology, _device);
        _status.Text = TopologyVoice.Status(_topology, _device, registration);
        bool incoming = call?.Callee == _device.Id;
        if (call != null)
        {
            var other = incoming ? call.CallerExtension : call.CalleeExtension;
            _status.Text += call.Connected ? $"\nConnected to {other}" : incoming ? $"\nRinging · {other} is calling" : $"\nCalling {other}…";
        }
        _dial.IsEnabled = call == null && registration != null;
        _answer.IsEnabled = incoming && call?.Connected == false;
        _hangUp.IsEnabled = call != null;
    }

    private sealed class RingMonitor
    {
        private readonly NetworkTopologyData _topology;
        private readonly DispatcherTimer _timer = new() { Interval = TimeSpan.FromMilliseconds(500) };
        private readonly Dictionary<TopologyDevice, long> _callers = new();
        private readonly MemoryStream _wave = new(TopologyRingTone.Create());
        private readonly SoundPlayer _player;

        internal RingMonitor(NetworkTopologyData topology)
        {
            _topology = topology;
            _player = new SoundPlayer(_wave);
            _timer.Tick += (_, _) => Tick();
        }

        internal void Start(TopologyDevice caller)
        {
            _callers[caller] = Environment.TickCount64 - 3000;
            Tick();
            if (_callers.Count > 0) _timer.Start();
        }

        private void Tick()
        {
            long now = Environment.TickCount64;
            bool play = false;
            foreach (var caller in _callers.Keys.ToArray())
            {
                if (TopologyVoice.Current(_topology, caller) is not { Connected: false })
                    _callers.Remove(caller);
                else if (now - _callers[caller] >= 3000)
                {
                    _callers[caller] = now;
                    play = true;
                }
            }
            if (play)
            {
                try { _player.Play(); }
                catch (InvalidOperationException) { SystemSounds.Exclamation.Play(); }
            }
            if (_callers.Count == 0)
            {
                Monitors.Remove(_topology);
                Stop();
            }
        }

        internal void Stop()
        {
            _timer.Stop();
            _player.Stop();
            _player.Dispose();
            _wave.Dispose();
        }
    }
}

