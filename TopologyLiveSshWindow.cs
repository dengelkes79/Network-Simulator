using System;
using System.IO;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Threading;
using Renci.SshNet;

namespace CertExamStudio_V2._0;

internal sealed class TopologyLiveSshWindow : Window
{
    private readonly TextBox _host, _port, _username, _output;
    private readonly PasswordBox _password;
    private readonly TextBlock _status;
    private readonly Button _connect, _disconnect;
    private readonly ComboBox _backspace;
    private readonly DispatcherTimer _paint = new(DispatcherPriority.Background) { Interval = TimeSpan.FromMilliseconds(16) };
    private readonly SemaphoreSlim _writeLock = new(1, 1);
    private Func<CancellationToken, Task<TopologyBridgeTcpStream>>? _openBridge;
    private TopologySshBridgeRelay? _relay;
    private SshClient? _client;
    private ShellStream? _shell;
    private TopologyTerminalInputQueue? _input;
    private CancellationTokenSource? _session;
    private TopologyTelnetScreen _screen = new();
    private bool _closing, _dirty;
    private int _generation;

    internal static void Open(Window owner) => new TopologyLiveSshWindow { Owner = owner }.Show();
    internal static void Open(Window owner, string host, string username, Action? completed = null)
    {
        var window = new TopologyLiveSshWindow { Owner = owner };
        window._host.Text = host; window._username.Text = username;
        if (completed != null) window.Closed += (_, _) => completed();
        window.Show();
    }
    internal static void OpenBridge(Window owner, NetworkTopologyData topology, TopologyDevice source, string host, string username, Action? completed = null, string? initialPassword = null)
    {
        var window = new TopologyLiveSshWindow { Owner = owner, Title = source.DisplayHostname + " — Bridge SSH — " + host };
        window._host.Text = host; window._username.Text = username;
        window._openBridge = token => TopologyCloudBridge.OpenTcpAsync(topology, source, host, 22, token);
        window._host.IsEnabled = window._port.IsEnabled = false;
        if (!string.IsNullOrEmpty(initialPassword))
        { window._password.Password = initialPassword; window.Loaded += async (_, _) => await window.ConnectAsync(); }
        var simulation = TopologySimulationScheduler.AcquireInteractive(topology);
        window.Closed += (_, _) => { simulation.Dispose(); completed?.Invoke(); };
        window.Show();
    }
    private TopologyLiveSshWindow()
    {
        Title = "Connect to Live Device — SSH"; Width = 1000; Height = 650; MinWidth = 700; MinHeight = 420;
        WindowStartupLocation = WindowStartupLocation.CenterOwner; Background = Brushes.WhiteSmoke;
        var root = new DockPanel { Margin = new Thickness(12) }; Content = root;
        var connection = new Grid { Margin = new Thickness(0, 0, 0, 8) };
        foreach (var width in new[] { new GridLength(1.25, GridUnitType.Star), new GridLength(65), new GridLength(1, GridUnitType.Star), new GridLength(1, GridUnitType.Star), GridLength.Auto, GridLength.Auto })
            connection.ColumnDefinitions.Add(new ColumnDefinition { Width = width });
        DockPanel.SetDock(connection, Dock.Top); root.Children.Add(connection);
        _host = Field(connection, "Host / IP", "", 0); _port = Field(connection, "Port", "22", 1); _username = Field(connection, "Username", "", 2);
        var credentials = new StackPanel { Margin = new Thickness(6, 0, 0, 0) }; Grid.SetColumn(credentials, 3); connection.Children.Add(credentials);
        credentials.Children.Add(new TextBlock { Text = "Password", Margin = new Thickness(0, 0, 0, 3) });
        _password = new PasswordBox { Padding = new Thickness(5) }; credentials.Children.Add(_password);
        _connect = new Button { Content = "Connect", Padding = new Thickness(12, 5, 12, 5), Margin = new Thickness(8, 18, 0, 0), IsDefault = true };
        Grid.SetColumn(_connect, 4); connection.Children.Add(_connect);
        _disconnect = new Button { Content = "Disconnect", Padding = new Thickness(12, 5, 12, 5), Margin = new Thickness(6, 18, 0, 0), IsEnabled = false };
        Grid.SetColumn(_disconnect, 5); connection.Children.Add(_disconnect);
        var header = new DockPanel { Margin = new Thickness(0, 0, 0, 8) }; DockPanel.SetDock(header, Dock.Top); root.Children.Add(header);
        _backspace = new ComboBox { Width = 155, Margin = new Thickness(8, 0, 0, 0), ItemsSource = new[] { "Backspace: BS (Ctrl+H)", "Backspace: DEL" }, SelectedIndex = 0 };
        DockPanel.SetDock(_backspace, Dock.Right); header.Children.Add(_backspace);
        _status = new TextBlock { Text = "Enter credentials, then Connect. Passwords are not saved.", TextWrapping = TextWrapping.Wrap }; header.Children.Add(_status);
        _output = new TextBox { FontFamily = new FontFamily("Consolas"), FontSize = 14, AcceptsReturn = true, TextWrapping = TextWrapping.NoWrap,
            HorizontalScrollBarVisibility = ScrollBarVisibility.Auto, VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
            Foreground = Brushes.White, Background = Brushes.Black, CaretBrush = Brushes.White, Padding = new Thickness(10),
            IsReadOnly = true, IsUndoEnabled = false, IsEnabled = false, Focusable = true };
        root.Children.Add(_output);
        _output.PreviewKeyDown += OnKeyDown;
        _output.PreviewTextInput += async (_, e) => { e.Handled = true; await SendAsync(e.Text); };
        _output.CommandBindings.Add(new CommandBinding(ApplicationCommands.Paste, async (_, e) => { e.Handled = true; await PasteAsync(); }, (_, e) => { e.CanExecute = _shell != null; e.Handled = true; }));
        DataObject.AddPastingHandler(_output, async (_, e) => { var text = e.SourceDataObject.GetData(DataFormats.UnicodeText) as string; e.CancelCommand(); if (text != null) await SendAsync(NormalizePaste(text)); });
        var menu = new ContextMenu(); menu.Items.Add(new MenuItem { Header = "Copy", Command = ApplicationCommands.Copy, CommandTarget = _output }); menu.Items.Add(new MenuItem { Header = "Paste", Command = ApplicationCommands.Paste, CommandTarget = _output }); _output.ContextMenu = menu;
        _paint.Tick += (_, _) => Paint(); _paint.Start();
        _connect.Click += async (_, _) => await ConnectAsync();
        _disconnect.Click += (_, _) => Disconnect("Disconnected.");
        Closed += (_, _) => { _closing = true; _paint.Stop(); Disconnect("Connection closed."); };
    }
    private static TextBox Field(Grid grid, string label, string value, int column)
    {
        var panel = new StackPanel { Margin = new Thickness(column == 0 ? 0 : 6, 0, 0, 0) }; Grid.SetColumn(panel, column); grid.Children.Add(panel);
        panel.Children.Add(new TextBlock { Text = label, Margin = new Thickness(0, 0, 0, 3) });
        var field = new TextBox { Text = value, Padding = new Thickness(5) }; panel.Children.Add(field); return field;
    }
    private async Task ConnectAsync()
    {
        if (_session != null) return;
        if (!int.TryParse(_port.Text.Trim(), out int port) || port is < 1 or > 65535) { _status.Text = "Enter a valid TCP port."; return; }
        string host = _host.Text.Trim(), username = _username.Text.Trim(), password = _password.Password;
        if (host.Length == 0 || username.Length == 0 || password.Length == 0) { _status.Text = "Enter the device address, username, and password."; return; }
        int generation = ++_generation;
        var cancellation = new CancellationTokenSource(); _session = cancellation; var token = cancellation.Token;
        _password.Clear(); SetConnecting(true);
        _status.Text = "Connecting. Review the remote SSH host-key fingerprint when prompted.";
        SshClient? client = null;
        try
        {
            string connectHost = host; int connectPort = port; string origin = "through Windows networking";
            if (_openBridge != null)
            {
                var wire = await _openBridge(token);
                if (generation != _generation || token.IsCancellationRequested) { wire.Dispose(); return; }
                try { _relay = new TopologySshBridgeRelay(wire, token); } catch { wire.Dispose(); throw; }
                connectHost = "127.0.0.1"; connectPort = _relay.Port;
                origin = $"from {wire.LocalAddress}:{wire.LocalPort} through Ethernet bridge";
            }
            var auth = new PasswordAuthenticationMethod(username, password);
            password = "";
            var info = new ConnectionInfo(connectHost, connectPort, username, auth) { Timeout = TimeSpan.FromSeconds(30) };
            client = new SshClient(info); _client = client;
            client.HostKeyReceived += (_, e) =>
            {
                e.CanTrust = false;
                if (token.IsCancellationRequested) return;
                e.CanTrust = Dispatcher.Invoke(() => !_closing && generation == _generation && MessageBox.Show(this,
                    $"SSH host key presented by {host}:{port}\nAlgorithm: {e.HostKeyName} ({e.KeyLength} bits)\n\nSHA-256 fingerprint:\nSHA256:{e.FingerPrintSHA256}\n\nAccept this key for this connection?",
                    "Verify SSH Host Key", MessageBoxButton.YesNo, MessageBoxImage.Warning) == MessageBoxResult.Yes);
            };
            await client.ConnectAsync(token);
            // Shell creation waits for remote channel replies: keep the UI packet pump free.
            var shell = await Task.Run(() => client.CreateShellStream("vt100", TopologyTelnetScreen.Width, TopologyTelnetScreen.Height, 1200, 640, 4096), token);
            if (generation != _generation || token.IsCancellationRequested) { shell.Dispose(); return; }
            _shell = shell;
            _input = new TopologyTerminalInputQueue(async (bytes, ct) =>
            {
                await _writeLock.WaitAsync(ct);
                try { await Task.Run(() => { shell.Write(bytes, 0, bytes.Length); shell.Flush(); }, ct); }
                finally { _writeLock.Release(); }
            }, token, ex => Dispatcher.BeginInvoke(new Action(() => { if (generation == _generation && !_closing) Disconnect("SSH write failed: " + ex.Message); })));
            _screen = new(); _output.Clear();
            _connect.IsEnabled = false; _disconnect.IsEnabled = true; _output.IsEnabled = true; _output.Focus();
            _status.Text = $"SSH connected to {host}:{port} as {username} {origin}. Ctrl+] disconnects.";
            _ = ReadAsync(shell, generation, token);
        }
        catch (Exception ex)
        {
            if (generation == _generation && !_closing) Disconnect("SSH connection failed: " + (_relay?.Error?.Message ?? ex.Message));
        }
    }
    private async Task ReadAsync(ShellStream shell, int generation, CancellationToken token)
    {
        var bytes = new byte[4096]; var chars = new char[4096]; var decoder = Encoding.UTF8.GetDecoder();
        try
        {
            while (!token.IsCancellationRequested)
            {
                int count = await shell.ReadAsync(bytes.AsMemory(), token); if (count == 0) break;
                if (generation != _generation) return;
                string text = new(chars, 0, decoder.GetChars(bytes, 0, count, chars, 0));
                var replies = _screen.Feed(text); _dirty = true;
                foreach (var reply in replies) await SendAsync(Encoding.ASCII.GetString(reply));
            }
            if (generation == _generation && !token.IsCancellationRequested) Disconnect("Remote SSH session ended.");
        }
        catch (Exception ex) when (ex is OperationCanceledException or ObjectDisposedException or IOException or Renci.SshNet.Common.SshException)
        { if (generation == _generation && !token.IsCancellationRequested) Disconnect("SSH stream closed: " + ex.Message); }
    }
    private void Paint()
    {
        if (!_dirty) return; _dirty = false;
        var display = _screen.Render(); _output.Text = display.Text; _output.CaretIndex = display.Caret; _output.ScrollToEnd();
    }
    private async void OnKeyDown(object sender, KeyEventArgs e)
    {
        bool control = Keyboard.Modifiers.HasFlag(ModifierKeys.Control);
        if (control && e.Key == Key.Oem6) { e.Handled = true; Disconnect("Disconnected."); return; }
        if (control && e.Key == Key.C && _output.SelectionLength > 0) return;
        if (control && e.Key is Key.V or Key.A) return;
        string? input = e.Key switch { Key.Space => " ", Key.Enter => "\r", Key.Back => _backspace.SelectedIndex == 1 ? "\x7f" : "\b", Key.Tab => "\t", Key.Escape => "\x1b",
            Key.Up => "\x1b[A", Key.Down => "\x1b[B", Key.Right => "\x1b[C", Key.Left => "\x1b[D", Key.Home => "\x1b[H", Key.End => "\x1b[F", Key.Delete => "\x1b[3~", _ => null };
        if (control && e.Key >= Key.A && e.Key <= Key.Z) input = ((char)(e.Key - Key.A + 1)).ToString();
        if (input != null) { e.Handled = true; await SendAsync(input); }
    }
    private static string NormalizePaste(string text) => text.Replace("\r\n", "\n").Replace('\r', '\n').Replace("\n", "\r");
    private async Task PasteAsync() { try { if (Clipboard.ContainsText()) await SendAsync(NormalizePaste(Clipboard.GetText())); } catch (Exception ex) { _status.Text = "Paste failed: " + ex.Message; } }
    private async Task SendAsync(string text)
    {
        var shell = _shell; int generation = _generation; var token = _session?.Token ?? new CancellationToken(true);
        if (shell == null || text.Length == 0) return;
        if (text.Length > 16384) { _status.Text = "Paste is limited to 16 KiB per operation."; return; }
        try
        {
            if (generation == _generation && _input != null)
                await _input.EnqueueAsync(Encoding.UTF8.GetBytes(text), token);
        }
        catch (Exception ex) { if (generation == _generation && !token.IsCancellationRequested && !_closing) Disconnect("SSH write failed: " + ex.Message); }
    }
    private void SetConnecting(bool connecting)
    {
        _connect.IsEnabled = !connecting; _disconnect.IsEnabled = connecting;
        _host.IsEnabled = _port.IsEnabled = !connecting && _openBridge == null;
        _username.IsEnabled = _password.IsEnabled = !connecting;
    }
    private void Disconnect(string message)
    {
        ++_generation; Paint();
        var session = _session; _session = null; session?.Cancel();
        _input?.Dispose(); _input = null;
        var relay = _relay; _relay = null; relay?.Dispose();
        var shell = _shell; _shell = null; var client = _client; _client = null;
        // SSH.NET disconnect can wait for channel shutdown. Never block the UI dispatcher.
        _ = Task.Run(() => { try { shell?.Dispose(); client?.Dispose(); } catch { } finally { session?.Dispose(); } });
        _password.Clear();
        if (_closing) return;
        SetConnecting(false); _disconnect.IsEnabled = false; _output.IsEnabled = false; _status.Text = message;
    }
}
