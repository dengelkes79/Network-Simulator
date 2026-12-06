using System;
using System.IO;
using System.Net.Sockets;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Threading;

namespace CertExamStudio_V2._0;

internal sealed class TopologyLiveTelnetWindow : Window
{
    private readonly string _host;
    private readonly TextBox _output;
    private readonly TextBlock _status;
    private readonly Func<CancellationToken,Task<Stream>> _open;
    private TcpClient? _client;
    private Stream? _stream;
    private TopologyTerminalInputQueue? _input;
    private readonly CancellationTokenSource _stop=new();
    private readonly SemaphoreSlim _writeLock=new(1,1);
    private readonly TopologyTelnetCodec _codec=new();
    private readonly TopologyTelnetScreen _screen=new();
    private readonly ComboBox _backspace;
    private readonly DispatcherTimer _paint=new(DispatcherPriority.Background){Interval=TimeSpan.FromMilliseconds(16)};
    private bool _dirty;
    private bool _closed,_connected;
    internal static void Open(Window owner,string host,Action? completed=null)
    {
        var window=new TopologyLiveTelnetWindow(host,null){Owner=owner};
        if(completed!=null)window.Closed+=(_,_)=>completed();window.Show();
    }
    internal static void OpenBridge(Window owner,NetworkTopologyData topology,TopologyDevice source,string host,Action? completed=null)
    {
        var window=new TopologyLiveTelnetWindow(host,async token=>await TopologyCloudBridge.OpenTcpAsync(topology,source,host,23,token)){Owner=owner};
        window.Title=source.DisplayHostname+" — Bridge Telnet — "+host;
        var simulation=TopologySimulationScheduler.AcquireInteractive(topology);
        window.Closed+=(_,_)=>{simulation.Dispose();completed?.Invoke();};window.Show();
    }
    private TopologyLiveTelnetWindow(string host,Func<CancellationToken,Task<Stream>>? open)
    {
        _host=host;_open=open??OpenHostAsync;Title="Live Telnet — "+host;Width=900;Height=650;MinWidth=560;MinHeight=360;
        WindowStartupLocation=WindowStartupLocation.CenterOwner;Background=Brushes.WhiteSmoke;
        var root=new DockPanel{Margin=new Thickness(12)};Content=root;
        var header=new DockPanel{Margin=new Thickness(0,0,0,8)};DockPanel.SetDock(header,Dock.Top);root.Children.Add(header);
        var disconnect=new Button{Content="Disconnect",Padding=new Thickness(12,4,12,4)};DockPanel.SetDock(disconnect,Dock.Right);header.Children.Add(disconnect);
        disconnect.Click+=async(_,_)=>await DisconnectAsync();
        _backspace=new ComboBox{Width=155,Margin=new Thickness(8,0,8,0),VerticalAlignment=VerticalAlignment.Center,
            ToolTip="Byte sent by Backspace. BS is the default; choose DEL if required by the remote device."};
        _backspace.Items.Add("Backspace: BS (Ctrl+H)");_backspace.Items.Add("Backspace: DEL");_backspace.SelectedIndex=0;
        DockPanel.SetDock(_backspace,Dock.Right);header.Children.Add(_backspace);
        _status=new TextBlock{Text="Connecting to "+host+":23…",VerticalAlignment=VerticalAlignment.Center,TextWrapping=TextWrapping.Wrap};header.Children.Add(_status);
        _output=new TextBox{FontFamily=new FontFamily("Consolas"),FontSize=14,AcceptsReturn=true,TextWrapping=TextWrapping.NoWrap,
            HorizontalScrollBarVisibility=ScrollBarVisibility.Auto,VerticalScrollBarVisibility=ScrollBarVisibility.Auto,
            Foreground=Brushes.White,Background=Brushes.Black,CaretBrush=Brushes.White,Padding=new Thickness(10),IsReadOnly=true,IsUndoEnabled=false};root.Children.Add(_output);
        _output.PreviewTextInput+=async(_,e)=>{e.Handled=true;await SendTextAsync(e.Text);};
        _output.PreviewKeyDown+=OnKeyDown;
        _output.CommandBindings.Add(new CommandBinding(ApplicationCommands.Paste,async(_,e)=>{e.Handled=true;await PasteAsync();},(_,e)=>{e.CanExecute=_connected;e.Handled=true;}));
        DataObject.AddPastingHandler(_output,async(_,e)=>{var text=e.SourceDataObject.GetData(DataFormats.UnicodeText) as string;e.CancelCommand();if(text!=null)await SendTextAsync(text.Replace("\r\n","\n").Replace('\r','\n').Replace("\n","\r\n"));});
        var menu=new ContextMenu();menu.Items.Add(new MenuItem{Header="Copy",Command=ApplicationCommands.Copy,CommandTarget=_output});menu.Items.Add(new MenuItem{Header="Paste",Command=ApplicationCommands.Paste,CommandTarget=_output});_output.ContextMenu=menu;
        _paint.Tick+=(_,_)=>Paint();_paint.Start();
        Closed+=(_,_)=>{_paint.Stop();_closed=true;_connected=false;_stop.Cancel();_input?.Dispose();_stream?.Dispose();_client?.Dispose();};
        Loaded+=async(_,_)=>{_output.Focus();await ConnectAsync();};
    }
    private async Task<Stream> OpenHostAsync(CancellationToken token)
    {
        _client=new TcpClient();using var timeout=CancellationTokenSource.CreateLinkedTokenSource(token);timeout.CancelAfter(TimeSpan.FromSeconds(10));
        await _client.ConnectAsync(_host,23,timeout.Token);return _client.GetStream();
    }
    private async Task ConnectAsync()
    {
        try
        {
            _stream=await _open(_stop.Token);if(_closed){_stream.Dispose();return;}_connected=true;
            _input=new TopologyTerminalInputQueue((data,token)=>WriteBytesAsync(data),_stop.Token,
                ex=>Dispatcher.BeginInvoke(new Action(()=>{if(!_closed)_status.Text="Telnet write failed: "+ex.Message;})));
            _status.Text=_stream is TopologyBridgeTcpStream bridge?"Connected from "+bridge.LocalAddress+":"+bridge.LocalPort+" through Ethernet bridge. Type in the terminal; Ctrl+] disconnects.":"Connected through Windows networking. Type in the terminal; Ctrl+] disconnects.";
            _output.Focus();var bytes=new byte[4096];
            while(!_stop.IsCancellationRequested)
            {
                int count=await _stream.ReadAsync(bytes.AsMemory(),_stop.Token);if(count==0)break;
                var chunk=_codec.Feed(bytes.AsSpan(0,count));
                // Display the remote prompt before waiting for negotiation ACKs.
                var terminalReplies=_screen.Feed(Encoding.Latin1.GetString(chunk.Data));
                _dirty=true;
                foreach(var reply in terminalReplies)await WriteBytesAsync(TopologyTelnetCodec.Escape(reply));
                foreach(var reply in chunk.Replies)await WriteBytesAsync(reply);
            }
            if(_stream is TopologyBridgeTcpStream tcp&&!_closed)
            {using var timeout=new CancellationTokenSource(TimeSpan.FromSeconds(3));try{await tcp.CloseGracefullyAsync(timeout.Token);}catch(OperationCanceledException){}}
            if(!_closed)_status.Text="Telnet connection closed.";
        }
        catch(OperationCanceledException){if(!_closed)_status.Text="Telnet connection cancelled.";}
        catch(Exception ex){if(!_closed)_status.Text="Telnet connection failed: "+ex.Message;}
        finally{_connected=false;_input?.Dispose();_stream?.Dispose();_client?.Dispose();}
    }
    private void Paint()
    {
        if(!_dirty)return;_dirty=false;
        var display=_screen.Render();_output.Text=display.Text;_output.CaretIndex=display.Caret;_output.ScrollToEnd();
    }
    private async void OnKeyDown(object sender,KeyEventArgs e)
    {
        bool control=Keyboard.Modifiers.HasFlag(ModifierKeys.Control);
        if(control&&e.Key==Key.Oem6){e.Handled=true;await DisconnectAsync();return;}
        if(control&&e.Key==Key.C&&_output.SelectionLength>0)return;
        if(control&&e.Key is Key.V or Key.A)return;
        string? text=e.Key switch{Key.Enter=>"\r\n",Key.Back=>_backspace.SelectedIndex==1?"\x7f":"\b",Key.Space=>" ",Key.Tab=>"\t",Key.Escape=>"\x1b",Key.Up=>"\x1b[A",Key.Down=>"\x1b[B",Key.Right=>"\x1b[C",Key.Left=>"\x1b[D",Key.Delete=>"\x1b[3~",_=>null};
        if(control&&e.Key>=Key.A&&e.Key<=Key.Z)text=((char)(e.Key-Key.A+1)).ToString();
        if(text!=null){e.Handled=true;await SendTextAsync(text);}
    }
    private async Task PasteAsync()
    {try{if(Clipboard.ContainsText())await SendTextAsync(Clipboard.GetText().Replace("\r\n","\n").Replace('\r','\n').Replace("\n","\r\n"));}catch(Exception ex){if(!_closed)_status.Text="Paste failed: "+ex.Message;}}
    private async Task SendTextAsync(string text)
    {
        if(!_connected)return;
        if(text.Length>16384){_status.Text="Paste is limited to 16 KiB per operation.";return;}
        try{await (_input?.EnqueueAsync(TopologyTelnetCodec.Escape(Encoding.ASCII.GetBytes(text)),_stop.Token)??ValueTask.CompletedTask);}
        catch(Exception ex){if(!_closed)_status.Text="Telnet write failed: "+ex.Message;}
    }
    private async Task WriteBytesAsync(byte[] bytes)
    {
        var stream=_stream;if(stream==null)return;await _writeLock.WaitAsync(_stop.Token);
        try{await stream.WriteAsync(bytes.AsMemory(),_stop.Token);await stream.FlushAsync(_stop.Token);}finally{_writeLock.Release();}
    }
    private async Task DisconnectAsync()
    {
        if(_closed)return;_connected=false;_status.Text="Disconnecting…";
        if(_stream is TopologyBridgeTcpStream tcp)
        {using var timeout=new CancellationTokenSource(TimeSpan.FromSeconds(3));try{await tcp.CloseGracefullyAsync(timeout.Token);}catch(Exception){}}
        _stop.Cancel();_stream?.Dispose();_client?.Dispose();if(!_closed)_status.Text="Disconnected.";
    }
}
