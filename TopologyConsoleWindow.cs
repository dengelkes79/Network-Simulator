// CERTEXAM_R68_TERMINAL_LOGGING_SYNC
// CERTEXAM_PBQ_PHASE3_REPORT
// CERTEXAM_R62_CTRL_V_PASTE
// CERTEXAM_R55_TERMINAL_INPUT
// CERTEXAM_R53_CLOSE_ALL_CONSOLES
// CERTEXAM_R49_OSPF_NEIGHBOR_STATES
// CERTEXAM_R47_OSPF_ECMP_OPEN_ALL
// CERTEXAM_R45_LIVE_PEER_SYSLOG
// CERTEXAM_R42_INDEPENDENT_WINDOWS
// CERTEXAM_R41_CABLE_SYSLOG
// PHASE3B_R24_BOOT_AND_ROUTE_MODE
// PHASE3B_R22_RELOAD_20261022
// PHASE3B_R21_ERASE_STARTUP_20261022
// PHASE3B_R20_MULTILINE_PASTE_FIX
// PHASE3B_R19_MULTILINE_PASTE
// PHASE3A_R9_SYSLOG_SVI_20261022
using System;
using System.Collections.Generic;
using System.IO;
using System.Text;
using System.Linq;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Threading;

namespace CertExamStudio_V2._0
{
    // Terminal-style editor: a single keyboard-focusable surface with protected history.
    // CERTEXAM_R84G2_LOGGING_UX
    // CERTEXAM_R84G_SESSION_LOGGING
    public sealed partial class TopologyConsoleWindow : Window
    {
        private readonly TopologyTerminalContext _context;
        private readonly bool _standaloneRemote;
        private TopologyCliEngine _cli => _context.Engine;
        private TopologyRemoteSession? _remoteSession => _context.Remote;
        private bool AwaitingSecret => _context.AwaitingPassword || _cli.AwaitingPassword;
        private readonly Action? _configurationChanged;
        private readonly System.Text.StringBuilder _passwordInput = new();
        private void EndRemoteSession(string reason)
        {
            CancelTerminalBatch();
            if(_traceRunning)++_physicalPingGeneration;
            _passwordInput.Clear();
            if (_context.Return())
            {
                _terminal.IsReadOnly = false;
                Output(reason);
                return;
            }
            _remoteSession?.Dispose();
            StopLogging();
            ++_physicalPingGeneration;_physicalPingStop?.Cancel();
            _pingTimer?.Stop(); _pingTimer = null;
            _ospfStateTimer.Stop();
            _terminal.AppendText("\n" + reason + "\n");
            _terminal.IsReadOnly = true;
            Title = "Disconnected — " + Title;
        }
        private readonly NetworkTopologyData? _linkedTopology;
        private static readonly List<TopologyConsoleWindow> OpenConsoles = new();
        private readonly string _deviceId;
        private readonly bool _asaConsole;
        public static TopologyConsoleWindow? FindOpen(NetworkTopologyData topology, string deviceId, bool directOnly = false) =>
            OpenConsoles.FirstOrDefault(w => ReferenceEquals(w._linkedTopology, topology) &&
                string.Equals(w._deviceId,deviceId,StringComparison.OrdinalIgnoreCase) &&
                (!w._standaloneRemote || !directOnly && w._remoteSession?.Closed == false));
        // Log existing terminals for this particular topology, not other lab instances.
        public static int StartLoggingAllForTopology(NetworkTopologyData topology, string folder)
        {
            var candidates=OpenConsoles.Where(w=>ReferenceEquals(w._linkedTopology,topology) && w._logWriter==null).ToArray();
            if(candidates.Length==0)return 0;
            Directory.CreateDirectory(folder);
            int started=0;
            foreach (var window in candidates)
            {
                if(window._logWriter!=null)continue;
                // Use captured hostname and timestamp; preserve device ID in transcript header.
                var baseName=Path.GetFileNameWithoutExtension(window.DefaultLogFileName());
                var target=Path.Combine(folder,baseName+".log");
                // Never overwrite prior sessions.
                int suffix=2;
                while(File.Exists(target))target=Path.Combine(folder,baseName+"_"+(suffix++)+".log");
                if(window.StartLogging(target))started++;
            }
            return started;
        }
        public static bool HasActiveLogConsoles(NetworkTopologyData topology) =>
            OpenConsoles.Any(w=>ReferenceEquals(w._linkedTopology,topology) && w._logWriter!=null);
        public static int StopLoggingAllForTopology(NetworkTopologyData topology)
        {
            var matches=OpenConsoles.Where(w=>ReferenceEquals(w._linkedTopology,topology)&&w._logWriter!=null).ToArray();
            foreach(var w in matches)w.StopLogging();
            return matches.Length;
        }
        // Close only consoles attached to this designer topology.
        // Window.Close() detaches the terminal; it does not reload a device.
        public static int CloseAllForTopology(NetworkTopologyData topology)
        {
            var sessions=OpenConsoles.Where(w => ReferenceEquals(w._linkedTopology,topology)).ToArray();
            foreach(var window in sessions) window.Close();
            TopologyEndDeviceWindow.CloseForTopology(topology);
            return sessions.Length;
        }
        public static void BeforeCableEdit(NetworkTopologyData topology)
        {
            foreach (var console in OpenConsoles.ToArray())
                if (ReferenceEquals(console._linkedTopology,topology) && console._remoteSession?.Closed != true) console._cli.CaptureTopologyChanges();
        }
        public static void AfterCableEdit(NetworkTopologyData topology)
        {
            foreach (var console in OpenConsoles.ToArray())
                if (ReferenceEquals(console._linkedTopology,topology) && console._remoteSession?.Closed != true)
                { console.DisplayUnsolicited(); }
        }
        // Refresh every console sharing the same topology after a CLI command.
        private void NotifyPeerConsoles()
        {
            if (_linkedTopology == null) return;
            foreach (var peer in OpenConsoles.ToArray())
            {
                if (ReferenceEquals(peer, this) ||
                    !ReferenceEquals(peer._linkedTopology, _linkedTopology) ||
                    !peer.IsLoaded || peer._remoteSession?.Closed == true) continue;
                peer.DisplayUnsolicited();
            }
        }
        private void DisplayUnsolicited()
        {
            if (_context.LoggingIn || _cli.BootInProgress || _powerDevice?.PoweredOn==false || _waitingForOtherBoot) return;
            string lines=_cli.DrainSyslog();
            if (string.IsNullOrEmpty(lines) || _cli.BootInProgress) return;
            // Boot output is completed history, never an editable command buffer.
            // While waiting for Return, deliver events without inventing an EXEC prompt.
            if(_awaitingBootReturn)
            {
                _terminal.AppendText("\n"+lines+"\n");
                _inputStart=_terminal.Text.Length;MoveEnd();return;
            }
            // IOS-style message interruption; never discard typed input.
            if (_cli.ConsoleLoggingSynchronous)
            {
                string pending=TopologyConsoleInputBuffer.Pending(_terminal.Text,_inputStart,_cli.BootInProgress,_awaitingBootReturn,_powerDevice?.PoweredOn!=false);
                int relativeCaret=Math.Max(0,Math.Min(pending.Length,_terminal.CaretIndex-_inputStart));
                // Retain historical terminal text, then redraw the prompt and the
                // complete input buffer after the unsolicited message.
                string addition="\n"+lines+"\n"+_cli.Prompt+" ";
                _terminal.AppendText(addition+pending);
                _inputStart=_terminal.Text.Length-pending.Length;
                _terminal.CaretIndex=_inputStart+relativeCaret;
            }
            else
            {
                // Without logging synchronous a syslog message interrupts the
                // partially typed command, with no automatic prompt redraw.
                string pending=TopologyConsoleInputBuffer.Pending(_terminal.Text,_inputStart,_cli.BootInProgress,_awaitingBootReturn,_powerDevice?.PoweredOn!=false);
                int relativeCaret=Math.Max(0,Math.Min(pending.Length,_terminal.CaretIndex-_inputStart));
                _terminal.AppendText("\n"+lines+"\n"+pending);
                _inputStart=_terminal.Text.Length-pending.Length;
                _terminal.CaretIndex=_inputStart+relativeCaret;
            }
            _terminal.ScrollToEnd();
        }
        private StreamWriter? _logWriter;
        private string? _logPath;
        private bool _logPaused;
        private int _logCommittedLength;
        private bool _logErrorReported;
        private static string SanitizedLine(string line) => TopologyConsoleLogSanitizer.Sanitize(line);
        private void LogCompleteLines(object sender, TextChangedEventArgs e)
        {
            if(_logWriter==null)return;
            if(_logPaused){_logCommittedLength=_terminal.Text.Length;return;}
            var text=_terminal.Text;
            if(_logCommittedLength>text.Length) _logCommittedLength=text.Length;
            // Text mutations to an existing command are uncommitted until Enter.
            int last=text.LastIndexOf('\n');
            if(last<_logCommittedLength)return;
            string chunk=text.Substring(_logCommittedLength,last+1-_logCommittedLength);
            try
            {
                foreach(var line in chunk.Split('\n'))
                    if(line.Length>0)_logWriter.WriteLine("["+DateTimeOffset.Now.ToString("yyyy-MM-dd HH:mm:ss.fff zzz")+"] "+SanitizedLine(line.TrimEnd('\r')));
                _logCommittedLength=last+1;
            }
            catch(Exception ex)
            {
                StopLogging();
                if(!_logErrorReported){_logErrorReported=true;MessageBox.Show(this,"Console logging stopped: "+ex.Message,"Logging error");}
            }
        }
        private void UpdateLoggingTitle()
        {
            Title=(_remoteSession == null ? "Device Console — " : _remoteSession.Protocol.ToUpperInvariant() + " — ") + ConsoleIdentityCaption() +
                " (simulated)"+(_logWriter!=null?(_logPaused?" [PAUSED]":" [REC]"):"");
        }
        public bool StartLogging(string destination)
        {
            if(_logWriter!=null)return false;
            try
            {
                _logWriter=new StreamWriter(new FileStream(destination,FileMode.CreateNew,FileAccess.Write,FileShare.Read),
                    new UTF8Encoding(false)){AutoFlush=true};
                _logPath=Path.GetFullPath(destination);
                _logPaused=false;_logErrorReported=false;
                _logCommittedLength=_terminal.Text.Length;
                _logWriter.WriteLine("CertExam Studio simulated console transcript");
                _logWriter.WriteLine("Device: "+_cli.Prompt.Split('(')[0].TrimEnd('>', '#'));
                _logWriter.WriteLine("Logging started: "+DateTimeOffset.Now.ToString("O"));
                _logWriter.WriteLine("---");
                UpdateLoggingTitle();return true;
            }
            catch(Exception ex)
            {
                _logWriter?.Dispose();_logWriter=null;_logPath=null;
                MessageBox.Show(this,"Unable to start console logging: "+ex.Message,"Logging error");return false;
            }
        }
        public void StopLogging(bool showSavedPath=false)
        {
            if(_logWriter==null)return;
            string? savedPath=_logPath;
            Exception? failure=null;
            try
            {
                _logWriter.WriteLine("---");
                _logWriter.WriteLine("Logging stopped: "+DateTimeOffset.Now.ToString("O"));
            }
            catch(Exception ex){failure=ex;}
            finally
            {
                try{_logWriter.Dispose();}
                catch(Exception ex){failure??=ex;}
                _logWriter=null;
                _logPath=null;
                _logPaused=false;
                UpdateLoggingTitle();
            }
            // Only an individual menu action shows a dialog. Bulk stop,
            // window close, and error paths remain non-interactive.
            if(!showSavedPath)return;
            if(failure!=null)
                MessageBox.Show(this,"Logging stopped, but the transcript may be incomplete.\n"+
                    "File: "+(savedPath??"(unknown)")+"\n"+failure.Message,
                    "Console Logging",MessageBoxButton.OK,MessageBoxImage.Warning);
            else
                MessageBox.Show(this,"Console log saved to:\n"+(savedPath??"(unknown)"),
                    "Console Logging",MessageBoxButton.OK,MessageBoxImage.Information);
        }
        // Filename uses the current IOS hostname, not the internal topology ID.
        private string DefaultLogFileName()
        {
            string hostname=_cli.Prompt.Split('(')[0].TrimEnd('>', '#').Trim();
            var invalid=Path.GetInvalidFileNameChars();
            string safe=string.Concat(hostname.Select(ch=>invalid.Contains(ch) ||
                ch=='<' || ch=='>' || ch==':' || ch=='"' || ch=='/' || ch=='\\' ||
                ch=='|' || ch=='?' || ch=='*' || char.IsControl(ch) ? '_' : ch));
            safe=safe.Trim().TrimEnd('.');
            if(string.IsNullOrWhiteSpace(safe))safe="Device";
            return safe+"_"+DateTime.Now.ToString("yyyy-MM-dd_HH-mm-ss")+".log";
        }
        private void ChooseStartLogging()
        {
            var save=new Microsoft.Win32.SaveFileDialog{
                Title="Save console session transcript",Filter="Log files (*.log)|*.log|Text files (*.txt)|*.txt",
                FileName=DefaultLogFileName(),OverwritePrompt=true
            };
            if(save.ShowDialog(this)!=true)return;
            // Explicit overwrite confirmation comes from the Save dialog; StreamWriter CreateNew is deliberate.
            // If the file already exists, use a distinct name so prior evidence is never silently destroyed.
            string path=save.FileName; int suffix=2;
            while(File.Exists(path)){
                var folder=Path.GetDirectoryName(save.FileName)!;
                path=Path.Combine(folder,Path.GetFileNameWithoutExtension(save.FileName)+"_"+(suffix++)+Path.GetExtension(save.FileName));
            }
            StartLogging(path);
        }
        private DispatcherTimer? _pingTimer;
        private bool _physicalPingBusy;
        private bool _traceRunning;
        private IDisposable? _probePacketLease;
        private int _physicalPingGeneration;
        private System.Threading.CancellationTokenSource? _physicalPingStop;
        private readonly System.Collections.Generic.List<long> _physicalPingTimes=new();
        private string _pingTransport="";
        private string _pingDestination="";
        private int _pingTotal,_pingSent,_pingSucceeded;
        private readonly TextBox _terminal;
        private readonly List<string> _commands = new();
        private int _historyIndex;
        private int _inputStart;
        private readonly DispatcherTimer _ospfStateTimer = new DispatcherTimer
        { Interval=TimeSpan.FromMilliseconds(250) };
        private DispatcherTimer? _bootTimer;
        private int _bootStep;
        private bool _awaitingBootReturn;
        private int _initialSetupStep; // 0=inactive, 1=opt-in, 2=hostname, 3=save confirmation
        // Educational IOS-style bootstrap; no fabricated Cisco hardware or IOS image.
        private static readonly string[] BootLines = {
            "System Bootstrap, CertExam Studio simulated router",
            "Copyright (c) CertExam Studio. Educational simulator.",
            "Initializing simulated platform and memory...",
            "POST: simulated hardware checks passed",
            "Locating simulated system image...",
            "Loading CertExam Studio routing software...",
            "################################################ [OK]",
            "Initializing network interfaces...",
            "Checking simulated NVRAM for startup configuration..."
        };
        private void StartBoot()
        {
            // A reload must never start a second animation while the first is active.
            if(_bootTimer!=null)return;
            if (_remoteSession != null)
            {
                // The device completes its reload after the remote transport has disconnected.
                var reloadingEngine = _cli;
                var reloadTimer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(3) };
                reloadTimer.Tick += (_, _) =>
                {
                    reloadTimer.Stop();
                    try { reloadingEngine.FinishBoot(); _configurationChanged?.Invoke(); NotifyPeerConsoles(); }
                    catch (Exception ex) { AppDiagnostics.Record("Complete remote device reload", ex); }
                };
                reloadTimer.Start(); EndRemoteSession("Device reloading; remote connection closed."); return;
            }
            _terminal.IsReadOnly = true;
            _bootStep = 0;
            _terminal.AppendText("\n");
            _bootTimer = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(250) };
            _bootTimer.Tick += (_, _) =>
            {
                if (_bootStep < BootLines.Length)
                {
                    var bootLine=BootLines[_bootStep++];
                    if(_powerDevice?.Kind is "Switch" or "Layer3Switch")bootLine=bootLine.Replace("simulated router","simulated switch");
                    if(_asaConsole)bootLine=bootLine.Replace("simulated router","simulated Cisco ASA").Replace("routing software","ASA firewall software");
                    _terminal.AppendText(bootLine + "\n");
                    _inputStart=_terminal.Text.Length;
                    MoveEnd();
                    return;
                }
                _bootTimer!.Stop();
                _bootTimer = null;
                _cli.FinishBoot();
                if(!string.IsNullOrEmpty(_cli.MotdBanner))
                    _terminal.AppendText("\n"+_cli.MotdBanner+"\n\n");
                _terminal.AppendText(_cli.LastReloadHadStartup
                    ? "Startup configuration loaded.\nPress RETURN to get started!\n"
                    : "No startup configuration found in simulated NVRAM.\nPress RETURN to begin initial setup.\n");
                _awaitingBootReturn = true;
                _inputStart=_terminal.Text.Length;
                _terminal.IsReadOnly = false;
                MoveEnd();
            };
            _bootTimer.Start();
        }
        public TopologyConsoleWindow(TopologyDevice device, NetworkTopologyData? topology = null, Action? onConfigurationChanged = null, TopologyRemoteSession? remoteSession = null)
        {
            _consoleDevice=device;
            _linkedTopology=topology;
            _powerDevice=TopologyDevicePower.Supported(device)?device:null;
            _deviceId=device.Id;
            _asaConsole=device.Kind=="Firewall";
            _configurationChanged = onConfigurationChanged;
            _standaloneRemote = remoteSession != null;
            _context = new TopologyTerminalContext(device, topology, onConfigurationChanged, remoteSession);
            // CERTEXAM_R84B_MODE_AND_TITLE_FIX: title follows configured hostname, not topology R1/R4 alias.
            Title="Device Console — "+ConsoleIdentityCaption()+" (simulated)";
            Width=850;Height=510;MinWidth=420;MinHeight=240;
            ResizeMode=ResizeMode.CanResize;
            ShowInTaskbar=true;
            WindowStartupLocation=WindowStartupLocation.CenterScreen;
            _terminal=new TextBox {
                FontFamily=new FontFamily("Consolas"),FontSize=14,
                AcceptsReturn=true,AcceptsTab=false,
              //  SpellCheck.IsEnabled=false,
                TextWrapping=TextWrapping.NoWrap,
                HorizontalScrollBarVisibility=ScrollBarVisibility.Auto,
                VerticalScrollBarVisibility=ScrollBarVisibility.Auto,
                Foreground=new SolidColorBrush(Color.FromRgb(178,232,189)),
                Background=new SolidColorBrush(Color.FromRgb(19,25,32)),
                BorderThickness=new Thickness(0),Padding=new Thickness(12),
                CaretBrush=Brushes.White,
                IsUndoEnabled=false
            };
            SpellCheck.SetIsEnabled(_terminal, false);
            _terminal.Text="CertExam Studio simulated console (not Cisco IOS)\nType ? for help; Tab completes; Up/Down history; Ctrl+L clears.\n";
            if(device.PoweredOn&&!string.IsNullOrEmpty(_cli.MotdBanner))_terminal.Text+="\n"+_cli.MotdBanner+"\n";
            if(device.PoweredOn && device.Cli.IsBooting){_waitingForOtherBoot=true;_terminal.AppendText("Device is booting. Waiting for startup to finish...\n");_inputStart=_terminal.Text.Length;_terminal.IsReadOnly=true;}
            else if(device.PoweredOn)AppendPrompt();
            else {_terminal.AppendText("Device is powered off. Start File > Log, then use Control > Physical device and power.\n");_inputStart=_terminal.Text.Length;_terminal.IsReadOnly=true;}
            _terminal.TextChanged+=LogCompleteLines;
            _terminal.PreviewKeyDown+=OnKeyDown;
            Closed+=(_,_)=>{++_physicalPingGeneration;_physicalPingStop?.Cancel();_physicalPingStop?.Dispose();_pingTimer?.Stop();_pingTimer=null;_probePacketLease?.Dispose();};
            _terminal.PreviewTextInput+=OnTextInput;
            DataObject.AddPastingHandler(_terminal, OnPasting);
            CommandManager.AddPreviewExecutedHandler(_terminal, (_, e) =>
            {
                if (e.Command == ApplicationCommands.Cut &&
                    (_terminal.SelectionStart < InputStart || AwaitingSecret))
                    e.Handled = true;
            });
            InitializeTerminalMenus();
            _cli.CaptureTopologyChanges();
            OpenConsoles.Add(this);
            var simulation=topology==null?null:TopologySimulationScheduler.Acquire(topology);
            Closed+=(_,_)=>simulation?.Dispose();
            _ospfStateTimer.Tick += (_,_) =>
            {
                try
                {
                    RefreshDeviceConfigState();
                    if (_remoteSession != null && !_remoteSession.IsConnected(out var disconnected))
                    { EndRemoteSession(disconnected); return; }
                    if(_cli.BootInProgress || _powerDevice?.PoweredOn==false)return;
                    if(_waitingForOtherBoot){if(_powerDevice?.Cli.IsBooting==true)return;_waitingForOtherBoot=false;_terminal.IsReadOnly=false;_terminal.AppendText("Startup complete.\n");_context.BeginConsoleLogin();AppendPrompt();}
                    // DrainSyslog already observes all protocol state once.
                    DisplayUnsolicited();
                }
                catch(Exception ex)
                {
                    _ospfStateTimer.Stop();
                    ReportTerminalError("Refresh console state (automatic refresh stopped)", ex);
                }
            };
            _ospfStateTimer.Start();
            Closed+=(_,_)=>{ _physicalWindow?.Close(); if(_cli.BootInProgress && _powerDevice?.PoweredOn==true){var engine=_cli;int generation=_powerDevice.PowerGeneration;var timer=new DispatcherTimer {Interval=TimeSpan.FromSeconds(3)};timer.Tick+=(_,_)=>{timer.Stop();if(_powerDevice.PoweredOn&&_powerDevice.PowerGeneration==generation&&engine.BootInProgress)engine.FinishBoot();_configurationChanged?.Invoke();};timer.Start();} _context.Dispose(); _bootTimer?.Stop(); _ospfStateTimer.Stop(); StopLogging(); OpenConsoles.Remove(this); };
            Loaded+=(_,_)=>Dispatcher.BeginInvoke(new Action(()=>{_terminal.Focus();MoveEnd();}),DispatcherPriority.Input);
        }
        private void MoveEnd(){_terminal.CaretIndex=_terminal.Text.Length;_terminal.ScrollToEnd();}
        // WPF can shorten the TextBox before a console callback reads its input.
        // A stale boundary means there is no identifiable pending command.
        private int InputStart => Math.Clamp(_inputStart, 0, _terminal.Text.Length);
        private string Current => _terminal.Text[InputStart..];

        private void ClearConsole(bool preserveInput)
        {
            string pending = preserveInput ? Current : "";
            _inputStart = _logCommittedLength = 0;
            _terminal.Clear();
            AppendPrompt();
            if (preserveInput)
            {
                ReplaceInput(pending);
                _logCommittedLength = _terminal.Text.Length;
            }
        }
        private void AppendPrompt()
        {
            // Keep title synchronized after hostname changes and simulated reloads.
            // A new prompt means all preceding text is completed history.
            if(_powerDevice?.PoweredOn==false){_inputStart=_terminal.Text.Length;return;}
            _inputStart = _terminal.Text.Length;
            TrimConsoleScrollback();
            UpdateLoggingTitle();
            _terminal.AppendText(_context.LoggingIn ? _context.LoginPrompt : _cli.Prompt+" ");
            _inputStart=_terminal.Text.Length;
            MoveEnd();
        }
        private void TrimConsoleScrollback()
        {
            int remove = SimulatorMemoryBounds.ConsolePrefixToRemove(_terminal.Text, InputStart);
            if (remove == 0) return;
            // Completed output was already written by TextChanged. Removing visual
            // history must neither duplicate it in the log nor reset its watermark.
            _terminal.TextChanged -= LogCompleteLines;
            try
            {
                _terminal.Select(0, remove);
                _inputStart = InputStart - remove;
                _logCommittedLength = Math.Max(0, _logCommittedLength - remove);
                _terminal.SelectedText = "";
            }
            finally { _terminal.TextChanged += LogCompleteLines; }
        }
        private void ReplaceInput(string value)
        {
            _inputStart = InputStart;
            _terminal.Select(_inputStart, _terminal.Text.Length - _inputStart);
            _terminal.SelectedText=value;
            MoveEnd();
        }
        private void Output(string response)
        {
            _terminal.AppendText("\n"+response+"\n");
            AppendPrompt();
        }
        private void StartLivePing(string destination, TopologyPingOptions options, string source)
        {
            _physicalPingStop?.Cancel();_physicalPingStop?.Dispose();_physicalPingStop=new();
            int generation=++_physicalPingGeneration;_physicalPingTimes.Clear();_pingTransport="";
            _probePacketLease?.Dispose();_probePacketLease=_linkedTopology==null?null:TopologySimulationScheduler.AcquireInteractive(_linkedTopology);
            _pingDestination=destination;
            _pingTotal=options.Count;_pingSent=0;_pingSucceeded=0;
            _terminal.AppendText("\nType escape sequence to abort.\n");
            bool needsDns=!TopologyStaticRouting.ParseIp(destination,out _);
            if(!needsDns)_terminal.AppendText(options.Header(destination,source)+"\n");
            _terminal.IsReadOnly=true;
            _pingTimer=new DispatcherTimer{Interval=TimeSpan.FromMilliseconds(350)};
            _pingTimer.Tick+=async (_,_)=>{
                if(_physicalPingBusy||generation!=_physicalPingGeneration)return;_physicalPingBusy=true;
                try
                {
                    if(needsDns)
                    {
                        var resolved=await _cli.ResolveLivePingAsync(destination,_physicalPingStop.Token);
                        if(generation!=_physicalPingGeneration||_pingTimer==null)return;
                        if(resolved.Address.Length==0)
                        {
                            _pingTimer.Stop();_pingTimer=null;
                            _probePacketLease?.Dispose();_probePacketLease=null;
                            _terminal.IsReadOnly=false;
                            Output(resolved.Error);
                            return;
                        }
                        needsDns=false;_pingDestination=resolved.Address;
                        _terminal.AppendText($"Resolved {destination} to {_pingDestination}.\n"+options.Header(_pingDestination,source)+"\n");
                    }
                    var reply=await _cli.ProbePingAsync(_pingDestination, _physicalPingStop.Token, options);
                    if(generation!=_physicalPingGeneration||_pingTimer==null)return;
                    bool result=reply.Success;
                    string origin=reply.Handled?reply.Origin:"simulated";
                    if(origin!=_pingTransport){_terminal.AppendText("\nProbe transport: "+origin+"\n");_pingTransport=origin;}
                    if(reply.IsPhysicalEthernet)
                    {if(result)_physicalPingTimes.Add(reply.Milliseconds);else if (!options.Verbose) _terminal.AppendText("\n"+reply.Status+"\n");}
                    else if (!options.DatagramSize.HasValue && !options.DontFragment)
                        _cli.ObservePingProbe(_pingDestination,result,_pingSent+1);
                    _pingSent++;
                    if(result)_pingSucceeded++;
                    if (options.Verbose)
                        _terminal.AppendText($"\nProbe {_pingSent}: " + (result
                            ? $"reply from {_pingDestination}, time={reply.Milliseconds} ms" + (reply.Ttl > 0 ? $", TTL={reply.Ttl}" : "")
                            : reply.Status.Length > 0 ? reply.Status : "no reply") + "\n");
                    else
                    {
                        _terminal.AppendText(result ? "!" :
                            (!reply.Handled && reply.Status.StartsWith("ICMP type 3 code 4", StringComparison.Ordinal) ? "M" : "."));
                        if (!reply.Handled && !result && reply.Status.Length > 0)
                            _terminal.AppendText("\n" + reply.Status + "\n");
                    }
                    MoveEnd();
                    if(_pingSent>=_pingTotal)StopLivePing(false);
                }
                catch(Exception ex)
                {
                    AppDiagnostics.Record("Device console ping",ex);
                    StopLivePing(true);
                }
                finally{_physicalPingBusy=false;}
            };
            _pingTimer.Start();
        }
        private void StopLivePing(bool interrupted)
        {
            if(_traceRunning){_physicalPingStop?.Cancel();return;}
            if(_pingTimer==null)return;
            _pingTimer.Stop();_pingTimer=null;++_physicalPingGeneration;_physicalPingStop?.Cancel();
            _probePacketLease?.Dispose();_probePacketLease=null;
            _terminal.IsReadOnly=false;
            int percentage=_pingSent==0?0:(int)Math.Round(100.0*_pingSucceeded/_pingSent);
            string summary=$"\nSuccess rate is {percentage} percent ({_pingSucceeded}/{_pingSent})";
            if(_physicalPingTimes.Count>0)summary+=$"\nround-trip min/avg/max = {_physicalPingTimes.Min()}/{_physicalPingTimes.Average():0.##}/{_physicalPingTimes.Max()} ms (Ethernet measurements)";
            else if(_pingSucceeded>0)summary+="\nround-trip min/avg/max = 1/1/1 ms (simulated)";
            if(interrupted)summary="\nPing interrupted."+summary;
            Output(summary);
        }
        private bool TryLiveTrace(string command)
        {
            if(!_cli.TryLiveTraceArguments(command,out string address))return false;
            RunLiveTrace(address);return true;
        }
        private async void RunLiveTrace(string address)
        {
            _physicalPingStop?.Cancel();_physicalPingStop?.Dispose();_physicalPingStop=new();
            int generation=++_physicalPingGeneration;_traceRunning=true;_terminal.IsReadOnly=true;
            using var lease=_linkedTopology==null?null:TopologySimulationScheduler.AcquireInteractive(_linkedTopology);
            _terminal.AppendText("\nType escape sequence to abort.\n");
            try
            {
                await _cli.RoutedTraceAsync(address,_physicalPingStop.Token,line=>{
                    if(generation==_physicalPingGeneration){_terminal.AppendText(line+"\n");MoveEnd();}
                });
            }
            catch(OperationCanceledException){if(generation==_physicalPingGeneration)_terminal.AppendText("Trace interrupted.\n");}
            catch(Exception ex){AppDiagnostics.Record("Routed traceroute",ex);if(generation==_physicalPingGeneration)_terminal.AppendText("Traceroute failed: "+ex.Message+"\n");}
            finally
            {
                _traceRunning=false;
                if(generation==_physicalPingGeneration){_terminal.IsReadOnly=false;AppendPrompt();}
            }
        }
        private bool TryLivePing(string command)
        {
            if (!_cli.TryLivePingArguments(command, out string address, out TopologyPingOptions options, out string source, allowRoutedDns:true)) return false;
            StartLivePing(address, options, source);
            return true;
        }
        private void Submit()
        {
            if (_remoteSession != null && !_remoteSession.IsConnected(out var disconnected))
            { EndRemoteSession(disconnected); return; }
            _remoteSession?.Touch();
            if (_powerDevice?.PoweredOn==false || _cli.BootInProgress || _pingTimer!=null || _traceRunning) return;
            if (_awaitingBootReturn)
            {
                _awaitingBootReturn = false;
                _cli.AcknowledgeBootReturn();
                if (!_cli.LastReloadHadStartup)
                {
                    _initialSetupStep=1;
                    _terminal.AppendText("\nWould you like to enter the initial configuration dialog? [yes/no]: ");
                    _inputStart=_terminal.Text.Length;
                    MoveEnd();
                }
                else { _context.BeginConsoleLogin(); AppendPrompt(); }
                return;
            }
            bool password = AwaitingSecret;
            int inputStart = InputStart;
            string entered = Current;
            int promptWidth = inputStart - (inputStart == 0 ? -1 : _terminal.Text.LastIndexOf('\n', inputStart - 1)) - 1;
            var input = password ? _passwordInput.ToString() : _cli.AwaitingMotdBanner ? Current : Current.Trim();
            if (password) _passwordInput.Clear();
            if (_context.LoggingIn)
            {
                try { Output(_context.SubmitLogin(input)); }
                catch (Exception ex)
                {
                    _context.CancelLogin();
                    AppDiagnostics.Record("Authenticate inline remote session", ex);
                    Output("% Unable to open remote session. See " + AppDiagnostics.LogPath);
                }
                return;
            }
            if(_initialSetupStep!=0)
            {
                HandleInitialSetup(input);
                return;
            }
            if(input.Length>0 || password)
            {
                if (!password) { _commands.Add(input);
                    if (_commands.Count > SimulatorMemoryBounds.CommandHistory) _commands.RemoveRange(0, _commands.Count - SimulatorMemoryBounds.CommandHistory);
                    _historyIndex=_commands.Count; }
                try
                {
                    if (!password && _context.TryStart(input, _cli.CanStartLivePing, out var remoteResponse))
                    { Output(remoteResponse); return; }
                }
                catch (Exception ex)
                {
                    _context.CancelLogin();
                    AppDiagnostics.Record("Start inline remote session", ex);
                    Output("% Unable to start remote session. See " + AppDiagnostics.LogPath); return;
                }
                if(!password && (TryLiveTrace(input)||TryLivePing(input)))return;
                string output;
                try
                {
                    output=_cli.Execute(input);
                    if (!password && _cli.InvalidCommandOffset is int offset &&
                        output == "% Invalid input detected or incomplete command.")
                    {
                        int leadingWhitespace = entered.Length - entered.TrimStart().Length;
                        output = new string(' ', promptWidth + leadingWhitespace + offset) +
                            "^\n% Invalid input detected at '^' marker.";
                    }
                }
                catch(Exception ex)
                {
                    AppDiagnostics.Record("CLI command on "+_cli.Prompt+" (command processing)",ex);
                    Output("% Internal simulator error while processing command. "+
                        "See "+AppDiagnostics.LogPath);
                    return;
                }
                if (_cli.RemoteExitRequested) { EndRemoteSession("Connection closed."); return; }
                var messages=_cli.DrainSyslog();
                if (!string.IsNullOrEmpty(messages))
                    output = string.IsNullOrEmpty(output) ? messages : output + "\n" + messages;
                if (_cli.BootInProgress)
                {
                    if(!string.IsNullOrEmpty(output))Output(output);
                    StartBoot();
                }
                else Output(output);
                NotifyPeerConsoles();
            }
            else
            {
                if (_cli.AwaitingMotdBanner)
                {
                    var response=_cli.Execute("");
                    Output(response);
                }
                else if (_cli.AwaitingConfirmation)
                {
                    var response = _cli.Execute("");
                    if (_cli.BootInProgress) StartBoot();
                    else Output(response);
                }
                else Output("");
            }
        }
        private void HandleInitialSetup(string input)
        {
            void Ask(string message)
            {
                _terminal.AppendText("\n"+message);
                _inputStart=_terminal.Text.Length;
                MoveEnd();
            }
            bool yes=input.Equals("yes",StringComparison.OrdinalIgnoreCase) ||
                input.Equals("y",StringComparison.OrdinalIgnoreCase);
            bool no=input.Equals("no",StringComparison.OrdinalIgnoreCase) ||
                input.Equals("n",StringComparison.OrdinalIgnoreCase);
            if(_initialSetupStep==1)
            {
                if(no)
                {
                    _initialSetupStep=0;
                    _terminal.AppendText("\nInitial configuration dialog skipped.\n");
                    AppendPrompt();
                }
                else if(yes)
                {
                    _initialSetupStep=2;
                    Ask("Enter host name [Router]: ");
                }
                else Ask("Please enter 'yes' or 'no': ");
                return;
            }
            if(_initialSetupStep==2)
            {
                var hostname=string.IsNullOrWhiteSpace(input)?"Router":input.Trim();
                if(hostname.Any(c=>!char.IsLetterOrDigit(c) && c!='-') || hostname.Length>63)
                {
                    Ask("% Invalid hostname. Use letters, digits and hyphens (max 63 characters).\nEnter host name [Router]: ");
                    return;
                }
                _cli.Execute("enable");
                _cli.Execute("configure terminal");
                var result=_cli.Execute("hostname "+hostname);
                _cli.Execute("end");
                if(result.StartsWith("%",StringComparison.Ordinal))
                {
                    Ask(result+"\nEnter host name [Router]: ");
                    return;
                }
                _initialSetupStep=3;
                Ask("Save this basic configuration to simulated NVRAM? [yes/no]: ");
                return;
            }
            if(_initialSetupStep==3)
            {
                if(!yes && !no)
                {
                    Ask("Please enter 'yes' or 'no': ");
                    return;
                }
                if(yes)_cli.Execute("write memory");
                _initialSetupStep=0;
                _terminal.AppendText(yes
                    ? "\nBasic configuration saved. Configure interfaces and routing protocols from the CLI.\n"
                    : "\nBasic configuration kept in running-config only.\n");
                AppendPrompt();
            }
        }
        // Execute pasted configuration lines in order; each line sees the new CLI mode.
        // Clipboard paste does not edit historical console output.
        private void PasteFromClipboard()
        {
            RunTerminalAction("Read clipboard", () =>
            {
                // Keep clipboard contention and unavailable remote clipboard providers
                // from escaping the input event handler.
                if(Clipboard.ContainsText(TextDataFormat.UnicodeText))
                    ShowPastePreview(Clipboard.GetText(TextDataFormat.UnicodeText));
                else if(Clipboard.ContainsText(TextDataFormat.Text))
                    ShowPastePreview(Clipboard.GetText(TextDataFormat.Text));
            });
        }
        private void OnPasting(object sender, DataObjectPastingEventArgs e)
        {
            // Always cancel WPF's default paste before accessing external data, so a
            // failed clipboard read cannot fall through into protected terminal text.
            e.CancelCommand();
            RunTerminalAction("Read pasted text", () =>
            {
                if (!e.SourceDataObject.GetDataPresent(DataFormats.UnicodeText) &&
                    !e.SourceDataObject.GetDataPresent(DataFormats.Text)) return;
                var format = e.SourceDataObject.GetDataPresent(DataFormats.UnicodeText)
                    ? DataFormats.UnicodeText : DataFormats.Text;
                ShowPastePreview(e.SourceDataObject.GetData(format) as string ?? "");
            });
        }

        private void PasteText(string text)
        {
            if (_powerDevice?.PoweredOn==false || _remoteSession?.Closed == true || _cli.BootInProgress || _awaitingBootReturn) return;
            if (string.IsNullOrEmpty(text)) return;
            if (_context.LoggingIn && !AwaitingSecret)
            {
                ReplaceInput(Current + text.Split(new[] { '\r', '\n' }, StringSplitOptions.None)[0]);
                return;
            }
            if (_remoteSession == null && !AwaitingSecret && _cli.TryPrepareSwitchConfigPaste(text, out var configuration))
            {
                _pasteCommands.EnqueueDeferred(() =>
                {
                    ReplaceInput("");
                    return _cli.BeginSwitchConfigPaste();
                });
                foreach (string command in configuration.Split('\n'))
                    _pasteCommands.Enqueue(command);
                _pasteTimer.Start();
                PumpPasteCommands();
                return;
            }
            if(_pingTimer!=null || _traceRunning || _pasteCommands.Count>0)
            {
                foreach(var line in text.Replace("\r\n","\n").Replace('\r','\n').TrimEnd('\n').Split('\n'))
                    _pasteCommands.Enqueue(line);
                _pasteTimer.Start();return;
            }
            if (AwaitingSecret)
            {
                _passwordInput.Append(text.Replace("\r", "").Replace("\n", ""));
                ReplaceInput(new string('*', _passwordInput.Length)); return;
            }
            _inputStart = InputStart;
            var normalized = text.Replace("\r\n", "\n").Replace('\r', '\n');
            if (_terminal.SelectionStart < InputStart) MoveEnd();
            if (!normalized.Contains("\n"))
            {
                var start = Math.Max(InputStart, _terminal.SelectionStart);
                var len = _terminal.SelectionStart >= InputStart ? _terminal.SelectionLength : 0;
                _terminal.Select(start, Math.Min(len, _terminal.Text.Length - start));
                _terminal.SelectedText = normalized;
                MoveEnd();
                return;
            }
            if (_terminal.SelectionStart >= InputStart && _terminal.SelectionLength > 0)
                _terminal.SelectedText = "";
            var lines = normalized.Split('\n');
            for (int index=0;index<lines.Length;index++)
            {
                if(index==lines.Length-1 && lines[index].Length==0)break;
                _pasteCommands.Enqueue(lines[index].TrimEnd());
            }
            _pasteTimer.Start();
            PumpPasteCommands();
        }
        private void OnTextInput(object sender,TextCompositionEventArgs e)
        {
            if (_powerDevice?.PoweredOn==false || _cli.BootInProgress || _remoteSession?.Closed == true || _pingTimer!=null || _traceRunning || _pasteCommands.Count>0) { e.Handled = true; return; }
            _inputStart = InputStart;
            if (AwaitingSecret)
            {
                _passwordInput.Append(e.Text); ReplaceInput(new string('*', _passwordInput.Length));
                e.Handled = true; return;
            }
            if(!_context.LoggingIn && e.Text=="?")
            {
                var partial=_terminal.SelectionStart>=InputStart?Current:"";
                Output(_cli.Help(partial));
                ReplaceInput(partial);
                e.Handled=true;
                return;
            }
            if(_terminal.SelectionStart<InputStart)
            {
                // Typed input cannot replace earlier prompt or output text.
                _terminal.Select(_terminal.Text.Length,0);
            }
        }
        private void OnKeyDown(object sender,KeyEventArgs e)
        {
            if(_powerDevice?.PoweredOn==false){e.Handled=!(Keyboard.Modifiers.HasFlag(ModifierKeys.Control)&&e.Key is Key.C or Key.A);return;}
            if (_remoteSession?.Closed == true)
            { e.Handled = !(Keyboard.Modifiers.HasFlag(ModifierKeys.Control) && e.Key is Key.C or Key.A); return; }
            _remoteSession?.Touch();
            if (AwaitingSecret)
            {
                if (e.Key == Key.Enter) Submit();
                else if (e.Key == Key.Back && _passwordInput.Length > 0)
                { _passwordInput.Length--; ReplaceInput(new string('*', _passwordInput.Length)); }
                else if (e.Key == Key.Escape || e.Key == Key.C && Keyboard.Modifiers.HasFlag(ModifierKeys.Control))
                { _passwordInput.Clear(); if (_context.LoggingIn) _context.CancelLogin(); else _cli.CancelPassword(); Output("% Authentication canceled."); }
                else if (e.Key == Key.V && Keyboard.Modifiers.HasFlag(ModifierKeys.Control)) return;
                e.Handled = e.Key is Key.Enter or Key.Back or Key.Delete or Key.Escape or Key.Up or Key.Down or Key.Tab || Keyboard.Modifiers.HasFlag(ModifierKeys.Control);
                return;
            }
            if (_context.LoggingIn)
            {
                if (e.Key == Key.Escape || e.Key == Key.C && Keyboard.Modifiers.HasFlag(ModifierKeys.Control))
                { _context.CancelLogin(); Output("% Authentication canceled."); e.Handled = true; return; }
                if (e.Key is Key.Tab or Key.Up or Key.Down) { e.Handled = true; return; }
            }
            if(_pingTimer!=null || _traceRunning || _pasteCommands.Count>0)
            {
                if(e.Key==Key.Escape || e.Key==Key.C && Keyboard.Modifiers.HasFlag(ModifierKeys.Control))
                { CancelTerminalBatch();e.Handled=true;return; }
                if((e.Key==Key.D6 || e.Key==Key.NumPad6) &&
                   Keyboard.Modifiers.HasFlag(ModifierKeys.Control))
                    CancelTerminalBatch();
                e.Handled=true;return;
            }
            if (_cli.BootInProgress) { e.Handled=true; return; }
            if ((_awaitingBootReturn || _initialSetupStep!=0) && e.Key!=Key.Enter && _initialSetupStep==0) { e.Handled=true; return; }
            if(e.Key==Key.Enter){Submit();e.Handled=true;return;}
            if(e.Key==Key.Tab)
            {
                var value=Current;
                var result=_cli.Complete(value);
                if(result!=value)ReplaceInput(result);
                else {Output(_cli.Help(value));ReplaceInput(value);}
                e.Handled=true;return;
            }
            if(e.Key==Key.Up)
            {
                if(_commands.Count>0){_historyIndex=Math.Max(0,_historyIndex-1);ReplaceInput(_commands[_historyIndex]);}
                e.Handled=true;return;
            }
            if(e.Key==Key.Down)
            {
                if(_commands.Count>0){_historyIndex=Math.Min(_commands.Count,_historyIndex+1);ReplaceInput(_historyIndex==_commands.Count?"":_commands[_historyIndex]);}
                e.Handled=true;return;
            }
            if(e.Key==Key.L&&Keyboard.Modifiers==ModifierKeys.Control)
            {
                ClearConsole(preserveInput: false);e.Handled=true;return;
            }
            if(e.Key==Key.Home)
            {
                if(Keyboard.Modifiers.HasFlag(ModifierKeys.Shift))
                    _terminal.Select(InputStart,Math.Max(0,_terminal.CaretIndex-InputStart));
                else _terminal.CaretIndex=InputStart;
                e.Handled=true;return;
            }
            if(e.Key==Key.End)
            {
                _terminal.CaretIndex=_terminal.Text.Length;
                e.Handled=true;return;
            }
            if(e.Key==Key.Left && _terminal.CaretIndex<=InputStart)
            {
                _terminal.CaretIndex=InputStart;
                e.Handled=true;return;
            }
            if(e.Key==Key.Left && Keyboard.Modifiers.HasFlag(ModifierKeys.Shift) &&
               _terminal.SelectionStart<=InputStart)
            {
                _terminal.Select(InputStart,Math.Max(0,_terminal.CaretIndex-InputStart));
                e.Handled=true;return;
            }
            // Keep vertical navigation inside the editable command, not in output history.
            if(e.Key==Key.PageUp || e.Key==Key.PageDown ||
               (e.Key==Key.Up && Keyboard.Modifiers.HasFlag(ModifierKeys.Shift)) ||
               (e.Key==Key.Down && Keyboard.Modifiers.HasFlag(ModifierKeys.Shift)))
            {e.Handled=true;return;}
            if(e.Key==Key.Back&&_terminal.SelectionLength==0&&_terminal.CaretIndex<=InputStart){e.Handled=true;return;}
            if(e.Key==Key.Delete&&_terminal.SelectionStart<InputStart){e.Handled=true;return;}
            if(e.Key==Key.X&&Keyboard.Modifiers==ModifierKeys.Control&&_terminal.SelectionStart<InputStart){e.Handled=true;return;}
            // R62: handle Ctrl+V before WPF's default TextBox paste behavior.
            // The context menu and keyboard now share the same multiline handler.
            if(e.Key==Key.V && Keyboard.Modifiers==ModifierKeys.Control)
            {
                e.Handled=true;
                PasteFromClipboard();
                return;
            }
            if(e.Key==Key.A&&Keyboard.Modifiers==ModifierKeys.Control)
            {
                _terminal.Select(InputStart,_terminal.Text.Length-InputStart);e.Handled=true;return;
            }
            if(_terminal.SelectionStart < InputStart &&
               (e.Key==Key.Back || e.Key==Key.Delete))
            {e.Handled=true;return;}
        }
    }
}


