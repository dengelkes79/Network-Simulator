using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Threading;

namespace CertExamStudio_V2._0
{
    public sealed partial class TopologyConsoleWindow
    {
        private readonly TerminalCommandQueue _pasteCommands=new();
        private readonly DispatcherTimer _pasteTimer=new(){Interval=TimeSpan.FromMilliseconds(40)};
        private bool _pumpingPaste;
        private Window? _pastePreview;
        private void PumpPasteCommands()
        {
            if(_pumpingPaste)return;
            if(_remoteSession?.Closed==true || _cli.BootInProgress || _awaitingBootReturn ||
               _context.LoggingIn || _cli.AwaitingPassword || _cli.AwaitingConfirmation || _initialSetupStep!=0)
            { _pasteCommands.Clear();_pasteTimer.Stop();return; }
            if(_pasteCommands.Count==0){_pasteTimer.Stop();return;}
            _pumpingPaste=true;
            try
            {
                if (!_pasteCommands.TryTake(_pingTimer!=null || _traceRunning, out var line)) return;
                ReplaceInput(Current+line);
                Submit();
            }
            catch(Exception ex)
            {
                // Stop the batch: never run later configuration lines after a failure.
                _pasteCommands.Clear();_pasteTimer.Stop();
                _physicalPingStop?.Cancel();++_physicalPingGeneration;_probePacketLease?.Dispose();_probePacketLease=null;
                _pingTimer?.Stop();_pingTimer=null;_terminal.IsReadOnly=false;
                ReportTerminalError("Run pasted command",ex);
            }
            finally { _pumpingPaste=false; }
        }
        private void CancelTerminalBatch()
        {
            _pasteCommands.Clear();_pasteTimer.Stop();StopLivePing(true);
        }
        private void ReportTerminalError(string operation,Exception error)
        {
            AppDiagnostics.Record("Terminal: "+operation,error);
            if(IsVisible)
                MessageBox.Show(this,"Unable to complete the terminal action: "+operation+
                    ".\n\n"+error.Message+"\n\nDiagnostic log: "+AppDiagnostics.LogPath,
                    "Console action failed",MessageBoxButton.OK,MessageBoxImage.Warning);
        }
        private void RunTerminalAction(string operation,Action action)
        {
            try { action(); }
            catch(Exception ex) { ReportTerminalError(operation,ex); }
        }
        private void ShowPastePreview(string content) =>
            RunTerminalAction("Open paste preview",()=>ShowPastePreviewCore(content));
        private void ShowPastePreviewCore(string content)
        {
            if(_remoteSession?.Closed==true || _cli.BootInProgress || _awaitingBootReturn)return;
            if(_pastePreview!=null){_pastePreview.Activate();return;}
            var dialog=new Window{Title="Paste preview",Owner=this,Width=700,Height=480,
                WindowStartupLocation=WindowStartupLocation.CenterOwner,MinWidth=400,MinHeight=250};
            var panel=new DockPanel{Margin=new Thickness(12)};
            var note=new TextBlock{Text="Review or edit the clipboard text. Commands run in order; ping completes before the next command.",TextWrapping=TextWrapping.Wrap,Margin=new Thickness(0,0,0,10)};
            DockPanel.SetDock(note,Dock.Top);panel.Children.Add(note);
            var buttons=new StackPanel{Orientation=Orientation.Horizontal,HorizontalAlignment=HorizontalAlignment.Right,Margin=new Thickness(0,10,0,0)};
            DockPanel.SetDock(buttons,Dock.Bottom);panel.Children.Add(buttons);
            var edit=new TextBox{Text=content,AcceptsReturn=true,AcceptsTab=true,FontFamily=new FontFamily("Consolas"),FontSize=14,
                VerticalScrollBarVisibility=ScrollBarVisibility.Auto,HorizontalScrollBarVisibility=ScrollBarVisibility.Auto};
            var send=new Button{Content="Send",MinWidth=90,Margin=new Thickness(0,0,8,0)};
            var cancel=new Button{Content="Cancel",MinWidth=90,IsCancel=true};
            send.Click+=(_,_)=>RunTerminalAction("Send pasted text",()=>{var text=edit.Text;dialog.Close();PasteText(text);_terminal.Focus();});
            cancel.Click+=(_,_)=>RunTerminalAction("Close paste preview",dialog.Close);buttons.Children.Add(send);buttons.Children.Add(cancel);panel.Children.Add(edit);
            dialog.Content=panel;dialog.Closed+=(_,_)=>_pastePreview=null;dialog.Show();_pastePreview=dialog;edit.Focus();
        }
        private void ExportTranscript()
        {
            // Snapshot the retained scrollback, excluding the current unsubmitted input.
            string text = _terminal.Text;
            string transcript = text[..Math.Clamp(_inputStart, 0, text.Length)];
            var save = new Microsoft.Win32.SaveFileDialog
            {
                Title = "Export console transcript",
                Filter = "Log files (*.log)|*.log|Text files (*.txt)|*.txt",
                FileName = "Transcript_" + DefaultLogFileName(),
                DefaultExt = ".log",
                OverwritePrompt = true
            };
            if (save.ShowDialog(this) == true)
                File.WriteAllText(save.FileName, transcript);
        }

        private void InitializeTerminalMenus()
        {
            _pasteTimer.Tick+=(_,_)=>PumpPasteCommands();
            Closed+=(_,_)=>{_pasteCommands.Clear();_pasteTimer.Stop();if(_pastePreview?.IsVisible==true)_pastePreview.Close();};
            _terminal.ContextMenu=null;
            _terminal.PreviewMouseRightButtonUp+=(_,e)=>{e.Handled=true;PasteFromClipboard();};
            // The terminal must not be assigned to Window.Content before this point.
            // Attach it once, to the menu host, then attach that host to the window.
            var root=new DockPanel();var menu=new Menu();DockPanel.SetDock(menu,Dock.Top);root.Children.Add(menu);root.Children.Add(CreateDeviceConsoleBody());Content=root;
            MenuItem Group(string title){var item=new MenuItem{Header=title};menu.Items.Add(item);return item;}
            MenuItem Item(MenuItem parent,string title,Action action,string gesture="")
            {var item=new MenuItem{Header=title,InputGestureText=gesture};item.Click+=(_,_)=>RunTerminalAction(title,action);parent.Items.Add(item);return item;}
            var file=Group("_File");
            Item(file,"_Export Transcript...",ExportTranscript);
            file.Items.Add(new Separator());
            var start=Item(file,"_Log...",ChooseStartLogging);
            var pause=Item(file,"Pause Logging",()=>{if(_logWriter==null)return;_logPaused=!_logPaused;_logCommittedLength=_terminal.Text.Length;UpdateLoggingTitle();});
            var stop=Item(file,"Stop Logging",()=>StopLogging(true));
            file.SubmenuOpened+=(_,_)=>{start.IsEnabled=_logWriter==null;pause.IsEnabled=stop.IsEnabled=_logWriter!=null;pause.Header=_logPaused?"Resume Logging":"Pause Logging";};
            file.Items.Add(new Separator());Item(file,"_Close",Close);
            var edit=Group("_Edit");
            Item(edit,"_Copy",()=>{if(_terminal.SelectionLength>0)Clipboard.SetText(_terminal.SelectedText);},"Ctrl+C");
            Item(edit,"_Paste...",PasteFromClipboard,"Ctrl+V");
            Item(edit,"Select All",()=>{_terminal.Focus();_terminal.SelectAll();});
            Item(edit,"Cancel Selection",()=>_terminal.Select(_terminal.Text.Length,0));
            var clear=Item(edit,"Clear Screen",()=>{if(_pingTimer!=null||_traceRunning||_pasteCommands.Count>0)return;ClearConsole(preserveInput: true);});
            edit.SubmenuOpened+=(_,_)=>clear.IsEnabled=_pingTimer==null&&!_traceRunning&&_pasteCommands.Count==0;
            var setup=Group("_Setup");var sizes=new MenuItem{Header="Font Size"};setup.Items.Add(sizes);
            foreach(var size in new[]{12,14,16,18,20,24})Item(sizes,size+" pt",()=>_terminal.FontSize=size);
            var colors=new MenuItem{Header="Colors"};setup.Items.Add(colors);
            Item(colors,"Green on Dark",()=>{_terminal.Foreground=new SolidColorBrush(Color.FromRgb(178,232,189));_terminal.Background=new SolidColorBrush(Color.FromRgb(19,25,32));});
            Item(colors,"White on Black",()=>{_terminal.Foreground=Brushes.White;_terminal.Background=Brushes.Black;});
            var control=Group("_Control");
            if(_powerDevice!=null&&!_standaloneRemote)Item(control,"Physical device and power",ShowPhysicalDevice);Item(control,"Interrupt Command / Cancel Pending Paste",CancelTerminalBatch,"Ctrl+C / Esc");
            var windows=Group("_Window");
            windows.SubmenuOpened+=(_,_)=>{
                windows.Items.Clear();var peers=OpenConsoles.Where(w=>ReferenceEquals(w._linkedTopology,_linkedTopology)).ToArray();
                foreach(var peer in peers)Item(windows,peer.Title,()=>{if(peer.WindowState==WindowState.Minimized)peer.WindowState=WindowState.Normal;peer.Activate();});
                windows.Items.Add(new Separator());Item(windows,"Minimize All",()=>{foreach(var w in peers)w.WindowState=WindowState.Minimized;});
                Item(windows,"Restore All",()=>{foreach(var w in peers)w.WindowState=WindowState.Normal;});};
            var help=Group("_Help");Item(help,"Keyboard Shortcuts",()=>MessageBox.Show(this,"Ctrl+V: preview clipboard paste\nCtrl+C: copy selection, or interrupt ping/paste\nEsc / Ctrl+Shift+6: interrupt ping/paste\nTab: complete command\nUp/Down: command history\nCtrl+L: clear screen\nRight-click: editable paste preview\n\nRecorded transcript lines include local timestamps and UTC offsets.","Console Help"));
            Item(help,"About",()=>MessageBox.Show(this,"CertExam Studio simulated terminal.\nTera Term-inspired controls; no external terminal or real network connection.","About Console"));
        }
    }
}

