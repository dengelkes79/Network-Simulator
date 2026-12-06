using System.IO;
using System.Text.Json;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using Microsoft.Win32;

namespace CertExamStudio_V2._0;

public sealed partial class NetworkTopologyEditor
{
    private string? _documentPath;
    private string _savedDocument = "";

    internal void InitializeStandalone(string? path)
    {
        SetStandalonePath(path == null ? null : Path.GetFullPath(path));
        _savedDocument = SnapshotStandalone();
        Closing += (_, args) => args.Cancel = !ConfirmStandaloneChanges();
    }

    private string SnapshotStandalone() => JsonSerializer.Serialize(_data);

    private void SetStandalonePath(string? path)
    {
        _documentPath = path;
        Title = $"{(path == null ? "Untitled" : Path.GetFileName(path))} — Network Simulator";
    }

    private void AddStandaloneFileCommands(MenuItem menu)
    {
        Add("_New", "Ctrl+N", Key.N, ModifierKeys.Control, () => ReplaceStandalone(null, new()));
        Add("_Open…", "Ctrl+O", Key.O, ModifierKeys.Control, OpenStandalone);
        Add("_Save", "Ctrl+S", Key.S, ModifierKeys.Control, () => SaveStandalone(false));
        Add("Save _As…", "Ctrl+Shift+S", Key.S, ModifierKeys.Control | ModifierKeys.Shift, () => SaveStandalone(true));

        void Add(string title, string shortcut, Key key, ModifierKeys modifiers, Action action)
        {
            var item = new MenuItem { Header = title, InputGestureText = shortcut };
            item.Click += (_, _) => action();
            menu.Items.Add(item);
            var command = new RoutedCommand();
            CommandBindings.Add(new CommandBinding(command, (_, _) => action()));
            InputBindings.Add(new KeyBinding(command, key, modifiers));
        }
    }

    private void OpenStandalone()
    {
        if (_importingTopology) return;
        var dialog = new OpenFileDialog { Filter = TopologyFileFilter, CheckFileExists = true };
        if (dialog.ShowDialog(this) != true) return;
        try
        {
            ReplaceStandalone(dialog.FileName, TopologyFile.Import(dialog.FileName));
        }
        catch (Exception error)
        {
            MessageBox.Show(this, error.Message, "Could not open topology", MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }

    private void ReplaceStandalone(string? path, NetworkTopologyData topology)
    {
        if (_importingTopology || !ConfirmStandaloneChanges()) return;
        TopologyEndDeviceWindow.CloseForTopology(_data);
        TopologyVoiceWindow.CloseForTopology(_data);
        Restore(topology, replacesTopology: true);
        _undoHistory.Clear();
        _redoHistory.Clear();
        InitializeStandaloneDocument(path);
    }

    private void InitializeStandaloneDocument(string? path)
    {
        SetStandalonePath(path);
        _savedDocument = SnapshotStandalone();
    }

    private bool ConfirmStandaloneChanges()
    {
        if (_savedDocument == SnapshotStandalone()) return true;
        var answer = MessageBox.Show(this, "Save changes to this topology?", "Network Simulator",
            MessageBoxButton.YesNoCancel, MessageBoxImage.Question, MessageBoxResult.Cancel);
        return answer == MessageBoxResult.No || answer == MessageBoxResult.Yes && SaveStandalone(false);
    }

    private bool SaveStandalone(bool promptForPath)
    {
        if (!Validate()) return false;
        string? path = _documentPath;
        if (path == null || promptForPath)
        {
            var dialog = new SaveFileDialog
            {
                Filter = TopologyFileFilter,
                DefaultExt = TopologyFile.Extension,
                AddExtension = true,
                FileName = path == null ? "Topology.cetopology" : Path.GetFileName(path)
            };
            if (dialog.ShowDialog(this) != true) return false;
            path = dialog.FileName;
        }
        try
        {
            TopologyFile.Export(path, Result);
            InitializeStandaloneDocument(path);
            _toolStatus.Text = $"Saved {Path.GetFileName(path)}";
            return true;
        }
        catch (Exception error)
        {
            MessageBox.Show(this, error.Message, "Could not save topology", MessageBoxButton.OK, MessageBoxImage.Error);
            return false;
        }
    }
}

