using System;
using System.IO;
using System.Text.Json;
using System.Windows;
using System.Windows.Controls;

namespace CertExamStudio_V2._0;

public sealed partial class NetworkTopologyEditor
{
    private sealed record DesignerLabelPreferences
    {
        public DesignerLabelPreferences() { }

        [System.Text.Json.Serialization.JsonIgnore(Condition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull)]
        public bool? ShowDeviceNames { get; init; } // Legacy preference for both labels.
        public bool? ShowObjectNames { get; init; }
        public bool? ShowCliHostnames { get; init; }
        internal bool ObjectNamesVisible => ShowObjectNames ?? ShowDeviceNames ?? true;
        internal bool CliHostnamesVisible => ShowCliHostnames ?? ShowDeviceNames ?? true;
        public bool ShowInterfaceLabels { get; init; } = true;
        public bool ShowInterfaceLabelsOnHover { get; init; } = true;
        public bool ShowCableTypeLabels { get; init; } = true;
        public bool ShowLinkIndicators { get; init; } = true;
    }

    private static string LabelPreferencesPath => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
        "Network Simulator", "designer-preferences.json");

    private static DesignerLabelPreferences LoadLabelPreferences()
    {
        try
        {
            if (File.Exists(LabelPreferencesPath))
                return JsonSerializer.Deserialize<DesignerLabelPreferences>(File.ReadAllText(LabelPreferencesPath)) ?? new();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
        {
            AppDiagnostics.Record("Designer preferences", ex);
        }
        return new();
    }

    private void ApplyLabelPreferences(DesignerLabelPreferences preferences)
    {
        if (_labelPreferences == preferences) return;

        _labelPreferences = preferences;
        CurrentTopologyView?.SetLabelVisibility(preferences.ObjectNamesVisible, preferences.CliHostnamesVisible,
            preferences.ShowInterfaceLabels, preferences.ShowInterfaceLabelsOnHover, preferences.ShowLinkIndicators,
            preferences.ShowCableTypeLabels);
        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(LabelPreferencesPath)!);
            File.WriteAllText(LabelPreferencesPath, JsonSerializer.Serialize(preferences));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            AppDiagnostics.Record("Designer preferences", ex);
            MessageBox.Show(this, "The label settings were applied, but could not be saved for the next session.",
                "Designer Preferences", MessageBoxButton.OK, MessageBoxImage.Warning);
        }
    }

    private void ShowLabelPreferences()
    {
        var dialog = new Window
        {
            Title = "Designer Preferences", Owner = this, WindowStartupLocation = WindowStartupLocation.CenterOwner,
            SizeToContent = SizeToContent.WidthAndHeight, ResizeMode = ResizeMode.NoResize, ShowInTaskbar = false
        };
        var names = new CheckBox { Content = "Show object names", IsChecked = _labelPreferences.ObjectNamesVisible };
        var hostnames = new CheckBox
        {
            Content = "Show CLI hostnames", IsChecked = _labelPreferences.CliHostnamesVisible,
            Margin = new Thickness(0, 8, 0, 0)
        };
        var interfaces = new CheckBox
        {
            Content = "Show interface labels", IsChecked = _labelPreferences.ShowInterfaceLabels,
            Margin = new Thickness(0, 8, 0, 0)
        };
        var hover = new CheckBox
        {
            Content = "Show interface names on cable hover", IsChecked = _labelPreferences.ShowInterfaceLabelsOnHover,
            Margin = new Thickness(0, 8, 0, 0)
        };
        var cableTypes = new CheckBox
        {
            Content = "Show cable type labels", IsChecked = _labelPreferences.ShowCableTypeLabels,
            Margin = new Thickness(0, 8, 0, 0)
        };
        var indicators = new CheckBox
        {
            Content = "Show link endpoint indicators", IsChecked = _labelPreferences.ShowLinkIndicators,
            Margin = new Thickness(0, 8, 0, 0)
        };
        var options = new StackPanel { Margin = new Thickness(12) };
        options.Children.Add(names);
        options.Children.Add(hostnames);
        options.Children.Add(interfaces);
        options.Children.Add(hover);
        options.Children.Add(cableTypes);
        options.Children.Add(indicators);

        var save = new Button { Content = "OK", IsDefault = true, MinWidth = 76, Margin = new Thickness(0, 0, 8, 0) };
        save.Click += (_, _) => dialog.DialogResult = true;
        var cancel = new Button { Content = "Cancel", IsCancel = true, MinWidth = 76 };
        var buttons = new StackPanel
        {
            Orientation = Orientation.Horizontal, HorizontalAlignment = HorizontalAlignment.Right,
            Margin = new Thickness(0, 14, 0, 0)
        };
        buttons.Children.Add(save);
        buttons.Children.Add(cancel);

        var content = new StackPanel { MinWidth = 290, Margin = new Thickness(16) };
        content.Children.Add(new GroupBox { Header = "Canvas labels", Content = options });
        content.Children.Add(buttons);
        dialog.Content = content;

        if (dialog.ShowDialog() == true)
            ApplyLabelPreferences(new()
            {
                ShowObjectNames = names.IsChecked == true,
                ShowCliHostnames = hostnames.IsChecked == true,
                ShowInterfaceLabels = interfaces.IsChecked == true,
                ShowInterfaceLabelsOnHover = hover.IsChecked == true,
                ShowCableTypeLabels = cableTypes.IsChecked == true,
                ShowLinkIndicators = indicators.IsChecked == true
            });
    }
}
