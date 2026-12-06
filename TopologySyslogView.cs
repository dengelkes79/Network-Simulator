using System;
using System.IO;
using System.Linq;
using System.Text;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Data;
using System.Windows.Threading;
using Microsoft.Win32;

namespace CertExamStudio_V2._0;
internal static class TopologySyslogView
{
    internal static TabItem Create(NetworkTopologyData topology,TopologyDevice device,Window window,Action? changed,Func<string>? exportIdentity=null)
    {
        var tab=new TabItem{Header="Syslog"};var panel=new DockPanel{Margin=new Thickness(12)};tab.Content=panel;
        var controls=new StackPanel();DockPanel.SetDock(controls,Dock.Top);panel.Children.Add(controls);
        controls.Children.Add(new TextBlock{Text="Simulated UDP syslog on port 514. Configure IPv4 in Config and logging host on each sender.",TextWrapping=TextWrapping.Wrap});
        var enabled=new CheckBox{Content="Collector enabled",IsChecked=device.Cli.Syslog.CollectorEnabled,Margin=new Thickness(0,8,0,8)};controls.Children.Add(enabled);
        enabled.Click+=(_,_)=>{device.Cli.Syslog.CollectorEnabled=enabled.IsChecked==true;changed?.Invoke();};
        var search=new TextBox{Margin=new Thickness(0,0,0,8),ToolTip="Filter by device, source IPv4 or message"};controls.Children.Add(new TextBlock{Text="Device, source or message"});controls.Children.Add(search);
        var row=new StackPanel{Orientation=Orientation.Horizontal};controls.Children.Add(row);
        row.Children.Add(new TextBlock{Text="Severity up to",VerticalAlignment=VerticalAlignment.Center});
        var severity=new ComboBox{ItemsSource=new[]{"0 Emergency","1 Alert","2 Critical","3 Error","4 Warning","5 Notice","6 Informational","7 Debug"},SelectedIndex=7,Margin=new Thickness(8,0,12,0),Width=145};row.Children.Add(severity);
        var time=new ComboBox{ItemsSource=new[]{"All retained","Last 5 minutes","Last 60 minutes"},SelectedIndex=0,Width=135};row.Children.Add(time);
        var export=new Button{Content="Export CSV",Margin=new Thickness(0,8,8,8),Padding=new Thickness(8,3,8,3)};
        var clear=new Button{Content="Clear logs",Margin=new Thickness(0,8,0,8),Padding=new Thickness(8,3,8,3)};
        var buttons=new StackPanel{Orientation=Orientation.Horizontal};buttons.Children.Add(export);buttons.Children.Add(clear);controls.Children.Add(buttons);
        var status=new TextBlock{Margin=new Thickness(0,0,0,6)};controls.Children.Add(status);
        var grid=new DataGrid{IsReadOnly=true,AutoGenerateColumns=false,CanUserAddRows=false,EnableRowVirtualization=true};panel.Children.Add(grid);
        foreach(var col in new[]{("Received UTC","ReceivedUtc",150d),("Device","Device",100d),("Source IPv4","Source",110d),("Severity","Severity",65d)})
            grid.Columns.Add(new DataGridTextColumn{Header=col.Item1,Binding=new Binding(col.Item2){StringFormat=col.Item2=="ReceivedUtc"?"yyyy-MM-dd HH:mm:ss.fff":null},Width=col.Item3});
        // Use the remaining viewport width and let rows grow for complete messages.
        var messageStyle=new Style(typeof(TextBlock));
        messageStyle.Setters.Add(new Setter(TextBlock.TextWrappingProperty,TextWrapping.Wrap));
        messageStyle.Setters.Add(new Setter(FrameworkElement.MarginProperty,new Thickness(3,2,3,2)));
        grid.Columns.Add(new DataGridTextColumn{Header="Message",Binding=new Binding("Message"),
            Width=new DataGridLength(1,DataGridLengthUnitType.Star),MinWidth=180,ElementStyle=messageStyle});
        TopologySyslogEntry[] Filter()=>TopologySyslog.Entries(topology,device,search.Text,Math.Max(0,severity.SelectedIndex),time.SelectedIndex==0?null:DateTime.UtcNow.AddMinutes(time.SelectedIndex==1?-5:-60));
        void Refresh(){grid.ItemsSource=Filter().Reverse().ToArray();status.Text=$"{grid.Items.Count} shown; newest {TopologySyslog.Capacity} retained in memory. Export before closing the lab.";}
        search.TextChanged+=(_,_)=>Refresh();severity.SelectionChanged+=(_,_)=>Refresh();time.SelectionChanged+=(_,_)=>Refresh();
        clear.Click+=(_,_)=>{TopologySyslog.Clear(topology,device);Refresh();};
        export.Click+=(_,_)=>
        {
            var dialog=new SaveFileDialog{Filter="CSV files (*.csv)|*.csv",FileName=TopologySyslog.ExportFileName(exportIdentity?.Invoke()??"",device.DisplayHostname,DateTime.Now),
                AddExtension=true,DefaultExt=".csv",OverwritePrompt=true};
            if(dialog.ShowDialog(window)!=true)return;
            try{File.WriteAllText(dialog.FileName,TopologySyslog.Csv(Filter()),new UTF8Encoding(true));status.Text="Filtered logs exported.";}
            catch(Exception ex)when(ex is IOException or UnauthorizedAccessException){status.Text="Unable to save: "+ex.Message;}
        };
        var timer=new DispatcherTimer{Interval=TimeSpan.FromSeconds(1)};timer.Tick+=(_,_)=>Refresh();
        window.Loaded+=(_,_)=>{Refresh();timer.Start();};window.Closed+=(_,_)=>timer.Stop();return tab;
    }
}
