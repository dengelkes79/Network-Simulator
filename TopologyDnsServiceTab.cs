using System;
using System.Linq;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;

namespace CertExamStudio_V2._0;

internal static class TopologyDnsServiceTab
{
    private sealed record RecordRow(string Name, string Type, string Value, bool Learned)
    {
        public override string ToString() => $"{Name}    IN {Type}    {Value}    ({(Learned ? "DHCP learned" : "Manual")})";
    }

    internal static void Add(TabControl tabs, NetworkTopologyData topology, TopologyDevice device, Action? changed)
    {
        var tab=new TabItem { Header="DNS Service" }; tabs.Items.Add(tab);
        var form=new StackPanel { Margin=new Thickness(18) };
        tab.Content=new ScrollViewer { Content=form,VerticalScrollBarVisibility=ScrollBarVisibility.Auto };
        form.Children.Add(new TextBlock { Text="Linux DNS Server",FontSize=20 });
        form.Children.Add(new TextBlock { Text="Debian-style BIND service profile · simulated A, AAAA, MX and IPv4 PTR records\nUse Config for persistent network settings. Changes below are saved with the topology.",TextWrapping=TextWrapping.Wrap,Margin=new Thickness(0,8,0,12) });
        var active=new CheckBox { Content="DNS service enabled",IsChecked=device.Cli.DnsServer.Enabled,Margin=new Thickness(0,0,0,12) };form.Children.Add(active);
        var learnDhcp=new CheckBox
        {
            Content="Learn A and PTR records from DHCPv4 leases",
            IsChecked=device.Cli.DnsServer.LearnDhcpRecords,
            ToolTip="Use active simulated leases that name this server. Short hostnames work without a DHCP suffix. Manual records take precedence.",
            Margin=new Thickness(0,0,0,12)
        };
        form.Children.Add(learnDhcp);
        form.Children.Add(new TextBlock { Text="Record type" });
        var type=new ComboBox { ItemsSource=new[]{"A","PTR","AAAA","MX"},SelectedIndex=0,Margin=new Thickness(0,4,0,8) };form.Children.Add(type);
        string? selectedKey=null;
        var records=new ListBox { Height=170 };form.Children.Add(records);
        string RecordType() => (string)type.SelectedItem;
        System.Collections.Generic.Dictionary<string,string> Entries() => RecordType() switch
        {
            "PTR" => device.Cli.DnsServer.PtrRecords,
            "AAAA" => device.Cli.DnsServer.AaaaRecords,
            "MX" => device.Cli.DnsServer.MxRecords,
            _ => device.Cli.DnsServer.Records
        };
        bool refreshing = false;
        void Refresh()
        {
            string recordType = RecordType();
            var rows = Entries().Select(entry => new RecordRow(entry.Key, recordType, entry.Value, false))
                .Concat(TopologyDnsServer.LearnedRecords(topology, device, recordType)
                    .Select(entry => new RecordRow(entry.Name, recordType, entry.Value, true)))
                .OrderBy(row => row.Name, StringComparer.OrdinalIgnoreCase).ToArray();
            active.IsChecked = device.Cli.DnsServer.Enabled;
            learnDhcp.IsChecked = device.Cli.DnsServer.LearnDhcpRecords;
            if (rows.SequenceEqual(records.Items.Cast<RecordRow>())) return;
            var selection = records.SelectedItem as RecordRow;
            refreshing = true;
            records.ItemsSource = rows;
            records.SelectedItem = rows.FirstOrDefault(row =>
                selectedKey != null ? !row.Learned && row.Name == selectedKey : row == selection);
            refreshing = false;
        }

        active.Click += (_, _) => { device.Cli.DnsServer.Enabled = active.IsChecked == true; Refresh(); changed?.Invoke(); };
        learnDhcp.Click += (_, _) => { device.Cli.DnsServer.LearnDhcpRecords = learnDhcp.IsChecked == true; Refresh(); changed?.Invoke(); };
        TextBox Field(out TextBlock label)
        {
            label=new TextBlock { Margin=new Thickness(0,10,0,3) };form.Children.Add(label);
            var field=new TextBox();form.Children.Add(field);return field;
        }
        var name=Field(out var nameLabel);var address=Field(out var valueLabel);
        var hint=new TextBlock { TextWrapping=TextWrapping.Wrap };form.Children.Add(hint);
        void UpdateFieldLabels()
        {
            bool ptr=type.SelectedIndex==1;
            nameLabel.Text=ptr?"IPv4 address or reverse DNS name":"Hostname";
            bool aaaa=RecordType()=="AAAA";
            bool mx=RecordType()=="MX";
            if (mx) nameLabel.Text = "Mail domain";
            valueLabel.Text=mx?"Preference and exchange hostname":ptr?"Target hostname":aaaa?"IPv6 address":"IPv4 address";
            hint.Text=mx?"Example: 10 mail.lab.example. Set an A record for the exchange hostname.":ptr
                ?"Example: IPv4 address = 1.1.1.1; target hostname = r1 or r1.ccnalab.net. A full in-addr.arpa name is also accepted."
                :aaaa?"Example: hostname = r1 or r1.ccnalab.net; IPv6 address = 2001:db8::11."
                :"Example: hostname = r1 or r1.ccnalab.net; IPv4 address = 1.1.1.1.";
        }
        UpdateFieldLabels();
        var status = new TextBlock { TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0,8,0,8) };
        form.Children.Add(status);
        records.SelectionChanged += (_, _) =>
        {
            if (refreshing) return;
            selectedKey = null;
            if (records.SelectedItem is not RecordRow row) return;
            if (row.Learned)
            {
                name.Text = address.Text = "";
                status.Text = "This record is managed by its DHCP lease. Select New record to add a manual entry.";
                status.Foreground = Brushes.Black;
                return;
            }
            selectedKey = row.Name;
            name.Text = row.Name;
            address.Text = row.Value;
            status.Text = "";
        };
        type.SelectionChanged+=(_,_)=>{selectedKey=null;name.Text="";address.Text="";status.Text="";UpdateFieldLabels();Refresh();};
        var buttons=new StackPanel { Orientation=Orientation.Horizontal };form.Children.Add(buttons);
        void Button(string label,bool remove)
        {
            var b=new Button { Content=label,Padding=new Thickness(12,5,12,5),Margin=new Thickness(0,0,8,0) };buttons.Children.Add(b);
            b.Click+=(_,_)=>{
                if (records.SelectedItem is RecordRow { Learned: true }) return;
                try {
                    bool ptr=type.SelectedIndex==1;
                    var entries=Entries();
                    string input=remove?(selectedKey??name.Text.Trim()):name.Text.Trim();
                    string key;
                    bool valid=ptr?TopologyDnsServer.ReverseName(input,out key):TopologyHostResolver.Name(input,out key);
                    string? original=selectedKey;
                    string error;
                    if(!remove && valid && original!=null && !key.Equals(original,StringComparison.OrdinalIgnoreCase) && entries.ContainsKey(key))
                        error="Another record already uses that name or address. Select that record to edit it.";
                    else
                    {
                        error=RecordType()=="MX"?TopologyDnsServer.SetMxRecord(device,input,address.Text.Trim(),remove):ptr?TopologyDnsServer.SetPtrRecord(device,input,address.Text.Trim(),remove):TopologyDnsServer.SetRecord(device,input,address.Text.Trim(),remove,aaaa:RecordType()=="AAAA");
                        // Validate/save the replacement before removing the original.
                        if(error.Length==0)
                        {
                            if(!remove && original!=null && !key.Equals(original,StringComparison.OrdinalIgnoreCase))entries.Remove(original);
                            selectedKey=remove?null:key;
                        }
                    }
                    status.Text=error.Length==0?"DNS records saved.":error;status.Foreground=error.Length==0?Brushes.DarkGreen:Brushes.Firebrick;
                    if(error.Length==0){Refresh();if(remove){name.Text="";address.Text="";}changed?.Invoke();}
                } catch(Exception ex){AppDiagnostics.Record("Edit DNS record",ex);status.Text="Unable to save DNS record.";}
            };
        }
        var newRecord=new Button { Content="New record",Padding=new Thickness(12,5,12,5),Margin=new Thickness(0,0,8,0) };buttons.Children.Add(newRecord);
        newRecord.Click+=(_,_)=>{records.SelectedItem=null;selectedKey=null;name.Text="";address.Text="";status.Text="Enter a new record.";name.Focus();};
        Button("Add / Update",false);Button("Delete record",true);
        var refreshButton = new Button { Content = "Refresh records", HorizontalAlignment = HorizontalAlignment.Left,
            Margin = new Thickness(0, 5, 0, 0), Padding = new Thickness(8, 3, 8, 3) };
        form.Children.Insert(form.Children.IndexOf(records) + 1, refreshButton);
        refreshButton.Click += (_, _) => Refresh();
        tabs.SelectionChanged+=(_,e)=>{if(ReferenceEquals(e.Source,tabs) && tabs.SelectedItem==tab)Refresh();};Refresh();
    }
}
