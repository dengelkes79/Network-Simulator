using System;
using System.Collections.Generic;
using System.Linq;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using Microsoft.Win32;
using System.IO;

namespace CertExamStudio_V2._0;

internal sealed class TopologyCloudWindow:Window
{
    private readonly NetworkTopologyData _topology;
    private readonly string _deviceId;
    internal static void Open(NetworkTopologyData topology,TopologyDevice device,Action changed,Window owner,Func<bool>? canEdit=null)
    {
        var old=Application.Current.Windows.OfType<TopologyCloudWindow>().FirstOrDefault(w=>ReferenceEquals(w._topology,topology)&&w._deviceId==device.Id);
        if(old!=null){if(old.WindowState==WindowState.Minimized)old.WindowState=WindowState.Normal;old.Activate();return;}
        // Keep this modeless window independent of Designer minimize/restore state.
        var window=new TopologyCloudWindow(topology,device,changed,canEdit??(()=>true));
        EventHandler designerClosed=(_,_)=>window.Close();
        owner.Closed+=designerClosed;
        window.Closed+=(_,_)=>owner.Closed-=designerClosed;
        window.Show();
    }
    private TopologyCloudWindow(NetworkTopologyData topology,TopologyDevice d,Action changed,Func<bool> canEdit)
    {
        _topology=topology;_deviceId=d.Id;Title=d.DisplayHostname+" — Cloud Configuration";Width=780;Height=790;MinWidth=590;MinHeight=480;ShowInTaskbar=true;WindowStartupLocation=WindowStartupLocation.CenterScreen;
        var root=new StackPanel{Margin=new Thickness(18)};Content=new ScrollViewer{Content=root,VerticalScrollBarVisibility=ScrollBarVisibility.Auto};
        root.Children.Add(new TextBlock{Text="Cloud network connection",FontSize=20,FontWeight=FontWeights.SemiBold});
        root.Children.Add(new TextBlock{Text="Connect the lab to a wired Ethernet adapter. The bridge uses the attached devices' IP settings. Settings save with the exam; reconnect after reopening.",TextWrapping=TextWrapping.Wrap,Margin=new Thickness(0,8,0,12)});
        var mode=new ComboBox{ItemsSource=new[]{"Simulated external network","Host-backed NAT","Physical adapter DHCP (preview)","Layer 2 Ethernet bridge (preview)"},SelectedIndex=TopologyCloudBridge.Mode(d)?3:d.Cli.Cloud.Mode=="PhysicalDhcp"?2:d.Cli.Cloud.Mode=="HostNat"?1:0};root.Children.Add(mode);
        root.Children.Add(new TextBlock{Text="Cloud interface connected to the topology",Margin=new Thickness(0,8,0,2)});
        var hostPort=new ComboBox{ItemsSource=d.Interfaces,SelectedItem=d.Cli.Cloud.HostPort};root.Children.Add(hostPort);
        var liveActions=new StackPanel{Orientation=Orientation.Horizontal,Margin=new Thickness(0,8,0,6)};root.Children.Add(liveActions);
        var connect=new Button{Content="Connect host NAT",Padding=new Thickness(10,4,10,4)};var disconnect=new Button{Content="Disconnect host NAT",Padding=new Thickness(10,4,10,4),Margin=new Thickness(8,0,0,0)};liveActions.Children.Add(connect);liveActions.Children.Add(disconnect);
        int physicalStart=root.Children.Count;
        root.Children.Add(new TextBlock{Text="Physical Ethernet adapter (Windows / Npcap)",Margin=new Thickness(0,8,0,2)});
        var adapter=new ComboBox{ItemsSource=TopologyCloudNpcap.Adapters()};adapter.SelectedItem=adapter.Items.Cast<CloudEthernetAdapter>().FirstOrDefault(a=>a.Id==d.Cli.Cloud.PhysicalAdapter);root.Children.Add(adapter);
        var scan=new Button{Content="Refresh Ethernet adapters",HorizontalAlignment=HorizontalAlignment.Left,Padding=new Thickness(10,4,10,4),Margin=new Thickness(0,4,0,4)};root.Children.Add(scan);
        root.Children.Add(new TextBlock{Text="Select your cabled Cloud port and LAN Ethernet adapter, enable forwarding, then Connect. Physical modes clear Cloud IP addresses and static routes. Bridge mode forwards Ethernet frames and supports access/trunk VLAN paths. A virtual PC can use static IPv4 addressing or DHCP. The adapter and its driver must preserve VLAN tags for tagged traffic. Wi-Fi is not supported.",TextWrapping=TextWrapping.Wrap,Margin=new Thickness(0,4,0,8)});
        var physicalControls=root.Children.Cast<UIElement>().Skip(physicalStart).ToArray();
        var enabled=new CheckBox{Content="Cloud forwarding enabled",IsChecked=d.Cli.Cloud.Enabled,Margin=new Thickness(0,10,0,8)};root.Children.Add(enabled);
        var ospfRouting=new CheckBox{Content="OSPF routing",IsThreeState=true,IsChecked=d.Cli.Cloud.OspfRoutingSelection,Margin=new Thickness(0,2,0,6),ToolTip="Single-area adjacency and route exchange with physical routers. A filled square indicates custom Advanced settings."};root.Children.Add(ospfRouting);
        var ospfHint=new TextBlock{TextWrapping=TextWrapping.Wrap,Foreground=Brushes.DimGray,Margin=new Thickness(20,0,0,8)};root.Children.Add(ospfHint);
        var isisPreview=new CheckBox{Content="IS-IS LAN Hello discovery (preview)",IsChecked=d.Cli.Cloud.IsisHelloPreview,Margin=new Thickness(0,2,0,6),ToolTip="Send/receive L1/L2 LAN Hellos directly over Ethernet. Discovery only unless LAN adjacency confirmation is enabled below. No LSP/SNP sync or route exchange. Broadcast interfaces; authentication unsupported. Applies immediately."};root.Children.Add(isisPreview);
        var isisAdjacency=new CheckBox{Content="IS-IS LAN adjacency confirmation (preview)",IsChecked=d.Cli.Cloud.IsisLanAdjacencyPreview,Margin=new Thickness(20,0,0,8),ToolTip="Requires IS-IS Hello discovery. Advertise received neighbor SNPAs and track mutual LAN Hello confirmation. OpenWrt may show an Up adjacency. No DIS operation, LSP/SNP database synchronization, SPF or route exchange yet. Applies immediately."};root.Children.Add(isisAdjacency);
        var isisDatabase=new CheckBox{Content="IS-IS remote database acquisition (preview)",IsChecked=d.Cli.Cloud.IsisDatabasePreview,Margin=new Thickness(20,0,0,8),ToolTip="Requires IS-IS Hello discovery and LAN adjacency confirmation. Receive checksum-verified LSPs from the confirmed remote DIS, compare CSNP inventories and request missing LSPs with PSNPs. No local DIS/LSP origination, flooding, SPF or routes. Applies immediately."};root.Children.Add(isisDatabase);
        var isisLsp=new CheckBox{Content="IS-IS local topology LSP exchange (preview)",IsChecked=d.Cli.Cloud.IsisLspPreview,Margin=new Thickness(20,0,0,8),ToolTip="Requires all three IS-IS options above and metric-style wide. One physical interface per router/level. Originate an overloaded topology-only LSP toward a confirmed remote DIS, retransmit and check its CSNP inventory. No IP prefixes, local DIS, transit flooding, SPF or routes. Applies immediately."};root.Children.Add(isisLsp);
        var isisRoutes=new CheckBox{Content="IS-IS IPv4 leaf routes (preview)",IsChecked=d.Cli.Cloud.IsisRoutePreview,Margin=new Thickness(20,0,0,8),ToolTip="Requires all four IS-IS options above and wide metrics. Exports selected passive connected prefixes and filtered internal EIGRP/OSPF routes. Imports IPv4 prefixes on a two-router LAN and the direct default from the confirmed DIS on a shared LAN after reciprocal topology and inventory checks. Overload remains forced. No transit SPF, other redistribution or fragmented LSPs. Applies immediately."};root.Children.Add(isisRoutes);
        var eigrpPreview=new CheckBox{Content="EIGRP Hello discovery",IsChecked=d.Cli.Cloud.EigrpHelloPreview,Margin=new Thickness(0,2,0,6),ToolTip="Send and receive IPv4 EIGRP Hellos. Enable the option below for reliable INIT/Update/ACK transport. Optional internal route exchange is available below. Independent of OSPF and routed IPv4. Applies immediately."};root.Children.Add(eigrpPreview);
        var eigrpReliable=new CheckBox{Content="EIGRP reliable transport (preview)",IsChecked=d.Cli.Cloud.EigrpReliablePreview,Margin=new Thickness(20,0,0,8),ToolTip="Requires EIGRP Hello discovery. Exchanges INIT, Update acknowledgments and empty EOT with physical peers. Enable internal routes below for leaf IPv4 route exchange. Full wire DUAL remains pending. Applies immediately."};root.Children.Add(eigrpReliable);
        var eigrpRoutes=new CheckBox{Content="EIGRP internal routes (leaf preview)",IsChecked=d.Cli.Cloud.EigrpRoutePreview,Margin=new Thickness(20,0,0,8),ToolTip="Requires Hello discovery and reliable transport. One physical peer/interface, default K values and variance 1. Installs internal IPv4 routes and advertises this router's EIGRP-enabled connected networks. No physical transit DUAL or external routes."};root.Children.Add(eigrpRoutes);
        var routedPreview=new CheckBox{Content="Routed IPv4 forwarding",IsChecked=d.Cli.Cloud.RoutedIpv4Preview,Margin=new Thickness(0,2,0,8),ToolTip="Forward traffic between simulated and physical networks, including ping, traceroute, SSH and Telnet. Applies immediately."};root.Children.Add(routedPreview);
        var inboundSsh=new CheckBox{Content="Allow inbound SSH to simulated devices",IsChecked=d.Cli.Cloud.InboundSsh,Margin=new Thickness(0,2,0,6),ToolTip="Physical clients connect to simulated device IPv4 addresses on TCP 22. Requires SSH keys, local login and VTY transport input ssh."};root.Children.Add(inboundSsh);
        var inboundTelnet=new CheckBox{Content="Allow inbound Telnet to simulated devices",IsChecked=d.Cli.Cloud.InboundTelnet,Margin=new Thickness(0,2,0,6),ToolTip="Physical clients connect to simulated device IPv4 addresses on TCP 23. Uses VTY authentication. Telnet sends credentials and commands without encryption."};root.Children.Add(inboundTelnet);
        var advancedPanel=new StackPanel{Margin=new Thickness(18,6,0,0)};
        var advanced=new Expander{Header="Advanced OSPF settings",IsExpanded=false,Content=advancedPanel,Margin=new Thickness(0,4,0,8)};root.Children.Add(advanced);
        advancedPanel.Children.Add(new TextBlock{Text="Individual options for troubleshooting and compatibility testing. Changes require reconnecting the bridge.",TextWrapping=TextWrapping.Wrap,Foreground=Brushes.DimGray,Margin=new Thickness(0,0,0,8)});
        var ospfPreview=new CheckBox{Content="Hello discovery",IsChecked=d.Cli.Cloud.OspfHelloPreview,Margin=new Thickness(0,2,0,6)};advancedPanel.Children.Add(ospfPreview);
        var ddPreview=new CheckBox{Content="Database negotiation",IsChecked=d.Cli.Cloud.OspfDatabasePreview,Margin=new Thickness(0,2,0,6)};advancedPanel.Children.Add(ddPreview);
        var lsaPreview=new CheckBox{Content="Receive link-state advertisements",IsChecked=d.Cli.Cloud.OspfLsaPreview,Margin=new Thickness(0,2,0,6)};advancedPanel.Children.Add(lsaPreview);
        var syncPreview=new CheckBox{Content="Database synchronization and FULL adjacency",IsChecked=d.Cli.Cloud.OspfSyncPreview,Margin=new Thickness(0,2,0,6)};advancedPanel.Children.Add(syncPreview);
        var routePreview=new CheckBox{Content="Install learned routes",IsChecked=d.Cli.Cloud.OspfRoutePreview,Margin=new Thickness(0,2,0,6)};advancedPanel.Children.Add(routePreview);
        var topologyPreview=new CheckBox{Content="Exchange simulated and physical routes",IsChecked=d.Cli.Cloud.OspfTopologyPreview,Margin=new Thickness(0,2,0,6)};advancedPanel.Children.Add(topologyPreview);
        var icmpPanel = new StackPanel { Margin = new Thickness(18,6,0,0) };
        var icmpSettings = new Expander { Header = "ICMP bridge settings", Content = icmpPanel, Margin = new Thickness(0,4,0,8) };
        root.Children.Add(icmpSettings);
        icmpPanel.Children.Add(new TextBlock
        {
            Text = "Enter one source IPv4,destination IPv4 pair per line. An empty list disables that feature. Applying disconnects the bridge. Reconnect and save the lab to retain the settings.",
            TextWrapping = TextWrapping.Wrap,
            Foreground = Brushes.DimGray
        });
        TextBox IcmpField(string label, string? value)
        {
            icmpPanel.Children.Add(new TextBlock { Text = label, Margin = new Thickness(0,6,0,2) });
            var field = new TextBox { Text = value ?? "", AcceptsReturn = true, MinLines = 2, MaxLines = 5, VerticalScrollBarVisibility = ScrollBarVisibility.Auto };
            icmpPanel.Children.Add(field);
            return field;
        }
        var dedupPairs = IcmpField("Suppress duplicate echo requests (source,destination)",
            d.Cli.Cloud.IcmpDedupPairs ?? Environment.GetEnvironmentVariable("CERTEXAM_ICMP_DEDUP"));
        var tracePairs = IcmpField("Trace echo requests and replies (source,destination)",
            d.Cli.Cloud.IcmpTracePairs ?? Environment.GetEnvironmentVariable("CERTEXAM_ICMP_TRACE"));
        var applyIcmp = new Button { Content = "Apply ICMP settings", HorizontalAlignment = HorizontalAlignment.Left, Padding = new Thickness(10,4,10,4), Margin = new Thickness(0,6,0,0) };
        icmpPanel.Children.Add(applyIcmp);
        var icmpStatus = new TextBlock { TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0,4,0,0) };
        icmpPanel.Children.Add(icmpStatus);
        var status=new TextBlock{TextWrapping=TextWrapping.Wrap,Margin=new Thickness(0,8,0,8)};
        int routedStart=root.Children.Count;
        TextBox Field(string label,string value="") {root.Children.Add(new TextBlock{Text=label,Margin=new Thickness(0,5,0,2)});var box=new TextBox{Text=value};root.Children.Add(box);return box;}
        root.Children.Add(new TextBlock{Text="Interface",Margin=new Thickness(0,5,0,2)});var ports=new ComboBox{ItemsSource=d.Interfaces};root.Children.Add(ports);
        var address=Field("IPv4 address (blank removes the address)");var mask=Field("Subnet mask");var admin=new CheckBox{Content="Interface enabled",Margin=new Thickness(0,8,0,6)};root.Children.Add(admin);
        var apply=new Button{Content="Apply interface",HorizontalAlignment=HorizontalAlignment.Left,Padding=new Thickness(12,4,12,4)};root.Children.Add(apply);
        root.Children.Add(new TextBlock{Text="Static routes",FontSize=16,FontWeight=FontWeights.SemiBold,Margin=new Thickness(0,15,0,5)});
        var routes=new ListBox{MinHeight=65,MaxHeight=130};root.Children.Add(routes);
        var net=Field("Destination network","0.0.0.0");var routeMask=Field("Destination mask","0.0.0.0");var next=Field("Next hop (on the selected interface)");
        var row=new StackPanel{Orientation=Orientation.Horizontal,Margin=new Thickness(0,8,0,4)};root.Children.Add(row);
        var add=new Button{Content="Add route",Padding=new Thickness(12,4,12,4)};var remove=new Button{Content="Delete selected route",Padding=new Thickness(12,4,12,4),Margin=new Thickness(8,0,0,0)};row.Children.Add(add);row.Children.Add(remove);
        var routedControls=root.Children.Cast<UIElement>().Skip(routedStart).ToArray();
        root.Children.Add(status);
        var diagnostics=new TextBox{IsReadOnly=true,TextWrapping=TextWrapping.NoWrap,FontFamily=new FontFamily("Consolas"),MinHeight=150,MaxHeight=290,VerticalScrollBarVisibility=ScrollBarVisibility.Auto,HorizontalScrollBarVisibility=ScrollBarVisibility.Auto};
        var actions=new StackPanel{Orientation=Orientation.Horizontal,Margin=new Thickness(0,8,0,6)};root.Children.Add(actions);
        var refresh=new Button{Content="Refresh diagnostics",Padding=new Thickness(10,4,10,4)};var save=new Button{Content="Save diagnostics",Padding=new Thickness(10,4,10,4),Margin=new Thickness(8,0,0,0)};actions.Children.Add(refresh);actions.Children.Add(save);
        root.Children.Remove(actions);
        var diagnosticsPanel=new StackPanel();diagnosticsPanel.Children.Add(actions);diagnosticsPanel.Children.Add(diagnostics);
        root.Children.Add(new Expander{Header="Diagnostics",Content=diagnosticsPanel,IsExpanded=false,Margin=new Thickness(0,8,0,0)});
        void Refresh(){
            bool physical=d.Cli.Cloud.Mode=="PhysicalDhcp"||TopologyCloudBridge.Mode(d);
            ospfRouting.Visibility=ospfHint.Visibility=advanced.Visibility=TopologyCloudBridge.Mode(d)?Visibility.Visible:Visibility.Collapsed;
            icmpSettings.Visibility=ospfRouting.Visibility;
            inboundSsh.Visibility=inboundTelnet.Visibility=ospfRouting.Visibility;
            isisPreview.Visibility=ospfRouting.Visibility;isisPreview.IsChecked=d.Cli.Cloud.IsisHelloPreview;
            isisAdjacency.Visibility=isisPreview.Visibility;isisAdjacency.IsChecked=d.Cli.Cloud.IsisLanAdjacencyPreview;isisAdjacency.IsEnabled=d.Cli.Cloud.IsisHelloPreview;
            isisDatabase.Visibility=isisPreview.Visibility;isisDatabase.IsChecked=d.Cli.Cloud.IsisDatabasePreview;isisDatabase.IsEnabled=d.Cli.Cloud.IsisHelloPreview&&d.Cli.Cloud.IsisLanAdjacencyPreview;
            isisLsp.Visibility=isisPreview.Visibility;isisLsp.IsChecked=d.Cli.Cloud.IsisLspPreview;isisLsp.IsEnabled=d.Cli.Cloud.IsisHelloPreview&&d.Cli.Cloud.IsisLanAdjacencyPreview&&d.Cli.Cloud.IsisDatabasePreview;
            isisRoutes.Visibility=isisPreview.Visibility;isisRoutes.IsChecked=d.Cli.Cloud.IsisRoutePreview;isisRoutes.IsEnabled=d.Cli.Cloud.IsisHelloPreview&&d.Cli.Cloud.IsisLanAdjacencyPreview&&d.Cli.Cloud.IsisDatabasePreview&&d.Cli.Cloud.IsisLspPreview;
            eigrpPreview.Visibility=ospfRouting.Visibility;eigrpPreview.IsChecked=d.Cli.Cloud.EigrpHelloPreview;
            eigrpReliable.Visibility=eigrpPreview.Visibility;eigrpReliable.IsEnabled=d.Cli.Cloud.EigrpHelloPreview;eigrpReliable.IsChecked=d.Cli.Cloud.EigrpReliablePreview;
            eigrpRoutes.Visibility=eigrpPreview.Visibility;eigrpRoutes.IsEnabled=d.Cli.Cloud.EigrpHelloPreview&&d.Cli.Cloud.EigrpReliablePreview;eigrpRoutes.IsChecked=d.Cli.Cloud.EigrpRoutePreview;
            ospfRouting.IsChecked=d.Cli.Cloud.OspfRoutingSelection;
            ospfHint.Text=d.Cli.Cloud.OspfRoutingSelection==null?"Custom OSPF options are configured. Click OSPF routing to enable the complete set, or expand Advanced.":"Single-area route exchange. Configure OSPF on the attached routers; reconnect the bridge after changing OSPF settings.";
            ospfPreview.IsChecked=d.Cli.Cloud.OspfHelloPreview;ddPreview.IsChecked=d.Cli.Cloud.OspfDatabasePreview;lsaPreview.IsChecked=d.Cli.Cloud.OspfLsaPreview;
            syncPreview.IsChecked=d.Cli.Cloud.OspfSyncPreview;routePreview.IsChecked=d.Cli.Cloud.OspfRoutePreview;topologyPreview.IsChecked=d.Cli.Cloud.OspfTopologyPreview;
            ospfPreview.Visibility=ospfRouting.Visibility;
            ddPreview.Visibility=ospfPreview.Visibility;ddPreview.IsEnabled=d.Cli.Cloud.OspfHelloPreview;
            lsaPreview.Visibility=ospfPreview.Visibility;lsaPreview.IsEnabled=d.Cli.Cloud.OspfHelloPreview&&d.Cli.Cloud.OspfDatabasePreview;
            syncPreview.Visibility=ospfPreview.Visibility;syncPreview.IsEnabled=lsaPreview.IsEnabled&&d.Cli.Cloud.OspfLsaPreview;
            routePreview.Visibility=ospfPreview.Visibility;routePreview.IsEnabled=syncPreview.IsEnabled&&d.Cli.Cloud.OspfSyncPreview;
            topologyPreview.Visibility=ospfPreview.Visibility;topologyPreview.IsEnabled=routePreview.IsEnabled&&d.Cli.Cloud.OspfRoutePreview;
            routedPreview.Visibility=ospfPreview.Visibility;routedPreview.IsEnabled=topologyPreview.IsEnabled&&d.Cli.Cloud.OspfTopologyPreview||d.Cli.Cloud.EigrpHelloPreview&&d.Cli.Cloud.EigrpReliablePreview&&d.Cli.Cloud.EigrpRoutePreview;
            foreach(var control in routedControls)control.Visibility=physical?Visibility.Collapsed:Visibility.Visible;
            foreach(var control in physicalControls)control.Visibility=physical?Visibility.Visible:Visibility.Collapsed;
            liveActions.Visibility=d.Cli.Cloud.Mode=="Simulated"?Visibility.Collapsed:Visibility.Visible;
            if(physical){address.Clear();mask.Clear();net.Clear();routeMask.Clear();next.Clear();}
            else{var cfg=d.Cli.Running.GetValueOrDefault(ports.SelectedItem as string??"");address.Text=cfg?.Address=="unassigned"?"":cfg?.Address??"";mask.Text=cfg?.Mask is {Length:>0}?cfg.Mask:"255.255.255.0";admin.IsChecked=cfg?.AdminUp==true;if(net.Text.Length==0)net.Text="0.0.0.0";if(routeMask.Text.Length==0)routeMask.Text="0.0.0.0";}
            connect.Content=TopologyCloudBridge.Mode(d)?"Connect bridge":d.Cli.Cloud.Mode=="PhysicalDhcp"?"Connect physical DHCP":"Connect host NAT";disconnect.Content=TopologyCloudBridge.Mode(d)?"Disconnect bridge":d.Cli.Cloud.Mode=="PhysicalDhcp"?"Disconnect physical DHCP":"Disconnect host NAT";adapter.IsEnabled=physical;routes.ItemsSource=d.Cli.StaticRoutes.Select(r=>$"{r.Network} {r.Mask} via {r.NextHop}, {r.ExitInterface}").ToArray();diagnostics.Text=TopologyCloud.Diagnostics(topology,d)+(TopologyCloudBridge.Mode(d)?"\n"+TopologyOspfWire.Diagnostics(topology)+"\n"+TopologyEigrpWire.Diagnostics(topology)+"\n"+TopologyIsisWire.Diagnostics(topology):"");}
        bool Editable(){if(canEdit()&&topology.Devices.Contains(d))return true;status.Text="This lab is locked or the Cloud was removed. Configuration cannot be changed.";status.Foreground=Brushes.Firebrick;return false;}
        void Result(string? error,bool reconnect=true){status.Text=error??"Configuration applied. Save the topology or exam to retain changes.";status.Foreground=error==null?Brushes.ForestGreen:Brushes.Firebrick;if(error==null){if(reconnect)TopologyCloudHost.Disconnect(topology,d,"Cloud configuration changed; reconnect the host connection.");changed();}Refresh();}
        applyIcmp.Click += (_, _) =>
        {
            if (!Editable())
            {
                icmpStatus.Text = status.Text;
                icmpStatus.Foreground = Brushes.Firebrick;
                return;
            }
            if (!TopologyCloudBridge.TryReadIcmpPairs(dedupPairs.Text, out _) ||
                !TopologyCloudBridge.TryReadIcmpPairs(tracePairs.Text, out _))
            {
                icmpStatus.Text = "Each pair must contain two different unicast IPv4 addresses separated by a comma.";
                icmpStatus.Foreground = Brushes.Firebrick;
                return;
            }
            d.Cli.Cloud.IcmpDedupPairs = dedupPairs.Text.Trim();
            d.Cli.Cloud.IcmpTracePairs = tracePairs.Text.Trim();
            Result(null);
            icmpStatus.Text = "ICMP settings applied. Reconnect the bridge and save the lab.";
            icmpStatus.Foreground = Brushes.ForestGreen;
        };
        mode.SelectionChanged+=(_,_)=>{if(!Editable()){mode.SelectedIndex=TopologyCloudBridge.Mode(d)?3:d.Cli.Cloud.Mode=="PhysicalDhcp"?2:d.Cli.Cloud.Mode=="HostNat"?1:0;return;}d.Cli.Cloud.Mode=mode.SelectedIndex==3?"EthernetBridge":mode.SelectedIndex==2?"PhysicalDhcp":mode.SelectedIndex==1?"HostNat":"Simulated";TopologyCloud.PreparePhysicalDhcp(d);Result(null);};
        hostPort.SelectionChanged+=(_,_)=>{if(!Editable()){hostPort.SelectedItem=d.Cli.Cloud.HostPort;return;}d.Cli.Cloud.HostPort=hostPort.SelectedItem as string??"";TopologyCloud.PreparePhysicalDhcp(d);Result(null);};
        connect.Click+=(_,_)=>{if(!Editable())return;var error=TopologyCloudBridge.Mode(d)?TopologyCloudBridge.Connect(topology,d):d.Cli.Cloud.Mode=="PhysicalDhcp"?TopologyCloudPhysicalDhcp.Connect(topology,d):TopologyCloudHost.Connect(topology,d);status.Text=error??(TopologyCloudBridge.Mode(d)?"Ethernet bridge connected. Use static addressing or DHCP on the attached devices.":d.Cli.Cloud.Mode=="PhysicalDhcp"?"Physical DHCP armed. Select DHCP on the PC and run ipconfig /renew. Driver access is checked when sending.":"Host NAT connected using the host OS default IPv4 route.");status.Foreground=error==null?Brushes.ForestGreen:Brushes.Firebrick;Refresh();};
        disconnect.Click+=(_,_)=>{TopologyCloudHost.Disconnect(topology,d);status.Text=TopologyCloudBridge.Mode(d)?"Ethernet bridge disconnected. Wire OSPF neighbors cleared and wire routes withdrawn.":"Cloud connection disconnected.";status.Foreground=Brushes.ForestGreen;Refresh();};
        adapter.SelectionChanged+=(_,_)=>{if(!Editable())return;d.Cli.Cloud.PhysicalAdapter=(adapter.SelectedItem as CloudEthernetAdapter)?.Id??"";Result(null);};
        scan.Click+=(_,_)=>{if(!Editable())return;var saved=d.Cli.Cloud.PhysicalAdapter;adapter.ItemsSource=TopologyCloudNpcap.Adapters();adapter.SelectedItem=adapter.Items.Cast<CloudEthernetAdapter>().FirstOrDefault(a=>a.Id==saved);};
        ospfRouting.Click+=(_,_)=>{if(!Editable()){Refresh();return;}d.Cli.Cloud.SetOspfRouting(d.Cli.Cloud.OspfRoutingSelection!=true);Result(null);};
        ospfPreview.Click+=(_,_)=>{if(!Editable()){ospfPreview.IsChecked=d.Cli.Cloud.OspfHelloPreview;return;}d.Cli.Cloud.OspfHelloPreview=ospfPreview.IsChecked==true;Result(null);};
        ddPreview.Click+=(_,_)=>{if(!Editable()){ddPreview.IsChecked=d.Cli.Cloud.OspfDatabasePreview;return;}d.Cli.Cloud.OspfDatabasePreview=ddPreview.IsChecked==true;Result(null);};
        lsaPreview.Click+=(_,_)=>{if(!Editable()){lsaPreview.IsChecked=d.Cli.Cloud.OspfLsaPreview;return;}d.Cli.Cloud.OspfLsaPreview=lsaPreview.IsChecked==true;Result(null);};
        syncPreview.Click+=(_,_)=>{if(!Editable()){syncPreview.IsChecked=d.Cli.Cloud.OspfSyncPreview;return;}d.Cli.Cloud.OspfSyncPreview=syncPreview.IsChecked==true;Result(null);};
        routePreview.Click+=(_,_)=>{if(!Editable()){routePreview.IsChecked=d.Cli.Cloud.OspfRoutePreview;return;}d.Cli.Cloud.OspfRoutePreview=routePreview.IsChecked==true;Result(null);};
        topologyPreview.Click+=(_,_)=>{if(!Editable()){topologyPreview.IsChecked=d.Cli.Cloud.OspfTopologyPreview;return;}d.Cli.Cloud.OspfTopologyPreview=topologyPreview.IsChecked==true;Result(null);};
        isisPreview.Click+=(_,_)=>{if(!Editable()){Refresh();return;}d.Cli.Cloud.IsisHelloPreview=isisPreview.IsChecked==true;TopologyIsisWire.Poll(topology);Result(null,reconnect:false);};
        isisAdjacency.Click+=(_,_)=>{if(!Editable()){Refresh();return;}d.Cli.Cloud.IsisLanAdjacencyPreview=isisAdjacency.IsChecked==true;TopologyIsisWire.Poll(topology);Result(null,reconnect:false);};
        isisDatabase.Click+=(_,_)=>{if(!Editable()){Refresh();return;}d.Cli.Cloud.IsisDatabasePreview=isisDatabase.IsChecked==true;TopologyIsisWire.Poll(topology);Result(null,reconnect:false);};
        isisLsp.Click+=(_,_)=>{if(!Editable()){Refresh();return;}d.Cli.Cloud.IsisLspPreview=isisLsp.IsChecked==true;TopologyIsisWire.Poll(topology);Result(null,reconnect:false);};
        isisRoutes.Click+=(_,_)=>{if(!Editable()){Refresh();return;}d.Cli.Cloud.IsisRoutePreview=isisRoutes.IsChecked==true;TopologyIsisWire.Poll(topology);Result(null,reconnect:false);};
        eigrpPreview.Click+=(_,_)=>{if(!Editable()){Refresh();return;}d.Cli.Cloud.EigrpHelloPreview=eigrpPreview.IsChecked==true;TopologyEigrpWire.Poll(topology);Result(null,reconnect:false);};
        eigrpReliable.Click+=(_,_)=>{if(!Editable()){Refresh();return;}d.Cli.Cloud.EigrpReliablePreview=eigrpReliable.IsChecked==true;TopologyEigrpWire.Poll(topology);Result(null,reconnect:false);};
        eigrpRoutes.Click+=(_,_)=>{if(!Editable()){Refresh();return;}d.Cli.Cloud.EigrpRoutePreview=eigrpRoutes.IsChecked==true;TopologyEigrpWire.Poll(topology);Result(null,reconnect:false);};
        inboundSsh.Click+=(_,_)=>{if(!Editable()){inboundSsh.IsChecked=d.Cli.Cloud.InboundSsh;return;}d.Cli.Cloud.InboundSsh=inboundSsh.IsChecked==true;Result(null,reconnect:false);};
        inboundTelnet.Click+=(_,_)=>{if(!Editable()){inboundTelnet.IsChecked=d.Cli.Cloud.InboundTelnet;return;}d.Cli.Cloud.InboundTelnet=inboundTelnet.IsChecked==true;Result(null,reconnect:false);};
        routedPreview.Click+=(_,_)=>{if(!Editable()){routedPreview.IsChecked=d.Cli.Cloud.RoutedIpv4Preview;return;}TopologyCloudBridge.SetRoutedIpv4Preview(topology,d,routedPreview.IsChecked==true);Result(null,reconnect:false);};
        enabled.Click+=(_,_)=>{if(!Editable()){enabled.IsChecked=d.Cli.Cloud.Enabled;return;}d.Cli.Cloud.Enabled=enabled.IsChecked==true;Result(null);};
        ports.SelectionChanged+=(_,_)=>{var cfg=d.Cli.Running.GetValueOrDefault(ports.SelectedItem as string??"");address.Text=cfg?.Address=="unassigned"?"":cfg?.Address??"";mask.Text=cfg?.Mask is {Length:>0}?cfg.Mask:"255.255.255.0";admin.IsChecked=cfg?.AdminUp==true;};
        apply.Click+=(_,_)=>{if(Editable())Result(TopologyCloud.ConfigureInterface(d,ports.SelectedItem as string??"",address.Text.Trim(),mask.Text.Trim(),admin.IsChecked==true));};
        add.Click+=(_,_)=>{if(Editable())Result(TopologyCloud.AddRoute(d,net.Text.Trim(),routeMask.Text.Trim(),next.Text.Trim(),ports.SelectedItem as string??""));};
        remove.Click+=(_,_)=>{if(!Editable())return;int selected=routes.SelectedIndex;if(selected<0||selected>=d.Cli.StaticRoutes.Count){Result("Select a route first.");return;}TopologyCloud.RemoveRoute(d,selected);Result(null);};
        refresh.Click+=(_,_)=>Refresh();
        save.Click+=(_,_)=>{var dialog=new SaveFileDialog{Title="Save Cloud diagnostics",Filter="Text file (*.txt)|*.txt",FileName="Cloud_Diagnostics_"+DateTime.Now.ToString("yyyyMMdd_HHmmss")+".txt"};if(dialog.ShowDialog(this)!=true)return;try{File.WriteAllText(dialog.FileName,diagnostics.Text);status.Text="Diagnostics saved: "+dialog.FileName;}catch(Exception ex) when(ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException){status.Text="Could not save diagnostics: "+ex.Message;status.Foreground=Brushes.Firebrick;}};
        if(d.Interfaces.Count>0)ports.SelectedIndex=0;
        if(canEdit()&&topology.Devices.Contains(d)&&TopologyCloud.PreparePhysicalDhcp(d))Result(null);else Refresh();
    }
}

