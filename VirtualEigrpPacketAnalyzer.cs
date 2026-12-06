// Network protocol event summaries and synthetic link observations.
using System;
using System.Linq;
using System.IO;
using System.Text;
using System.Text.Json;
using Microsoft.Win32;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Threading;

namespace CertExamStudio_V2._0
{
    internal sealed class VirtualEigrpPacketAnalyzer : Window
    {
        private readonly NetworkTopologyData _topology;
        private readonly TextBox _exportExam=new() {Width=58,ToolTip="Exam number for exported filename"};
        private readonly TextBox _exportPracticeSet=new() {Width=180,ToolTip="Practice-set letter or full name from Exam Explorer"};
        private readonly TextBox _exportQuestion=new() {Width=58,ToolTip="Question number for exported filename"};
        private readonly TextBox _output;
        private readonly DispatcherTimer _refresh = new(DispatcherPriority.Background) { Interval = TimeSpan.FromSeconds(1) };
        private sealed class SpanRow
        {
            public long ObservationId { get; set; }
            public long ProbeId { get; set; }
            public string Time { get; set; }="";
            public string Source { get; set; }="";
            public string Destination { get; set; }="";
            public string ObservedLink { get; set; }="";
            public string Protocol { get; set; }="";
            public string Info { get; set; }="";
            public string Details { get; set; }="";
        }
        private TextBox? _spanSearch;
        private readonly TextBox _spanHostname=new() {Width=140,ToolTip="Filter source or destination hostname"};
        private DataGrid? _spanGrid;
        private TextBox? _spanDetails;
        private bool _spanMode;
        private string _spanDevice="*";
        private string _spanPort="*";
        private string _spanDirection="Both";
        private bool _paused;
        private bool _newestFirst;
        private readonly ComboBox _hostname=new() {Width=140,IsEditable=true,IsTextSearchEnabled=false,ToolTip="Filter observing hostname; SPAN matches either endpoint. Empty means all devices."};
        private string _protocolStateFilter="";
        private string _redistDirection="";
        private readonly ComboBox _eventFilter = new() { Width = 125, Margin = new Thickness(0,0,8,0) };
        private readonly TextBox _search = new() { Width = 150, Margin = new Thickness(0,0,8,0),
            ToolTip = "Search hostname, IP address, prefix, next hop, sequence or message text" };

        internal VirtualEigrpPacketAnalyzer(NetworkTopologyData topology,string examNumber="",string questionNumber="",string practiceSetName="")
        {
            _topology = topology;
            _exportExam.Text=examNumber;
            _exportPracticeSet.Text=practiceSetName;
            _exportQuestion.Text=questionNumber;
            Title = "Network Protocol Analyzer (event summaries)";
            Width = 1050;
            Height = 630;
            MinWidth = 660;
            MinHeight = 360;
            var layout = new DockPanel { Margin = new Thickness(10) };
            Content = layout;
            var controls = new WrapPanel { Orientation = Orientation.Horizontal, Margin = new Thickness(0,0,0,8) };
            DockPanel.SetDock(controls,Dock.Top);
            layout.Children.Add(controls);
            var timeOrder=new ComboBox {Width=125,Margin=new Thickness(0,0,8,0)};
            timeOrder.Items.Add("Oldest first");timeOrder.Items.Add("Newest first");timeOrder.SelectedIndex=0;
            timeOrder.SelectionChanged+=(_,_)=>{_newestFirst=timeOrder.SelectedIndex==1;_displayedSpan=null;if(_output!=null){Refresh();_output.ScrollToHome();}};
            controls.Children.Add(timeOrder);
            controls.Children.Add(new TextBlock {Text="Hostname:",VerticalAlignment=VerticalAlignment.Center});
            _hostname.DropDownOpened+=(_,_)=>{string text=_hostname.Text;_hostname.Items.Clear();_hostname.Items.Add("");foreach(var name in _topology.Devices.Select(d=>d.DisplayHostname).Distinct().OrderBy(x=>x))_hostname.Items.Add(name);_hostname.Text=text;};
            _hostname.AddHandler(TextBox.TextChangedEvent,new TextChangedEventHandler((_,_)=>{_displayedSpan=null;if(_output!=null)Refresh();}));
            controls.Children.Add(_hostname);
            controls.Children.Add(new TextBlock { Text = "Event:", VerticalAlignment = VerticalAlignment.Center,
                Margin = new Thickness(0,0,5,0) });
            // The visible Event control is a dropdown TreeView. The existing ComboBox
            // remains an internal selection model for the analyzer's filtering logic.
            foreach(var item in new[]{"All","EIGRP UPDATE (U)","OSPF ADJACENCY (O)","RIP (V)","OSPF LSA (L)","EIGRP WIRE (J)","OSPF WIRE (F)","MOSPF (M)","EIGRP","EIGRP ADJACENCY (E)","QUERY (Q)","REPLY (R)","ACK (K)","RETRY (T)",
                "ACTIVE (A)","PASSIVE (P)","SIA (S)","SIA-QUERY (q)","SIA-REPLY (r)",
                "RIPng (R6)","EIGRP IPv6 (E6)","OSPFv3 (O3)","IS-IS (I)","IS-IS IPv6 LSP","WITHDRAW (W)","REDISTRIBUTION (X)","OSPF (O)","BGP (B)","DHCP (D)","VLAN (Z)","PHYSICAL (H)","Tunnel interfaces (TL)","TRACKING (G)","BFD (Y)","First-hop redundancy (N)","IPv4 multicast (C)"})
                _eventFilter.Items.Add(item);
            _eventFilter.SelectedIndex=0;
            _eventFilter.SelectionChanged+=(_,_)=>Refresh();
            var eventButton=new Button { Content="All  ▾", Width=175,
                Padding=new Thickness(8,3,8,3), Margin=new Thickness(0,0,8,0),
                HorizontalContentAlignment=HorizontalAlignment.Left };
            controls.Children.Add(eventButton);
            var eventPopup=new System.Windows.Controls.Primitives.Popup {
                PlacementTarget=eventButton,
                Placement=System.Windows.Controls.Primitives.PlacementMode.Bottom,
                StaysOpen=false,AllowsTransparency=true
            };
            var tree=new TreeView { Width=250, MaxHeight=390,
                Background=System.Windows.Media.Brushes.White,
                BorderThickness=new Thickness(1),
                BorderBrush=System.Windows.Media.Brushes.Gray,
                Padding=new Thickness(5) };
            eventPopup.Child=tree;
            void Choose(string filter,string caption,string direction="")
            {
                _redistDirection=filter=="REDISTRIBUTION (X)"?direction:"";
                _protocolStateFilter=(filter=="OSPF (O)"||filter=="OSPF ADJACENCY (O)"||filter=="BGP (B)"||filter=="EIGRP ADJACENCY (E)"||filter=="OSPF LSA (L)"||filter=="RIP (V)"||filter=="EIGRP UPDATE (U)")?direction:"";
                _eventFilter.SelectedItem=filter;
                eventButton.Content=caption+"  ▾";
                eventPopup.IsOpen=false;
                Refresh();
            }
            void Leaf(ItemsControl parent,string label,string filter,string direction="",bool enabled=true)
            {
                var item=new TreeViewItem { Header=label,IsEnabled=enabled,
                    ToolTip=enabled?"Show matching event summaries":"Not yet implemented in simulator" };
                item.Selected+=(_,e)=>{
                    if(!ReferenceEquals(e.OriginalSource,item))return;
                    Choose(filter,label,direction);
                    e.Handled=true;
                };
                parent.Items.Add(item);
            }
            Leaf(tree,"All Protocols","All");
            Leaf(tree,"DHCP summaries","DHCP (D)");
            Leaf(tree,"VLAN and trunk changes","VLAN (Z)");
            Leaf(tree,"IP SLA track changes","TRACKING (G)");
            Leaf(tree,"IPv4 multicast","IPv4 multicast (C)");
            Leaf(tree,"BFD session changes","BFD (Y)");
            Leaf(tree,"First-hop redundancy","First-hop redundancy (N)");
            Leaf(tree,"Physical network operations","PHYSICAL (H)");
            Leaf(tree,"Tunnel interface changes","Tunnel interfaces (TL)");
            var eigrp=new TreeViewItem { Header="EIGRP",IsExpanded=false };
            tree.Items.Add(eigrp);
            Leaf(eigrp,"All EIGRP","EIGRP");
            Leaf(eigrp,"IPv6 adjacency and route changes","EIGRP IPv6 (E6)");
            Leaf(eigrp,"Physical Hello discovery","EIGRP WIRE (J)");
            Leaf(eigrp,"Reliable updates","EIGRP UPDATE (U)");
            Leaf(eigrp,"Authentication","EIGRP UPDATE (U)","authentication");
            Leaf(eigrp,"Update retries","EIGRP UPDATE (U)","retransmission");
            Leaf(eigrp,"Transport acknowledgments","EIGRP UPDATE (U)","transport ACK");
            Leaf(eigrp,"Transport resets","EIGRP UPDATE (U)","retry limit");
            Leaf(eigrp,"All adjacency changes","EIGRP ADJACENCY (E)");
            Leaf(eigrp,"Neighbor UP","EIGRP ADJACENCY (E)"," UP");
            Leaf(eigrp,"Neighbor DOWN","EIGRP ADJACENCY (E)"," DOWN");
            foreach(var filter in new[]{"QUERY (Q)","REPLY (R)","ACK (K)","RETRY (T)",
                "ACTIVE (A)","PASSIVE (P)","SIA (S)","SIA-QUERY (q)","SIA-REPLY (r)","WITHDRAW (W)"})
                Leaf(eigrp,filter,filter);
            Leaf(tree, "RIPng route events", "RIPng (R6)");
            var ripEvents=new TreeViewItem {Header="RIPv2"};tree.Items.Add(ripEvents);
            Leaf(ripEvents,"All RIP events","RIP (V)");
            Leaf(ripEvents,"Periodic updates","RIP (V)","periodic update");
            Leaf(ripEvents,"Triggered updates","RIP (V)","triggered update");
            Leaf(ripEvents,"Advertised prefixes","RIP (V)",TopologyAnalyzerEvents.RipAdvertised);
            Leaf(ripEvents,"Split-horizon suppression","RIP (V)",TopologyAnalyzerEvents.RipSuppressed);
            Leaf(ripEvents,"Poison reverse","RIP (V)","poison reverse");
            Leaf(ripEvents,"Auto-summary","RIP (V)","auto-summary");
            Leaf(ripEvents,"Trigger suppression","RIP (V)","trigger suppressed");
            Leaf(ripEvents,"Route installation","RIP (V)","route installed");
            Leaf(ripEvents,"Route changes","RIP (V)","route changed");
            Leaf(ripEvents,"Route invalid / holddown","RIP (V)","route invalid");
            Leaf(ripEvents,"Route flush","RIP (V)","route flushed");
            Leaf(ripEvents,"Route recovery","RIP (V)","route recovered");
            Leaf(ripEvents,"Authentication","RIP (V)","authentication");
            var ospfEvents=new TreeViewItem{Header="OSPF",IsExpanded=false};
            tree.Items.Add(ospfEvents);
            Leaf(ospfEvents,"All OSPFv2 events","OSPF (O)");
            Leaf(ospfEvents,"OSPFv3 IPv6 adjacency events","OSPFv3 (O3)");
            Leaf(ospfEvents,"Physical wire preview","OSPF WIRE (F)");
            Leaf(ospfEvents,"Database lifecycle","OSPF LSA (L)","database");
            Leaf(ospfEvents,"Retransmissions","OSPF LSA (L)","retransmission");
            Leaf(ospfEvents,"Core database exchanges","OSPF LSA (L)","core ");
            Leaf(ospfEvents,"Sequence rollover","OSPF LSA (L)","MaxSequence");
            Leaf(ospfEvents,"MaxAge flushes","OSPF LSA (L)","MaxAge");
            Leaf(ospfEvents,"All adjacency states","OSPF ADJACENCY (O)");
            Leaf(ospfEvents,"Virtual-link timer events","OSPF ADJACENCY (O)","virtual-link");
            foreach(string state in TopologyAnalyzerEvents.OspfStates)
                Leaf(ospfEvents,"Adjacency "+state+(state=="ATTEMPT"?" (NBMA polling)":""),"OSPF ADJACENCY (O)",state);
            var lsaEvents=new TreeViewItem {Header="LSA database observations"};ospfEvents.Items.Add(lsaEvents);
            Leaf(lsaEvents,"All supported LSA types","OSPF LSA (L)");
            foreach(var type in new[]{(1,"Router"),(2,"Network"),(3,"Summary network"),(5,"AS External"),(7,"NSSA External")})
                Leaf(lsaEvents,"Type "+type.Item1+" — "+type.Item2,"OSPF LSA (L)","LSA Type "+type.Item1+" ");
            Leaf(lsaEvents,"Type 4 — ASBR summary","OSPF LSA (L)","LSA Type 4 ");
            Leaf(lsaEvents,"Type 6 — Group Membership","OSPF LSA (L)","LSA Type 6 ");
            Leaf(ospfEvents,"MOSPF forwarding and delivery","MOSPF (M)");
            var isisEvents=new TreeViewItem {Header="IS-IS"};tree.Items.Add(isisEvents);
            Leaf(isisEvents,"All IS-IS events","IS-IS (I)");
            Leaf(isisEvents,"IPv6 reachability LSPs","IS-IS IPv6 LSP");
            Leaf(isisEvents,"Adjacency UP","IS-IS (I)","UP");
            Leaf(isisEvents,"Adjacency DOWN","IS-IS (I)","DOWN");
            var bgpEvents=new TreeViewItem{Header="BGP",IsExpanded=false};
            tree.Items.Add(bgpEvents);
            Leaf(bgpEvents,"All BGP events","BGP (B)");
            Leaf(bgpEvents,"Established","BGP (B)","Established");
            Leaf(bgpEvents,"Idle / Down","BGP (B)","Idle");
            var redistribution=new TreeViewItem { Header="Redistribution", IsExpanded=true };
            tree.Items.Add(redistribution);
            Leaf(redistribution,"All Redistribution","REDISTRIBUTION (X)");
            foreach (var (source, destination) in TopologyAnalyzerEvents.RedistributionDirections())
                Leaf(redistribution, $"{source} → {destination}", "REDISTRIBUTION (X)", $"{source} -> {destination}");
            eventButton.Click+=(_,_)=>eventPopup.IsOpen=!eventPopup.IsOpen;
            _search.TextChanged += (_,_) => Refresh();
            controls.Children.Add(_search);
            var spanToggle=new CheckBox { Content="SPAN-style view",VerticalAlignment=VerticalAlignment.Center,
                Margin=new Thickness(0,0,8,0),ToolTip="Display observed simulated link transmissions, not real PCAP frames" };
            spanToggle.Checked+=(_,_)=>{_spanMode=true;Refresh();};
            spanToggle.Unchecked+=(_,_)=>{_spanMode=false;Refresh();};
            controls.Children.Add(spanToggle);
            var monitor=new ComboBox {Width=190,Margin=new Thickness(0,0,8,0)};
            monitor.Items.Add("All interfaces");
            foreach(var device in _topology.Devices)
                if(device.Cli?.Running!=null)
                    foreach(var port in device.Cli.Running.Keys.Where(k=>!k.StartsWith("Loopback",StringComparison.OrdinalIgnoreCase)))
                        monitor.Items.Add(device.DisplayHostname+"/"+port);
            monitor.SelectedIndex=0;
            monitor.SelectionChanged+=(_,_)=>{
                var item=monitor.SelectedItem as string??"";
                var cut=item.IndexOf('/');
                _spanDevice=cut>=0?item.Substring(0,cut):"*";
                _spanPort=cut>=0?item.Substring(cut+1):"*";
                Refresh();
            };
            controls.Children.Add(monitor);
            var direction=new ComboBox {Width=77,Margin=new Thickness(0,0,8,0)};
            foreach(var item in new[]{"Both","RX","TX"})direction.Items.Add(item);
            direction.SelectedIndex=0;
            direction.SelectionChanged+=(_,_)=>{_spanDirection=direction.SelectedItem as string??"Both";Refresh();};
            controls.Children.Add(direction);
            var pause = new Button { Content = "Pause display", Padding = new Thickness(10,4,10,4), Margin = new Thickness(0,0,8,0) };
            pause.Click += (_,_) => { _paused = !_paused; pause.Content = _paused ? "Resume display" : "Pause display"; };
            controls.Children.Add(pause);
            var refresh = new Button { Content = "Refresh", Padding = new Thickness(10,4,10,4) };
            refresh.Click += (_,_) => Refresh();
            controls.Children.Add(refresh);
            var export = new Button { Content = "Export Routing Events...", Padding = new Thickness(10,4,10,4),
                Margin = new Thickness(8,0,0,0), ToolTip = "Save filtered protocol event summaries as CSV, JSON or text" };
            export.Click += (_,_) => ExportCapture();
            controls.Children.Add(export);
            var clearEvents = new Button { Content = "Clear Routing Events", Padding = new Thickness(8,4,8,4),
                ToolTip = "Remove all recorded routing events for this topology. Simulation continues." };
            clearEvents.Click += (_,_) => {
                try { ProtocolEventJournal.Clear(_topology); TopologyEigrpRouting.ClearPacketEvents(_topology); Refresh(); }
                catch (Exception ex) { AppDiagnostics.Record("Clear routing events", ex); MessageBox.Show(this,"Unable to clear routing events.","Analyzer"); }
            };
            controls.Children.Add(clearEvents);
            _output = new TextBox {
                IsReadOnly = true, AcceptsReturn = true, AcceptsTab = true,
                VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
                HorizontalScrollBarVisibility = ScrollBarVisibility.Auto,
                TextWrapping = TextWrapping.NoWrap,
                FontFamily = new System.Windows.Media.FontFamily("Consolas"),
                FontSize = 12
            };
            layout.Children.Add(_output);
            // Separate routing-state analysis from passive SPAN-style observations.
            // Simulation controls belong to the Designer, outside this passive view.
            controls.Children.Remove(spanToggle);
            controls.Children.Remove(monitor);
            controls.Children.Remove(direction);
            var routingPanel=new DockPanel();
            layout.Children.Remove(controls);
            layout.Children.Remove(_output);
            DockPanel.SetDock(controls,Dock.Top);
            routingPanel.Children.Add(controls);
            var captureHint = new TextBlock { Text = "Looking for ping/ICMP? Open SPAN Capture. Routing Events exports protocol state changes only.",
                Margin = new Thickness(0, 4, 0, 7), TextWrapping = TextWrapping.Wrap };
            DockPanel.SetDock(captureHint, Dock.Top);
            routingPanel.Children.Add(captureHint);
            routingPanel.Children.Add(_output);

            var spanPanel=new DockPanel {Margin=new Thickness(6)};
            var spanToolbar=new WrapPanel {Orientation=Orientation.Horizontal,Margin=new Thickness(0,0,0,8)};
            DockPanel.SetDock(spanToolbar,Dock.Top);
            spanPanel.Children.Add(spanToolbar);
            spanToolbar.Children.Add(new TextBlock {Text="Monitor source:",VerticalAlignment=VerticalAlignment.Center,Margin=new Thickness(0,0,7,0)});
            spanToolbar.Children.Add(monitor);
            spanToolbar.Children.Add(new TextBlock {Text="Direction:",VerticalAlignment=VerticalAlignment.Center,Margin=new Thickness(0,0,5,0)});
            spanToolbar.Children.Add(direction);
            var addressFamily=new ComboBox {Width=90,Margin=new Thickness(0,0,8,0),ToolTip="Filter by IP address family"};
            addressFamily.ItemsSource=new[]{"All traffic","IPv4","IPv6"};
            addressFamily.SelectedIndex=0;
            addressFamily.SelectionChanged+=(_,_)=>{_spanAddressFamily=addressFamily.SelectedIndex;_displayedSpan=null;Refresh();};
            spanToolbar.Children.Add(addressFamily);
            var spanOrder=new ComboBox {Width=125,Margin=new Thickness(0,0,8,0)};
            spanOrder.Items.Add("Oldest first");spanOrder.Items.Add("Newest first");spanOrder.SelectedIndex=_newestFirst?1:0;
            spanOrder.SelectionChanged+=(_,_)=>{_newestFirst=spanOrder.SelectedIndex==1;timeOrder.SelectedIndex=spanOrder.SelectedIndex;_displayedSpan=null;Refresh();};
            timeOrder.SelectionChanged+=(_,_)=>spanOrder.SelectedIndex=timeOrder.SelectedIndex;
            spanToolbar.Children.Add(spanOrder);
            spanToolbar.Children.Add(new TextBlock {Text="Hostname:",VerticalAlignment=VerticalAlignment.Center});
            _spanHostname.TextChanged+=(_,_)=>{_displayedSpan=null;Refresh();};spanToolbar.Children.Add(_spanHostname);
            var spanSearch=new TextBox {Width=170,Margin=new Thickness(0,0,8,0),ToolTip="Filter simulated observations"};
            spanSearch.TextChanged+=(_,_)=>Refresh();
            spanToolbar.Children.Add(spanSearch);
            var spanExport=new Button {Content="Export Capture...",Padding=new Thickness(10,4,10,4)};
            spanExport.Click+=(_,_)=>ExportSpanCapture();
            spanToolbar.Children.Add(spanExport);
            var clearSpan = new Button { Content = "Clear Capture", Padding = new Thickness(8,4,8,4), Margin = new Thickness(6,0,0,0),
                ToolTip = "Remove all SPAN records for this topology, including records hidden by filters. Capture continues." };
            clearSpan.Click += (_,_) => {
                try {
                    SimulatedSpanJournal.Clear(_topology); _displayedSpan=null;
                    if (_spanGrid!=null) _spanGrid.ItemsSource=null;
                    if (_spanDetails!=null) _spanDetails.Text="";
                    Refresh();
                } catch(Exception ex) { AppDiagnostics.Record("Clear SPAN capture",ex); MessageBox.Show(this,"Unable to clear capture.","SPAN Capture"); }
            };
            spanToolbar.Children.Add(clearSpan);
            var spanNotice=new TextBlock {Text="Switch link frames, ping/ICMP, and traceroute observations appear here. Choose All interfaces or a source interface, then Export Capture. Simulated observations are not PCAP.",
                Margin=new Thickness(0,0,0,7),TextWrapping=TextWrapping.Wrap};
            DockPanel.SetDock(spanNotice,Dock.Top);
            spanPanel.Children.Add(spanNotice);
            var spanRows=new Grid();
            spanRows.RowDefinitions.Add(new RowDefinition{Height=new GridLength(3,GridUnitType.Star)});
            spanRows.RowDefinitions.Add(new RowDefinition{Height=new GridLength(2,GridUnitType.Star)});
            _spanGrid=new DataGrid {AutoGenerateColumns=false,IsReadOnly=true,CanUserAddRows=false,
                SelectionMode=DataGridSelectionMode.Single,EnableRowVirtualization=true,EnableColumnVirtualization=true};
            _spanGrid.Columns.Add(new DataGridTextColumn{Header="No.",Binding=new System.Windows.Data.Binding("ObservationId"),Width=new DataGridLength(65)});
            _spanGrid.Columns.Add(new DataGridTextColumn{Header="Probe",Binding=new System.Windows.Data.Binding("ProbeId"),Width=new DataGridLength(65)});
            _spanGrid.Columns.Add(new DataGridTextColumn{Header="Time",Binding=new System.Windows.Data.Binding("Time"),Width=new DataGridLength(125)});
            _spanGrid.Columns.Add(new DataGridTextColumn{Header="Source IP",Binding=new System.Windows.Data.Binding("Source"),Width=new DataGridLength(135)});
            _spanGrid.Columns.Add(new DataGridTextColumn{Header="Destination IP",Binding=new System.Windows.Data.Binding("Destination"),Width=new DataGridLength(135)});
            _spanGrid.Columns.Add(new DataGridTextColumn{Header="Observed link",Binding=new System.Windows.Data.Binding("ObservedLink"),Width=new DataGridLength(275)});
            _spanGrid.Columns.Add(new DataGridTextColumn{Header="Protocol",Binding=new System.Windows.Data.Binding("Protocol"),Width=new DataGridLength(90)});
            _spanGrid.Columns.Add(new DataGridTextColumn{Header="Info",Binding=new System.Windows.Data.Binding("Info"),Width=new DataGridLength(1,DataGridLengthUnitType.Star)});
            _spanDetails=new TextBox {IsReadOnly=true,FontFamily=new System.Windows.Media.FontFamily("Consolas"),
                TextWrapping=TextWrapping.Wrap,VerticalScrollBarVisibility=ScrollBarVisibility.Auto,
                Margin=new Thickness(0,8,0,0),Text="Select a simulated transmission to inspect its recorded fields."};
            _spanGrid.SelectionChanged+=(_,_)=>{
                var selected=_spanGrid.SelectedItem as SpanRow;
                _spanDetails.Text=selected==null?"Select a simulated transmission.":selected.Details;
            };
            Grid.SetRow(_spanGrid,0);
            Grid.SetRow(_spanDetails,1);
            spanRows.Children.Add(_spanGrid);
            spanRows.Children.Add(_spanDetails);
            spanPanel.Children.Add(spanRows);
            var tabs=new TabControl();
            tabs.Items.Add(new TabItem {Header="Routing Events",Content=routingPanel});
            tabs.Items.Add(new TabItem {Header="SPAN Capture",Content=spanPanel});
            tabs.SelectionChanged+=(_,e)=>{
                if(!ReferenceEquals(e.OriginalSource,tabs))return;
                _spanMode=tabs.SelectedIndex==1;
                Refresh();
            };
            var identity=new WrapPanel {Orientation=Orientation.Horizontal,Margin=new Thickness(0,0,0,7)};
            identity.Children.Add(new TextBlock {Text="Export ID  Exam:",VerticalAlignment=VerticalAlignment.Center,
                Margin=new Thickness(0,0,6,0)});
            identity.Children.Add(_exportExam);
            identity.Children.Add(new TextBlock {Text="  Practice set:",VerticalAlignment=VerticalAlignment.Center,
                Margin=new Thickness(0,0,6,0)});
            identity.Children.Add(_exportPracticeSet);
            identity.Children.Add(new TextBlock {Text="  Question:",VerticalAlignment=VerticalAlignment.Center,
                Margin=new Thickness(0,0,6,0)});
            identity.Children.Add(_exportQuestion);
            identity.Children.Add(new TextBlock {Text="  Example: E1-Exam-A-Test-Q19. Used in both export tabs.",
                VerticalAlignment=VerticalAlignment.Center,Margin=new Thickness(10,0,0,0)});
            DockPanel.SetDock(identity,Dock.Top);
            layout.Children.Add(identity);
            layout.Children.Add(tabs);
            // Route SPAN searches through the existing display filter without altering routing-event filters.
            _spanSearch=spanSearch;
            _refresh.Tick += (_,_) => Refresh(renderDisplay: !_paused);
            Loaded += (_,_) => { Refresh(); _refresh.Start(); };
            Closed += (_,_) => _refresh.Stop();
        }

        private string ExportIdPrefix()
        {
            var exam=_exportExam.Text.Trim();
            var practiceSet=_exportPracticeSet.Text.Trim();
            var question=_exportQuestion.Text.Trim();
            if(exam.Length==0 && practiceSet.Length==0 && question.Length==0)return "";
            if(!int.TryParse(exam,out int e) || e<1 || !int.TryParse(question,out int q) || q<1)
                return "";
            // Retain the complete parent identity; do not reduce named sets to their last digit.
            return TopologyExportIdentity.Format(exam,practiceSet,question)+"-";
        }
        private static string SafeExportPart(string value)
        {
            if(string.IsNullOrWhiteSpace(value))return "Unknown";
            // Use portable filename characters; convert full IOS interface names to compact labels.
            value=value.Replace("GigabitEthernet","Gi",StringComparison.OrdinalIgnoreCase)
                       .Replace("FastEthernet","Fa",StringComparison.OrdinalIgnoreCase)
                       .Replace("TenGigabitEthernet","Te",StringComparison.OrdinalIgnoreCase)
                       .Replace('/','-').Replace(' ','-');
            var cleaned=new string(value.Where(c=>char.IsLetterOrDigit(c)||c=='-'||c=='_').ToArray());
            return string.IsNullOrWhiteSpace(cleaned)?"Unknown":cleaned;
        }
        private int _spanAddressFamily;
        private System.Collections.Generic.List<SimulatedSpanJournal.Frame> OrderedSpan()
        {
            var frames=SimulatedSpanJournal.Snapshot(_topology,_spanDevice,_spanPort,_spanDirection,_spanSearch?.Text.Trim()??"")
                .Where(f=>_spanAddressFamily<=0 || MatchesSpanAddressFamily(f.SourceIp) || MatchesSpanAddressFamily(f.DestinationIp))
                .Where(f=>TopologyAnalyzerEvents.HostMatches(f.SourceDevice,_spanHostname.Text.Trim())||TopologyAnalyzerEvents.HostMatches(f.DestinationDevice,_spanHostname.Text.Trim()));
            return (_newestFirst?frames.OrderByDescending(f=>f.Time).ThenByDescending(f=>f.ObservationId):frames.OrderBy(f=>f.Time).ThenBy(f=>f.ObservationId)).ToList();
        }
        private bool MatchesSpanAddressFamily(string value) =>
            System.Net.IPAddress.TryParse(value,out var address) &&
            address.AddressFamily==(_spanAddressFamily==1
                ?System.Net.Sockets.AddressFamily.InterNetwork
                :System.Net.Sockets.AddressFamily.InterNetworkV6);

        private void ExportSpanCapture()
        {
            var frames=OrderedSpan();
            if(string.IsNullOrWhiteSpace(_spanDevice))
            {
                MessageBox.Show(this,"Select a monitoring interface before exporting.","SPAN Capture");
                return;
            }
            var dialog=new SaveFileDialog {
                Title="Export simulated SPAN observations",
                FileName=ExportIdPrefix()+"CertExam-SPAN-"+SafeExportPart(_spanDevice=="*"?"AllInterfaces":_spanDevice)+"-"+SafeExportPart(_spanPort=="*"?"All":_spanPort)+"-"+SafeExportPart(_spanDirection)+"-"+DateTime.Now.ToString("yyyyMMdd-HHmmss"),
                Filter="CSV observations (*.csv)|*.csv|JSON observations (*.json)|*.json|Text observations (*.txt)|*.txt",
                FilterIndex=1,AddExtension=true,OverwritePrompt=true
            };
            if(dialog.ShowDialog(this)!=true)return;
            try
            {
                static string Csv(string value)=>"\""+value.Replace("\"","\"\"")+"\"";
                string content;
                if(dialog.FilterIndex==1)
                {
                    var lines=new System.Collections.Generic.List<string> {
                        "Observation,Probe,Timestamp,Protocol,IP Source,IP Destination,Observed Source Device,Observed Source Interface,Observed Destination Device,Observed Destination Interface,Description"
                    };
                    foreach(var f in frames)
                        lines.Add(string.Join(",",new[]{
                            f.ObservationId.ToString(),f.ProbeId.ToString(),Csv(f.Time.ToString("O")),Csv(f.Protocol),
                            Csv(f.SourceIp),Csv(f.DestinationIp),Csv(f.SourceDevice),Csv(f.SourcePort),
                            Csv(f.DestinationDevice),Csv(f.DestinationPort),Csv(f.Description)
                        }));
                    content=string.Join(Environment.NewLine,lines);
                }
                else if(dialog.FilterIndex==2)
                    content=JsonSerializer.Serialize(frames.Select(f=>new {
                        f.ObservationId,f.ProbeId,Timestamp=f.Time.ToString("O"),f.Protocol,
                        IpSource=f.SourceIp,IpDestination=f.DestinationIp,
                        f.SourceDevice,f.SourcePort,f.DestinationDevice,f.DestinationPort,f.Description
                    }).ToList(),new JsonSerializerOptions {WriteIndented=true});
                else
                {
                    content="CertExam Studio simulated SPAN observations (not physical packets)"+Environment.NewLine+
                        "Monitor: "+_spanDevice+"/"+_spanPort+"  Direction: "+_spanDirection+Environment.NewLine+
                        string.Join(Environment.NewLine,frames.Select(f=>
                            f.ObservationId+" | "+f.Time.ToString("O")+" | "+f.Protocol+" | "+
                            f.SourceIp+" -> "+f.DestinationIp+" | "+f.SourceDevice+"/"+f.SourcePort+
                            " -> "+f.DestinationDevice+"/"+f.DestinationPort+" | "+f.Description));
                }
                File.WriteAllText(dialog.FileName,content,Encoding.UTF8);
            }
            catch(Exception ex)
            {
                MessageBox.Show(this,"Could not export capture: "+ex.Message,"SPAN Capture",
                    MessageBoxButton.OK,MessageBoxImage.Error);
            }
        }

        // Export a point-in-time snapshot, not a fabricated IP/PCAP packet stream.
        // Honor the current UI event and text filters by exporting the displayed capture.
        private void ExportCapture()
        {
            Refresh();
            var dialog = new SaveFileDialog
            {
                Title = "Export protocol event summaries",
                FileName = ExportIdPrefix()+"CertExam-Routing-"+SafeExportPart((_eventFilter.SelectedItem as string)??"All")+(_redistDirection.Length>0?"-"+SafeExportPart(_redistDirection):"")+"-"+DateTime.Now.ToString("yyyyMMdd-HHmmss"),
                Filter = "CSV event capture (*.csv)|*.csv|JSON event capture (*.json)|*.json|Text capture (*.txt)|*.txt",
                FilterIndex = 1,
                AddExtension = true,
                OverwritePrompt = true
            };
            if(dialog.ShowDialog(this)!=true)return;
            try
            {
                // The text view retains router separators and display filtering.
                string raw = _output.Text;
                var records = new System.Collections.Generic.List<object>();
                string router = "";
                var csv = new StringBuilder("Router,Timestamp,Event,ActiveDuration,Details"+Environment.NewLine);
                static string Csv(string value) => "\"" + value.Replace("\"","\"\"") + "\"";
                foreach(var line in raw.Split(new[] { (char)13, (char)10 }, StringSplitOptions.RemoveEmptyEntries))
                {
                    if(line.StartsWith("=== ",StringComparison.Ordinal))
                    {
                        router=line.Trim('=').Trim();
                        continue;
                    }
                    var parts=line.Split(" | ",4,StringSplitOptions.None);
                    if(parts.Length!=4 || parts[0].Length!=12 || parts[0][2]!=':')continue;
                    string timestamp=parts[0].Trim();
                    string eventType=parts[1].Trim();
                    string duration=parts[2].Trim();
                    string details=parts[3].Trim();
                    records.Add(new { Router=router, Timestamp=timestamp, Event=eventType,
                        ActiveDuration=duration, Details=details, Simulated=true });
                    csv.AppendLine(string.Join(",",new[]{router,timestamp,eventType,duration,details}.Select(Csv)));
                }
                string extension=Path.GetExtension(dialog.FileName).ToLowerInvariant();
                string contents=extension switch
                {
                    ".json" => JsonSerializer.Serialize(new {
                        Format="CertExam Studio network event summaries (simulated state and labeled physical operations; not packet capture)",
                        ExportedAt=DateTimeOffset.Now,
                        Note="Simulation events, not physical network packets or a PCAP",
                        Events=records
                    },new JsonSerializerOptions{WriteIndented=true}),
                    ".txt" => raw,
                    _ => csv.ToString()
                };
                File.WriteAllText(dialog.FileName,contents,new UTF8Encoding(false));
                MessageBox.Show(this,"Capture exported successfully.\\n"+dialog.FileName,
                    "Routing Analyzer",MessageBoxButton.OK,MessageBoxImage.Information);
            }
            catch(Exception error)
            {
                MessageBox.Show(this,"Unable to export capture: "+error.Message,
                    "Network Protocol Analyzer",MessageBoxButton.OK,MessageBoxImage.Error);
            }
        }

        private (long First, long Last, int Count)? _displayedSpan;
        private string? _routingStamp, _spanStamp;
        private void Refresh(bool renderDisplay = true)
        {
            // A passive view: opening, filtering and pausing never execute protocols.
            if (!renderDisplay) return;
            if(_spanMode)
            {
                if(_spanGrid!=null)
                {
                    string spanStamp=JsonSerializer.Serialize(new {Version=SimulatedSpanJournal.Version(_topology),_spanDevice,_spanPort,_spanDirection,Query=_spanSearch?.Text,Host=_spanHostname.Text,_newestFirst});
                    if(_spanStamp==spanStamp)return;
                    _spanStamp=spanStamp;
                    var prior=(_spanGrid.SelectedItem as SpanRow)?.ObservationId;
                    var frames=OrderedSpan();
                    var stamp = (frames.FirstOrDefault()?.ObservationId ?? 0, frames.LastOrDefault()?.ObservationId ?? 0, frames.Count);
                    if (_displayedSpan == stamp) return;
                    _displayedSpan = stamp;
                    var rows=frames.Select(f=>new SpanRow {
                        ObservationId=f.ObservationId,
                        ProbeId=f.ProbeId,
                        Time=f.Time.ToString("HH:mm:ss.fff"),
                        Source=f.SourceIp,
                        Destination=f.DestinationIp,
                        ObservedLink=f.SourceDevice+"/"+f.SourcePort+" → "+f.DestinationDevice+"/"+f.DestinationPort,
                        Protocol=f.Protocol,
                        Info=f.Description,
                        Details="Simulation record — no Ethernet bytes were captured.\n"+
                            "Observation #: "+f.ObservationId+"\nProbe #: "+(f.ProbeId>0?f.ProbeId.ToString():"not assigned")+"\n"+
                            "Time: "+f.Time.ToString("HH:mm:ss.fff")+"\n"+
                            "Observed link: "+f.SourceDevice+"/"+f.SourcePort+" -> "+f.DestinationDevice+"/"+f.DestinationPort+"\n"+
                            "Protocol label: "+f.Protocol+"\nSource IP: "+f.SourceIp+
                            "\nDestination IP: "+f.DestinationIp+"\nDescription: "+f.Description
                    }).ToList();
                    _spanGrid.ItemsSource=rows;
                    if(prior!=null)_spanGrid.SelectedItem=rows.FirstOrDefault(x=>x.ObservationId==prior);
                }
                return;
            }
            var scroll = _output.VerticalOffset;
            string? filter = _eventFilter.SelectedItem as string;
            string routingStamp=JsonSerializer.Serialize(new {Journal=ProtocolEventJournal.Version(_topology),Eigrp=TopologyEigrpRouting.PacketEventVersion(_topology),Interval=TopologyEigrpRouting.GetTransportInterval(_topology),filter,_redistDirection,_protocolStateFilter,Query=_search.Text,Host=_hostname.Text,_newestFirst,Names=_topology.Devices.Select(d=>d.DisplayHostname)});
            if(_routingStamp==routingStamp)return;
            _routingStamp=routingStamp;
            string display = TopologyAnalyzerEvents.Display(_topology,filter??"All",
                _redistDirection,_protocolStateFilter,_search.Text.Trim(),_newestFirst,_hostname.Text.Trim());
            if (!string.Equals(_output.Text, display, StringComparison.Ordinal))
            {
                _output.Text=display;
                _output.ScrollToVerticalOffset(scroll);
            }
        }
    }
}




