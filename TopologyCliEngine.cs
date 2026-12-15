// CERTEXAM_R85A1_EIGRP_GRAMMAR_FIX
// CERTEXAM_R82_EBGP_FOUNDATION
// CERTEXAM_R76D_DYNAMIC_HOSTNAME_IDENTITY
// CERTEXAM_R76C_ERASE_STARTUP_HOSTNAME
// CERTEXAM_R76A_MISSING_INTERFACE_STATE
// CERTEXAM_R69_DEFAULT_TERMINAL_LINES
// CERTEXAM_R68_TERMINAL_LOGGING_SYNC
// CERTEXAM_R66_LINE_CONFIG
// CERTEXAM_R65_CONFIG_ROUTER_INTERFACE
//CERTEXAM_R63_DUAL_EVENTS
// CERTEXAM_R59_EIGRP_DUAL_TOPOLOGY
// CERTEXAM_R58_EIGRP_ROUTES
// CERTEXAM_R57_EIGRP_METRIC
// CERTEXAM_R56B_EIGRP_SYSLOG_APP_EXIT
// CERTEXAM_R56_EIGRP_FOUNDATION
// CERTEXAM_R52_OFFLINE_OSPF_TICK
// CERTEXAM_R51_DEVICE_OSPF_LIFECYCLE
// CERTEXAM_R50_CONSOLE_OSPF_TABLE
// CERTEXAM_R49_OSPF_NEIGHBOR_STATES
// CERTEXAM_R48_OSPF_HELLO_DEAD
// CERTEXAM_R46_NO_IP_ADDRESS
// CERTEXAM_R44_OSPF_COST_SPF
// CERTEXAM_R41_CABLE_SYSLOG
// CERTEXAM_R40_IPMAP_LINK_SYSLOG
// CERTEXAM_R38_OSPF_ROUTER_ID_ADJ_LOG
// CERTEXAM_R37_OSPF_INTERFACE_COMMAND
// CERTEXAM_R34_OSPF_FOUNDATION
// CERTEXAM_R33_MODE_RIP_PRECEDENCE
// PHASE3C_R32_EXIT_INTERFACE_STATIC
// PHASE3C_R31_RIP_IPMAP
// PHASE3B_R25_TRACEROUTE
// PHASE3B_R24_BOOT_AND_ROUTE_MODE
// PHASE3B_R23_IOS_COMPAT
// PHASE3B_R22_RELOAD_20261022
// PHASE3B_R21_ERASE_STARTUP_20261022
// PHASE3B_R18_STATIC_ROUTES
// PHASE3A_R17_IPV4_CANONICAL
// PHASE3A_R16_DUPLICATE_IPV4_20261022
// PHASE3A_R13_PORT_DEFAULTS_20261022
// PHASE3A_R12_LOOPBACK_INTERFACE_STATUS
// PHASE3A_R11_PING_20261022
// PHASE3A_R10_ABBREVIATED_SVI_20261022
// PHASE3A_R9_SYSLOG_SVI_20261022
// PHASE3A_R8_SWITCH_SVI_20261022
using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;

namespace CertExamStudio_V2._0
{
    // A deliberately limited Cisco-style educational command set; not Cisco IOS.
    public sealed class TopologyCliInterface
    {
        public bool MplsIp { get; set; }
        public bool Dot1xAuto { get; set; }
        public int VoiceVlan { get; set; }
        public bool PoeDisabled { get; set; }
        public int? SerialClockRate { get; set; }
        public bool GreMultipoint { get; set; }
        public uint NhrpNetworkId { get; set; }
        public string NhrpServer { get; set; } = "";
        public Dictionary<string, string> NhrpMap { get; set; } = new();
        public string GreSource { get; set; } = "";
        public string GreDestination { get; set; } = "";
        public string GreTransportVrf { get; set; } = "";
        public bool GreModeExplicit { get; set; }
        public bool GreIpv6 { get; set; }
        public bool IpInIp { get; set; }
        public NativeTunnelMode NativeTunnel { get; set; }
        public string IpsecMode { get; set; } = "";
        public string IpsecProfile { get; set; } = "";
        public string Ipv6Address { get; set; } = "";
        public string Ipv6HostGateway { get; set; } = "";
        public bool Ipv6Autoconfig { get; set; }
        public bool Nat64Enabled { get; set; }
        public string Ipv6PolicyRouteMap { get; set; } = "";
        public string Ipv6InboundAcl { get; set; } = "";
        public string Ipv6OutboundAcl { get; set; } = "";
        public bool Ipv6SuppressRa { get; set; }
        public bool CdpEnabled { get; set; } = true;
        public bool LldpTransmit { get; set; } = true;
        public bool LldpReceive { get; set; } = true;
        public bool LldpMedEndpoint { get; set; }
        public Dictionary<string, TopologyLldpMedPolicy> LldpMedPolicies { get; set; } = new();
        public bool Ipv6OtherConfig { get; set; }
        public bool Ipv6ManagedConfig { get; set; }
        public string Ipv6DhcpRangeStart { get; set; } = "";
        public string Ipv6DhcpRangeEnd { get; set; } = "";
        public string Ipv6DhcpDnsServer { get; set; } = "";
        public string Ipv6DhcpDomain { get; set; } = "";
        public int? Ipv4Mtu { get; set; }
        public Dictionary<string, RipngDefaultAdvertisement> RipngDefaults { get; set; } = new();
        public string RipngProcess { get; set; } = "";
        public string NxosEigrpIpv6Instance { get; set; } = "";
        public string Ipv6LinkLocalAddress { get; set; } = "";
        public bool Ipv6LinkLocalEnabled { get; set; }
        public bool IsisIpv6Enabled { get; set; }
        public string Ospfv3Process { get; set; } = "";
        public uint Ospfv3Area { get; set; }
        public bool Ospfv3PointToPoint { get; set; }
        public int? Ospfv3HelloInterval { get; set; }
        public int? Ospfv3DeadInterval { get; set; }
        public int? Ospfv3RetransmitInterval { get; set; }
        public int? Ospfv3Priority { get; set; }
        public bool Ospfv3Passive { get; set; }
        public int? Ospfv3Cost { get; set; }

        public bool DhcpEnabled { get; set; }
        public List<string> HelperAddresses { get; set; } = new();
        public string Address { get; set; } = "unassigned";
        public string Mask { get; set; } = "";
        public bool AdminUp { get; set; }
        public bool ExplicitAutoSpeed { get; set; }
        public bool ExplicitAutoDuplex { get; set; }
        public bool LogSpanningTreeStatus { get; set; }
        public string SpanningTreePortFast { get; set; } = "";
        public bool? SpanningTreeBpduGuard { get; set; }
        public bool SpanningTreeRootGuard { get; set; }
        [System.Text.Json.Serialization.JsonIgnore]
        public bool SpanningTreeBpduGuardTripped { get; set; }
        public bool ExplicitDot1qTrunkEncapsulation { get; set; }
        public bool SwitchportNonegotiate { get; set; }
        public int AccessVlan { get; set; } = 1;
        public int ChannelGroup { get; set; }
        public string ChannelMode { get; set; } = "";
        public bool ChannelSwitchportConfigured { get; set; }
        public bool Trunk { get; set; }
        public bool RoutedPort { get; set; }
        public int TrunkNativeVlan { get; set; } = 1;
        public List<int>? TrunkAllowedVlans { get; set; }
        public int? Dot1qVlan { get; set; }
        public bool Dot1qNative { get; set; }
        public string Description { get; set; } = "";
        // Interface-level OSPF settings are part of running/startup interface state.
        public int? OspfProcess { get; set; }
        public int? OspfArea { get; set; }
        public int? OspfCost { get; set; }
        public bool PimSparseMode { get; set; }
        public int IgmpVersion { get; set; } = 2;
        public List<TopologyMulticastJoin> MulticastJoins { get; set; } = new();
        public int BfdInterval { get; set; }
        public int BfdMinReceive { get; set; }
        public int BfdMultiplier { get; set; }
        public bool OspfBfd { get; set; }
        public bool OspfBfdDisabled { get; set; }
        public bool BfdEchoDisabled { get; set; }
        public int EigrpBfdAs { get; set; }
        // Classic EIGRP interface parameters; 1 Gbps and 10 tens-of-us defaults.
        public int? EigrpBandwidthKbps { get; set; }
        public int? EigrpDelayTensUsec { get; set; }
        // Defaults on simulated broadcast Ethernet: hello 10s / dead 40s.
        public int? OspfHelloInterval { get; set; }
        public int? OspfDeadInterval { get; set; }
        public bool IsisEnabled { get; set; }
        public string Vrf {get;set;} = "";
        public string IpPolicyRouteMap { get; set; } = "";
        public string IsisProcessTag { get; set; } = "";
        public string IsisCircuitType { get; set; } = "";
        public int? IsisMetric { get; set; }
        public int? IsisMetricL1 {get;set;}
        public int? IsisMetricL2 {get;set;}
        public int? IsisHelloInterval {get;set;}
        public int? IsisHelloMultiplier {get;set;}
        public bool IsisPassive {get;set;}
        public bool IsisPointToPoint { get; set; }
        public int? IsisPriorityL1 { get; set; }
        public int? IsisPriorityL2 { get; set; }
    }
    public sealed class TopologyOspfNetwork
    {
        public string Network { get; set; } = "";
        public string Wildcard { get; set; } = "";
        public int Area { get; set; }
    }
    // Runtime belongs to the simulated DEVICE, not an attached terminal session.
    // Deliberately not persisted to the topology file or startup configuration.
    public sealed class TopologyOspfRuntime
    {
        public readonly HashSet<string> NeighborsSeen = new(StringComparer.OrdinalIgnoreCase);
        public readonly Dictionary<string,DateTime> FormationStarted = new(StringComparer.OrdinalIgnoreCase);
        public readonly Dictionary<string,int> FormationStage = new(StringComparer.OrdinalIgnoreCase);
        internal readonly Dictionary<string,(string RouterId,string Local)> NeighborDetails = new(StringComparer.OrdinalIgnoreCase);
        public bool Initialized;
        public bool FormAfterReload;
    }
    public sealed class TopologyLineSettings
    {
        public bool LoggingSynchronous { get; set; }
        public string PasswordSecret { get; set; } = "";
        public bool LoginLocal { get; set; }
        public string AaaLogin { get; set; } = "";
        public bool LoginRequired { get; set; }
        public string TransportInput { get; set; } = "all";
        public int ExecTimeoutMinutes { get; set; } = 10;
        public int ExecTimeoutSeconds { get; set; }
    }
    public sealed class TopologyPrefixListEntry
    {
        public string Name { get; set; } = "";
        public int Sequence { get; set; }
        public bool Permit { get; set; }
        public string Network { get; set; } = "";
        public int Length { get; set; }
        public int? Ge { get; set; }
        public int? Le { get; set; }
    }
    public sealed record TopologyTrackedPolicyNextHop(string Address, int Track);

    public sealed class TopologyRouteMapEntry
    {
        public string Name { get; set; } = "";
        public int Sequence { get; set; }
        public bool Permit { get; set; }
        public string MatchPrefixList { get; set; } = "";
        public string MatchIpv6PacketAcl { get; set; } = "";
        public string PolicyIpv6NextHop { get; set; } = "";
        public string MatchPacketAcl { get; set; } = "";
        public string PolicyNextHop { get; set; } = "";
        public string PolicyDefaultNextHop { get; set; } = "";
        public string PolicyRecursiveNextHop { get; set; } = "";
        public List<string> PolicyInterfaces { get; set; } = new();
        public List<string> PolicyDefaultInterfaces { get; set; } = new();
        public int PolicyNextHopTrack { get; set; }
        public SortedDictionary<int, TopologyTrackedPolicyNextHop> TrackedPolicyNextHops { get; set; } = new();

        internal IEnumerable<KeyValuePair<int, TopologyTrackedPolicyNextHop>> OrderedTrackedNextHops()
        {
            if (TrackedPolicyNextHops.Count == 0 && PolicyNextHopTrack > 0 && PolicyNextHop.Length > 0)
                yield return new(1, new(PolicyNextHop, PolicyNextHopTrack));
            foreach (var entry in TrackedPolicyNextHops)
                yield return entry;
        }
        public string MatchIpv6PrefixList { get; set; } = "";
        public List<uint> MatchTags { get; set; } = new();
        public uint? SetTag { get; set; }
        public int? SetMetric { get; set; }
        public List<int>? SetEigrpMetric {get;set;}
        public int? SetMetricType { get; set; }
        public int? SetLocalPreference {get;set;}
        public int? SetWeight {get;set;}
        public List<int> PrependAs {get;set;}=new();
        public List<string>? SetCommunities {get;set;}
        public bool CommunityAdditive {get;set;}
        public string MatchCommunityList {get;set;}="";
        public bool CommunityExact {get;set;}
    }
    public sealed class TopologyCliState : System.Text.Json.Serialization.IJsonOnDeserialized
    {
        // Simulated hardware clock, stored with the device rather than in startup-config.
        [System.Text.Json.Serialization.JsonIgnore(Condition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull)]
        [System.Text.Json.Serialization.JsonPropertyName("ManualClockOffset")]
        public TimeSpan? RetainedClockOffset { get; set; }
        public TopologyHostFileSystem HostFileSystem { get; set; } = new();
        public Dictionary<string, List<string>> Hosts { get; set; } = new(StringComparer.OrdinalIgnoreCase);
        public Dictionary<string, List<string>> StartupHosts { get; set; } = new(StringComparer.OrdinalIgnoreCase);
        public TopologyDhcpSettings Dhcp { get; set; } = new();
        public TopologyDhcpSettings StartupDhcp { get; set; } = new();
        // Operational leases survive an exam save/reopen, but are not startup configuration.
        public List<TopologyDhcpBinding> DhcpBindings { get; set; } = new();
        public Dictionary<string, TopologyDhcpClientLease> HostDhcpLeases { get; set; } = new(StringComparer.OrdinalIgnoreCase);
        [System.Text.Json.Serialization.JsonIgnore]
        public TopologyDhcpStatistics DhcpStatistics { get; set; } = new();
        public TopologyManagementSettings Management { get; set; } = new();
        public TopologyManagementSettings StartupManagement { get; set; } = new();
        public TopologyWirelessSettings Wireless { get; set; } = new();
    public string WirelessControllerAddress { get; set; } = "";
    public TopologyWirelessControllerSettings WirelessController { get; set; } = new();
        public TopologyWebSettings WebServer { get; set; } = new();
        public TopologyMailSettings MailServer { get; set; } = new();
        public TopologyMailClientSettings MailClient { get; set; } = new();
        public TopologyDnsSettings DnsServer { get; set; } = new();
        public TopologyAaaServerSettings AaaServer { get; set; } = new();
        public TopologySyslogSettings Syslog { get; set; } = new();
        public TopologySyslogSettings StartupSyslog { get; set; } = new();
        public string HostDnsServer { get; set; } = "";
        public string StartupHostDnsServer { get; set; } = "";
        public Dictionary<string,TopologyLineSettings> Lines { get; set; } = new(StringComparer.OrdinalIgnoreCase);
        public Dictionary<string,TopologyLineSettings> StartupLines { get; set; } = new(StringComparer.OrdinalIgnoreCase);
        public TopologyCloudSettings Cloud { get; set; } = new();
        public TopologyAsaSettings Asa { get; set; } = new();
        public TopologyAsaSettings StartupAsa { get; set; } = new();
        // Running routing configuration must survive topology save/reopen.
        // Runtime caches (for example NAT State) are excluded separately.
        private TopologyRoutingFeatures _routingFeatures = new();
        private bool _routingFeaturesLoaded;
        public TopologyRoutingFeatures RoutingFeatures
        {
            get => _routingFeatures;
            set { _routingFeatures = value ?? new(); _routingFeaturesLoaded = true; }
        }
        void System.Text.Json.Serialization.IJsonOnDeserialized.OnDeserialized()
        {
            // Older files omitted running features. Recover their saved NVRAM settings.
            // An explicitly saved empty running configuration must stay empty.
            if (!_routingFeaturesLoaded) _routingFeatures = (StartupRoutingFeatures ?? new()).Clone();
        }
        public TopologyRoutingFeatures StartupRoutingFeatures { get; set; } = new();
        public TopologyOspfRuntime OspfRuntime { get; set; } = new();
        public string OspfRouterId { get; set; } = "";
        public string StartupOspfRouterId { get; set; } = "";
        public bool OspfLogAdjacency { get; set; } = true;
        public bool StartupOspfLogAdjacency { get; set; } = true;
        public bool OspfLogDetail { get; set; }
        public bool StartupOspfLogDetail { get; set; }
        public int OspfReferenceBandwidthMbps { get; set; } = 100;
        public int StartupOspfReferenceBandwidthMbps { get; set; } = 100;
        public bool OspfEnabled { get; set; }
        public bool StartupOspfEnabled { get; set; }
        public int OspfProcessId { get; set; } = 1;
        public int StartupOspfProcessId { get; set; } = 1;
        public List<TopologyOspfNetwork> OspfNetworks { get; set; } = new();
        public List<TopologyOspfNetwork> StartupOspfNetworks { get; set; } = new();
        [System.Text.Json.Serialization.JsonIgnore]
        public bool IsBooting { get; set; }
        // R56: classic EIGRP process and explicit participating networks.
        // Runtime neighbor snapshot is shared by all console sessions for this device.
        [System.Text.Json.Serialization.JsonIgnore]
        public HashSet<string> EigrpNeighborsSeen { get; set; } = new(StringComparer.OrdinalIgnoreCase);
        [System.Text.Json.Serialization.JsonIgnore]
        public bool EigrpSnapshotInitialized { get; set; }
        public bool EigrpEnabled { get; set; }
        public bool StartupEigrpEnabled { get; set; }
        public int EigrpAs { get; set; } = 100;
        public int StartupEigrpAs { get; set; } = 100;
        // CERTEXAM_R84F_BGP_TO_EIGRP_EXTERNAL
        public bool EigrpRedistributeBgp { get; set; }
        public bool StartupEigrpRedistributeBgp { get; set; }
        public int EigrpRedistributeBgpAs { get; set; }
        public int StartupEigrpRedistributeBgpAs { get; set; }
        public int EigrpBgpBandwidth { get; set; } = 100000;
        public int EigrpBgpDelay { get; set; } = 100;
        public int EigrpBgpReliability { get; set; } = 255;
        public int EigrpBgpLoad { get; set; } = 1;
        public int EigrpBgpMtu { get; set; } = 1500;
        public int StartupEigrpBgpReliability { get; set; } = 255;
        public int StartupEigrpBgpLoad { get; set; } = 1;
        public int StartupEigrpBgpMtu { get; set; } = 1500;
        public int StartupEigrpBgpBandwidth { get; set; } = 100000;
        public int StartupEigrpBgpDelay { get; set; } = 100;
        public List<string> EigrpNetworks { get; set; } = new();
        public List<string> StartupEigrpNetworks { get; set; } = new();
        public List<string> EigrpPassiveInterfaces { get; set; } = new();
        public List<string> StartupEigrpPassiveInterfaces { get; set; } = new();
        // Phase 8.1: named IP prefix lists are persisted separately from routing policy.
        public List<TopologyRouteMapEntry> RouteMaps { get; set; } = new();
        public string LocalPolicyRouteMap { get; set; } = "";
        public string StartupLocalPolicyRouteMap { get; set; } = "";
        public List<TopologyRouteMapEntry> StartupRouteMaps { get; set; } = new();
        public List<TopologyPrefixListEntry> PrefixLists { get; set; } = new();
        public List<TopologyPrefixListEntry> StartupPrefixLists { get; set; } = new();
        public bool OspfRedistributeBgp { get; set; }
        public bool StartupOspfRedistributeBgp { get; set; }
        public int OspfRedistributeBgpAs { get; set; }
        public int StartupOspfRedistributeBgpAs { get; set; }
        public string OspfBgpRouteMap { get; set; } = "";
        public string StartupOspfBgpRouteMap { get; set; } = "";
        public int OspfExternalMetric { get; set; } = 20;
        public int StartupOspfExternalMetric { get; set; } = 20;
        public int OspfExternalType { get; set; } = 2;
        public int StartupOspfExternalType { get; set; } = 2;
        public List<string> OspfPassiveInterfaces { get; set; } = new();
        public List<string> StartupOspfPassiveInterfaces { get; set; } = new();
        // CERTEXAM_R84_REDISTRIBUTE_BGP_CONNECTED_STATIC: opt-in prefix origins.
        public bool BgpRedistributeConnected { get; set; }
        public bool StartupBgpRedistributeConnected { get; set; }
        // CERTEXAM_R84C_EIGRP_TO_BGP: configured EIGRP AS imported into BGP.
        public TopologyOspfExportPolicy BgpOspfPolicy { get; set; } = new();
        public TopologyOspfExportPolicy StartupBgpOspfPolicy { get; set; } = new();
        public int BgpRedistributeOspfProcess { get; set; }
        public int StartupBgpRedistributeOspfProcess { get; set; }
        public int BgpRedistributeEigrpAs { get; set; }
        public int StartupBgpRedistributeEigrpAs { get; set; }
        public bool BgpRedistributeStatic { get; set; }
        public bool StartupBgpRedistributeStatic { get; set; }
        public bool BgpEnabled { get; set; }
        public bool StartupBgpEnabled { get; set; }
        public string BgpRouterId { get; set; } = "";
        public string StartupBgpRouterId { get; set; } = "";
        public int BgpAs { get; set; }
        public int StartupBgpAs { get; set; }
        public Dictionary<string,int> BgpPeers { get; set; } = new(StringComparer.OrdinalIgnoreCase);
        public Dictionary<string,int> StartupBgpPeers { get; set; } = new(StringComparer.OrdinalIgnoreCase);
        public List<string> BgpNetworks { get; set; } = new();
        public List<string> StartupBgpNetworks { get; set; } = new();
        public bool BgpLogNeighborChanges { get; set; }
        public bool StartupBgpLogNeighborChanges { get; set; }
        public bool RipEnabled { get; set; }
        public bool StartupRipEnabled { get; set; }
        public int RipVersion { get; set; } = 2;
        public int StartupRipVersion { get; set; } = 2;
        public bool RipAutoSummary { get; set; } = false;
        public bool StartupRipAutoSummary { get; set; } = false;
        public List<string> RipNetworks { get; set; } = new();
        public List<string> StartupRipNetworks { get; set; } = new();
        public List<TopologyStaticRoute> StaticRoutes { get; set; } = new();
        public List<TopologyStaticRoute> StartupStaticRoutes { get; set; } = new();
        public string Hostname { get; set; } = "";
        public bool Dot1xEnabled { get; set; }
        public bool StartupDot1xEnabled { get; set; }
        public TopologyVoiceSettings Voice { get; set; } = new();
        public string StartupHostname { get; set; } = "";
        public string BannerMotd { get; set; } = "";
        public string StartupBannerMotd { get; set; } = "";
        public Dictionary<string, TopologyCliInterface> Running { get; set; } = new(StringComparer.OrdinalIgnoreCase);
        public Dictionary<string, TopologyCliInterface> Startup { get; set; } = new(StringComparer.OrdinalIgnoreCase);
        public Dictionary<int, string> Vlans { get; set; } = new();
        public bool SpanningTreeRapid { get; set; }
        public bool StartupSpanningTreeRapid { get; set; }
        public bool SpanningTreeDisabled { get; set; }
        public bool StartupSpanningTreeDisabled { get; set; }
        public int? SpanningTreePriority { get; set; }
        public int? StartupSpanningTreePriority { get; set; }
        public Dictionary<int,int> SpanningTreeVlanPriorities { get; set; } = new();
        public Dictionary<int,int> StartupSpanningTreeVlanPriorities { get; set; } = new();
        public HashSet<int> SpanningTreeDisabledVlans { get; set; } = new();
        public HashSet<int> StartupSpanningTreeDisabledVlans { get; set; } = new();
        public bool SpanningTreePortFastDefault { get; set; }
        public bool StartupSpanningTreePortFastDefault { get; set; }
        public bool SpanningTreeBpduGuardDefault { get; set; }
        public bool StartupSpanningTreeBpduGuardDefault { get; set; }
        public Dictionary<int, string> StartupVlans { get; set; } = new();
        // Null denotes a topology saved before flash storage was modeled.
        [System.Text.Json.Serialization.JsonIgnore(Condition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull)]
        public Dictionary<int, string>? FlashVlans { get; set; }
        public string DefaultGateway { get; set; } = "";
        public string StartupDefaultGateway { get; set; } = "";
        public bool DomainLookupEnabled { get; set; } = true;
        public bool StartupDomainLookupEnabled { get; set; } = true;
        public bool IpRouting { get; set; }
        public bool StartupIpRouting { get; set; }
        public bool Ipv6UnicastRouting { get; set; }
        public bool StartupIpv6UnicastRouting { get; set; }
    }
    public sealed partial class TopologyCliEngine
    {
        private readonly TopologyDevice _device;
        private DateTime _lastBootUtc = DateTime.UtcNow;
        private readonly NetworkTopologyData? _topology;
        public event Action? ConfigurationChanged;
        private readonly TopologyCliState _state;
        private int _mode; // 0 user EXEC, 1 privileged EXEC, 2 global config, 3 interface config
        private string _iface = "";
        private int _vlan;
        public bool AwaitingEraseConfirmation { get; private set; }
        private bool _awaitingVlanDatabaseDelete;
        public bool AwaitingReloadConfirmation { get; private set; }
        public bool BootInProgress { get; private set; }
        public bool AwaitingBootReturn { get; private set; }
        public bool LastReloadHadStartup { get; private set; } = true;
        public string MotdBanner => _state.BannerMotd;
        public bool AwaitingMotdBanner { get; private set; }
        private char _motdDelimiter;
        private readonly StringBuilder _motdBuffer=new();
        public void FinishBoot()
        {
            if (!BootInProgress || !_device.PoweredOn) return;
            if (_topology != null)
            {
                TopologyGre.Reset(_topology, _device);
                TopologyIpsec.Reset(_topology, _device);
            }
            SimulatedReload();
            BootInProgress = false;
            AwaitingBootReturn = true;
        }
        public void AcknowledgeBootReturn() { AwaitingBootReturn = false; }
        public bool AwaitingConfirmation => AwaitingEraseConfirmation || AwaitingReloadConfirmation || _awaitingVlanDatabaseDelete;
        private bool _terminalMonitor = true; // R50 physical console monitoring enabled by default
        private readonly List<string> _pendingSyslog = new();
        private readonly List<string> _systemSyslogHistory = new();
        private void RecordSystemMessage(string body)
        {
            string message="*"+TopologyTimeSync.SyslogTimestamp(_topology, _device)+": "+body;
            _systemSyslogHistory.Add(message);
            if(_systemSyslogHistory.Count>200)_systemSyslogHistory.RemoveAt(0);
            _pendingSyslog.Add(message);
            if(_topology!=null)TopologySyslog.Emit(_topology,_device,message);
        }
        // CERTEXAM_R84E_CONFIG_I: per-console config-session tracking.
        private bool _r84eConfigDirty;
        private readonly List<string> _r84eConfigHistory = new();
        private void R84eLogConfigEnd()
        {
            if(!_r84eConfigDirty)return;
            _r84eConfigDirty=false;
            string stamp=TopologyTimeSync.SyslogTimestamp(_topology, _device);
            string msg=$"*{stamp}: %SYS-5-CONFIG_I: Configured from console by console";
            _r84eConfigHistory.Add(msg);
            if(_r84eConfigHistory.Count>200)_r84eConfigHistory.RemoveAt(0);
            _pendingSyslog.Add(msg);
            if(_topology!=null)TopologySyslog.Emit(_topology,_device,msg);
        }
        private readonly Dictionary<string,bool> _lastOperational = new(StringComparer.OrdinalIgnoreCase);
        private bool _linkSnapshotInitialized;
        private bool IsOperationalPort(string port, TopologyCliInterface cfg) =>
            cfg.AdminUp && (_topology==null || port.StartsWith("Loopback",StringComparison.OrdinalIgnoreCase) ||
                 TopologyLinkRuntime.IsOperational(_topology,_device,port));
        private void ObserveLinkStates()
        {
            if (_topology==null || _state.Running==null)return;
            var snapshot = _state.Running.ToDictionary(x=>x.Key,x=>IsOperationalPort(x.Key,x.Value),StringComparer.OrdinalIgnoreCase);
            if (!_linkSnapshotInitialized)
            {
                foreach(var item in snapshot)_lastOperational[item.Key]=item.Value;
                _linkSnapshotInitialized=true;
                return;
            }
            string stamp=TopologyTimeSync.SyslogTimestamp(_topology, _device);
            foreach(var kv in snapshot)
            {
                if(_lastOperational.TryGetValue(kv.Key,out bool previous) && previous!=kv.Value)
                {
                    _pendingSyslog.Add($"*{stamp}: %LINK-3-UPDOWN: Interface {kv.Key}, changed state to {(kv.Value?"up":"down")}");
                    _pendingSyslog.Add($"*{stamp}: %LINEPROTO-5-UPDOWN: Line protocol on Interface {kv.Key}, changed state to {(kv.Value?"up":"down")}");
                }
                _lastOperational[kv.Key]=kv.Value;
            }
        }
        // R51: all console sessions for a router observe the same device runtime.
        private HashSet<string> _ospfNeighborsSeen => _state.OspfRuntime.NeighborsSeen;
        private Dictionary<string,DateTime> _ospfFormationStarted => _state.OspfRuntime.FormationStarted;
        private Dictionary<string,int> _ospfFormationStage => _state.OspfRuntime.FormationStage;
        private static readonly string[] OspfStages = { "INIT", "2-WAY", "EXSTART", "EXCHANGE", "LOADING", "FULL" };
        internal Action<string, string, string, string, string>? OspfAdjacencyObserver { get; set; }
        private void OspfLog(string neighbor,string local,string from,string to,string detail)
        {
            if (OspfAdjacencyObserver is { } observe)
            {
                observe(neighbor, local, from, to, detail);
                return;
            }
            string peer=_topology?.Devices.FirstOrDefault(d=>TopologyOspfRouting.RouterId(d)==neighbor)?.DisplayHostname??neighbor;
            ProtocolEventJournal.Record(_topology,_device,"OSPF",
                $"adjacency {neighbor} peer {peer} on {local} {from} -> {to}; {detail}");
            if(!_state.OspfLogAdjacency)return;
            if(!_state.OspfLogDetail && to!="FULL" && from!="FULL")return;
            var stamp=TopologyTimeSync.SyslogTimestamp(_topology, _device);
            _pendingSyslog.Add($"*{stamp}: %OSPF-5-ADJCHG: Process {_state.OspfProcessId}, Nbr {neighbor} on {local} from {from} to {to}, {detail} (simulated)");
        }
        private void RemoveGlobalOspf(int process)
        {
            _state.OspfEnabled = false;
            _state.RoutingFeatures.OspfBfdAllInterfaces = false;
            foreach (var binding in _state.Running.Values.Where(port => port.OspfProcess == process))
            {
                binding.OspfProcess = null;
                binding.OspfArea = null;
            }
            ObserveOspfAdjacencies();
            _state.OspfRuntime = new() { FormAfterReload = true };
            _state.OspfProcessId = 1;
            _state.OspfRouterId = "";
            _state.OspfLogAdjacency = true;
            _state.OspfLogDetail = false;
            _state.OspfReferenceBandwidthMbps = 100;
            _state.OspfNetworks.Clear();
            _state.OspfPassiveInterfaces.Clear();
            _state.OspfRedistributeBgp = false;
            _state.OspfRedistributeBgpAs = 0;
            _state.OspfBgpRouteMap = "";
            _state.OspfExternalMetric = 20;
            _state.OspfExternalType = 2;

            var features = _state.RoutingFeatures;
            features.OspfAreaTypes.Clear();
            features.OspfNssaDefaults.Clear();
            features.OspfRanges.Clear();
            features.OspfDefaultOriginate = false;
            features.OspfDefaultAlways = false;
            features.OspfMaximumPaths = 4;
            features.OspfRipImport = null;
            features.OspfIsisImport = null;
            features.OspfEigrpImport = new();
            features.Authentication.OspfAreas.Clear();
            var extensions = features.OspfExtensions;
            extensions.VirtualLinks.Clear();
            extensions.NbmaNeighbors.Clear();
            extensions.NssaAlways.Clear();
            extensions.NssaSuppressFa.Clear();
            extensions.Mospf = false;

            if (_topology != null)
            {
                TopologyOspfBroadcast.Reset(_device, _topology);
                TopologyOspfDatabase.Reset(_topology, _device);
                TopologyOspfVirtualTimers.Reset(_topology, _device);
            }
        }

        internal void ObserveOspfAdjacencies()
        {
            if (_topology == null)return;
            TopologyOspfNbma.Poll(_device,_topology);
            var neighbors=TopologyOspfRouting.Adjacencies(_device,_topology);
            var current=neighbors.Keys.ToHashSet(StringComparer.OrdinalIgnoreCase);
            var details=_state.OspfRuntime.NeighborDetails;
            var now=DateTime.UtcNow;
            // A new terminal attaches to an already-running router. Observe the
            // established adjacencies; DO NOT replay router boot/OSPF formation.
            if(!_state.OspfRuntime.Initialized)
            {
                _state.OspfRuntime.Initialized=true;
                if(!_state.OspfRuntime.FormAfterReload)
                {
                    foreach(var id in current)
                    {
                        _ospfNeighborsSeen.Add(id);
                        _ospfFormationStage[id]=TopologyOspfRouting.TargetStage(_device,_topology,id);
                        _ospfFormationStarted[id]=now.AddSeconds(-(OspfStages.Length-1));
                        details[id]=neighbors[id];
                        OspfLog(neighbors[id].RouterId,neighbors[id].Local,"DOWN",OspfStages[_ospfFormationStage[id]],"Existing neighbor observed");
                    }
                    return;
                }
                _state.OspfRuntime.FormAfterReload=false;
            }
            // Link loss and interface/timer mismatch invalidate neighbors immediately.
            foreach(var id in _ospfNeighborsSeen.Except(current).ToArray())
            {
                string previous=_ospfFormationStage.TryGetValue(id,out int stage) ? OspfStages[stage] : "FULL";
                if(details.TryGetValue(id,out var old))
                    OspfLog(old.RouterId,old.Local,previous,"DOWN","Neighbor Down");
                _ospfFormationStarted.Remove(id);_ospfFormationStage.Remove(id);
                details.Remove(id);
            }
            foreach(var id in current.Except(_ospfNeighborsSeen).ToArray())
            {
                _ospfFormationStarted[id]=now;
                _ospfFormationStage[id]=0;
                details[id]=neighbors[id];
                OspfLog(neighbors[id].RouterId,neighbors[id].Local,"DOWN","INIT","Hello received");
            }
            foreach(var id in current)
            {
                if(!_ospfFormationStarted.TryGetValue(id,out var since))continue;
                // One state per second; deterministic educational progression.
                int target=Math.Min(TopologyOspfRouting.TargetStage(_device,_topology,id),(int)Math.Floor((now-since).TotalSeconds));
                int previous=_ospfFormationStage[id];
                if(previous>target)previous=target;
                while(previous<target)
                {
                    OspfLog(neighbors[id].RouterId,neighbors[id].Local,OspfStages[previous],OspfStages[previous+1],
                        previous+1==5?"Loading Done":"Neighbor negotiation");
                    previous++;
                }
                _ospfFormationStage[id]=previous;
            }
            _ospfNeighborsSeen.Clear();_ospfNeighborsSeen.UnionWith(current);
        }
        public string ShowOspfNeighborStates()
        {
            ObserveOspfAdjacencies();
            if (_topology == null) return "% Topology unavailable";
            var neighbors = TopologyOspfRouting.Adjacencies(_device, _topology);
            var wireNeighbors=TopologyOspfWire.Neighbors(_topology,_device);
            if (neighbors.Count == 0&&wireNeighbors.Length==0&&!TopologyOspfNbma.Attempts(_device,_topology).Any()) return "No OSPF neighbors.";
            var lines = new List<string> {
                string.Format("{0,-17} {1,-15} {2}", "Neighbor ID", "State", "Interface")
            };
            foreach (var item in neighbors.OrderBy(e => e.Value.RouterId, StringComparer.OrdinalIgnoreCase)
                .ThenBy(e => e.Value.Local, StringComparer.OrdinalIgnoreCase))
            {
                string state = _ospfFormationStage.TryGetValue(item.Key, out int stage)
                    ? OspfStages[stage] : "DOWN";
                lines.Add(string.Format("{0,-17} {1,-15} {2}", item.Value.RouterId, state + "/"+TopologyOspfRouting.NeighborRole(_device,_topology,item.Key)+" (sim)", item.Value.Local));
            }
            lines.AddRange(wireNeighbors);
            lines.AddRange(TopologyOspfNbma.Attempts(_device,_topology).Select(a=>$"{a.Ip,-17} ATTEMPT (sim) {a.Port}"));
            return string.Join("\n", lines);
        }
        private void ObserveEigrpAdjacencies()
        {
            var current = EigrpNeighbors().Select(n => n.Name + "|" + n.Address)
                .ToHashSet(StringComparer.OrdinalIgnoreCase);
            if (!_state.EigrpSnapshotInitialized)
            {
                foreach(var neighbor in current) EigrpLog(neighbor, "up");
                _state.EigrpNeighborsSeen = current;
                _state.EigrpSnapshotInitialized = true;
                return;
            }
            foreach (var neighbor in _state.EigrpNeighborsSeen.Except(current).ToArray())
                EigrpLog(neighbor, "down");
            foreach (var neighbor in current.Except(_state.EigrpNeighborsSeen).ToArray())
                EigrpLog(neighbor, "up");
            _state.EigrpNeighborsSeen = current;
        }
        private void EigrpLog(string key, string state)
        {
            string address = key.Split('|').Last();
            ProtocolEventJournal.Record(_topology,_device,"EIGRP",
                $"AS {_state.EigrpAs} neighbor {address} {state.ToUpperInvariant()}; adjacency change (simulated)");
            string stamp = TopologyTimeSync.SyslogTimestamp(_topology, _device);
            _pendingSyslog.Add($"*{stamp}: %DUAL-5-NBRCHANGE: EIGRP-IPv4 {_state.EigrpAs}: Neighbor {address} is {state}: adjacency change (simulated)");
        }
        public void CaptureTopologyChanges()
        {
            using var discovery=TopologyOspfBroadcast.BeginDiscoveryPass(_topology);
            if (_topology != null)
            {
                TopologyRipRouting.Poll(_topology);
                TopologyRipRouting.PollVrfs(_topology);
            }
            ObserveSlaEvents(); ObserveLinkStates(); ObserveOspfAdjacencies(); ObserveEigrpAdjacencies(); ObserveBgpAdjacencies();
        }
        private long _discoveryLogCursor;
        private long _timeSyncLogCursor;
        private long _spanningTreeLogCursor;
        private long _bgpVrfLogCursor;
        private long _ripVrfLogCursor;
        private long _dhcpLogCursor;
        private long _isisLogCursor;
        private long _wireOspfLogCursor;
        private long _vrfOspfLogCursor;
        private long _ospfv3LogCursor;
        private long _wireEigrpLogCursor;
        private long _vrfEigrpLogCursor;
        private long _ipv6EigrpLogCursor;
        private void SkipBufferedConsoleEvents(NetworkTopologyData topology)
        {
            _discoveryLogCursor = TopologyDiscovery.LogCursor(topology);
            _timeSyncLogCursor = TopologyTimeSync.LogCursor(topology);
            _spanningTreeLogCursor = TopologySpanningTree.LogCursor(topology);
            _bgpVrfLogCursor = TopologyBgpVrf.Cursor(topology);
            _ripVrfLogCursor = TopologyRipRouting.VrfSyslogCursor(topology);
            _dhcpLogCursor = TopologyDhcpClientEvents.Cursor(topology);
            _wireOspfLogCursor = TopologyOspfWire.SyslogCursor(topology);
            _vrfOspfLogCursor = TopologyOspfVrf.SyslogCursor(topology);
            _ospfv3LogCursor = TopologyOspfv3.SyslogCursor(topology);
            _wireEigrpLogCursor = TopologyEigrpWire.SyslogCursor(topology);
            _vrfEigrpLogCursor = TopologyEigrpVrf.SyslogCursor(topology);
            _ipv6EigrpLogCursor = TopologyEigrpIpv6.SyslogCursor(topology);
            _isisLogCursor = TopologyIsisRouting.SyslogCursor(topology);
        }

        private void QueueVrfOspfSyslog(NetworkTopologyData topology)
        {
            var messages = TopologyOspfVrf.SyslogSince(topology, _device, ref _vrfOspfLogCursor);
            if (messages.Length > 0) _pendingSyslog.Add(messages);
        }

        private long _portSecurityLogCursor;
        public string DrainSyslog()
        {
            using var discovery = TopologyOspfBroadcast.BeginDiscoveryPassIfNeeded(_topology);
            if (_topology != null)
            {
                TopologyRipRouting.Poll(_topology);
                TopologyRipRouting.PollVrfs(_topology);
            }
            _pendingSyslog.AddRange(TopologySwitchSecurity.Syslog(_device, _portSecurityLogCursor, out _portSecurityLogCursor));
            ObserveSlaEvents();
            ObserveLinkStates();
            ObserveOspfAdjacencies();
            ObserveEigrpAdjacencies();
            ObserveBgpAdjacencies();
            if (_topology != null)
            {
                _pendingSyslog.AddRange(TopologyDiscovery.History(_topology, _device, _discoveryLogCursor));
                _discoveryLogCursor = TopologyDiscovery.LogCursor(_topology);
                _pendingSyslog.AddRange(TopologyTimeSync.History(_topology, _device, _timeSyncLogCursor));
                _timeSyncLogCursor = TopologyTimeSync.LogCursor(_topology);
                _pendingSyslog.AddRange(TopologySpanningTree.History(_topology, _device, _spanningTreeLogCursor));
                _spanningTreeLogCursor = TopologySpanningTree.LogCursor(_topology);
                TopologyBgpVrf.Poll(_topology);
                var bgpVrfSyslog = TopologyBgpVrf.SyslogSince(_topology, _device, ref _bgpVrfLogCursor);
                if (bgpVrfSyslog.Length > 0) _pendingSyslog.Add(bgpVrfSyslog);
                var ripVrfSyslog = TopologyRipRouting.VrfSyslogSince(_topology, _device, ref _ripVrfLogCursor);
                if (ripVrfSyslog.Length > 0) _pendingSyslog.Add(ripVrfSyslog);
                var eigrpVrfSyslog = TopologyEigrpVrf.SyslogSince(_topology, _device, ref _vrfEigrpLogCursor);
                if (eigrpVrfSyslog.Length > 0) _pendingSyslog.Add(eigrpVrfSyslog);
                var ipv6EigrpSyslog = TopologyEigrpIpv6.SyslogSince(_topology, _device, ref _ipv6EigrpLogCursor);
                if (ipv6EigrpSyslog.Length > 0) _pendingSyslog.Add(ipv6EigrpSyslog);
                var eigrpWireSyslog=TopologyEigrpWire.SyslogSince(_topology,_device,ref _wireEigrpLogCursor);
                if(eigrpWireSyslog.Length>0)_pendingSyslog.Add(eigrpWireSyslog);
                QueueVrfOspfSyslog(_topology);
                var ospfv3Syslog = TopologyOspfv3.SyslogSince(_topology, _device, ref _ospfv3LogCursor);
                if (ospfv3Syslog.Length > 0) _pendingSyslog.Add(ospfv3Syslog);
                var wireSyslog=TopologyOspfWire.SyslogSince(_topology,_device,ref _wireOspfLogCursor);
                if(wireSyslog.Length>0)_pendingSyslog.Add(wireSyslog);
                TopologyIsisRouting.Observe(_topology);
                var isisSyslog=TopologyIsisRouting.Drain(_topology,_device,ref _isisLogCursor);
                if(isisSyslog.Length>0)_pendingSyslog.Add(isisSyslog);
                var dhcpSyslog=TopologyDhcpClientEvents.Since(_topology,_device,ref _dhcpLogCursor);
                if(dhcpSyslog.Length>0)_pendingSyslog.Add(dhcpSyslog);
                var eigrpSyslog=TopologyEigrpRouting.DrainProtocolSyslog(_topology,_device);
                if(!string.IsNullOrEmpty(eigrpSyslog))_pendingSyslog.Add(eigrpSyslog);
            }
            if (!_terminalMonitor || _pendingSyslog.Count == 0)
            {
                _pendingSyslog.Clear();
                return "";
            }
            // A device clock can move backward when it first synchronizes.
            // Keep delivery order for those consoles even when displayed times jump.
            string output = _state.RetainedClockOffset.HasValue
                ? string.Join("\n", _pendingSyslog)
                : OrderSyslogLines(_pendingSyslog, DateTime.Now);
            _pendingSyslog.Clear();
            return output;
        }

        internal static string OrderSyslogLines(IEnumerable<string> batches, DateTime now)
        {
            var lines = batches.SelectMany(batch => batch.Split('\n')).ToArray();
            var timed = new List<(int Index, long Time)>();
            // Console timestamps omit the year. Use a leap year as a calendar
            // reference and put dates after today's month/day in the prior year.
            var today = new DateTime(2000, now.Month, now.Day);
            for (int index = 0; index < lines.Length; index++)
            {
                string line = lines[index];
                int end = line.IndexOf(": ", StringComparison.Ordinal);
                if (!line.StartsWith('*') || end <= 1 ||
                    !DateTime.TryParseExact("2000 " + line[1..end], "yyyy MMM d HH:mm:ss.fff",
                        CultureInfo.InvariantCulture, DateTimeStyles.None, out var time))
                    continue;
                long ticks = time.Ticks - (time.Date > today ? TimeSpan.FromDays(366).Ticks : 0);
                timed.Add((index, ticks));
            }
            // Stable ordering keeps ties in queue order and leaves untimed lines in place.
            var sorted = timed.OrderBy(entry => entry.Time).Select(entry => lines[entry.Index]).ToArray();
            for (int index = 0; index < sorted.Length; index++)
                lines[timed[index].Index] = sorted[index];
            return string.Join("\n", lines);
        }
        // BGP simulation observes reciprocal configured peers and operational links.
        // Runtime only: logical keepalive/hold timers, no TCP transport or persisted session state.
        private readonly HashSet<string> _r83BgpEstablished = new(StringComparer.OrdinalIgnoreCase);
        private bool _r83BgpObserved;
        private readonly List<string> _r83BgpHistory = new();
        private void ObserveBgpAdjacencies()
        {
            if (_topology == null) return;
            var current = BgpRoutingR82.Peers(_device, _topology)
                .Select(p => p.remoteIp).Concat(TopologyBgpIpv6.Established(_topology, _device)).ToHashSet(StringComparer.OrdinalIgnoreCase);
            if (!_r83BgpObserved)
            {
                // Begin from an empty neighbor snapshot so a newly established session
                // gets a single UP event on first observation when logging is enabled.
                _r83BgpObserved = true;
            }
            if (_state.BgpLogNeighborChanges)
            {
                foreach (var ip in _r83BgpEstablished.Except(current).OrderBy(x => x))
                    R83BgpLog(ip, "Down", TopologyBgpTimers.DownReason(_topology,_device,ip));
                foreach (var ip in current.Except(_r83BgpEstablished).OrderBy(x => x))
                    R83BgpLog(ip, "Up", "simulated adjacency Established");
            }
            _r83BgpEstablished.Clear();
            _r83BgpEstablished.UnionWith(current);
        }
        private void R83BgpLog(string neighbor, string state, string reason)
        {
            string stamp=TopologyTimeSync.SyslogTimestamp(_topology, _device);
            string message=$"*{stamp}: %BGP-5-ADJCHANGE: neighbor {neighbor} {state} ({reason})";
            _r83BgpHistory.Add(message);
            if (_r83BgpHistory.Count > 200) _r83BgpHistory.RemoveAt(0);
            _pendingSyslog.Add(message);
            ProtocolEventJournal.Record(_topology,_device,"BGP",
                $"neighbor {neighbor} {state}; {reason}");
        }
        private string ShowBgpLogHistory()
        {
            ObserveBgpAdjacencies();
            var history=_systemSyslogHistory.Concat(_r83BgpHistory).Concat(_topology==null?Array.Empty<string>():TopologyOspfWire.SyslogHistory(_topology,_device)).Concat(_topology==null?Array.Empty<string>():TopologyEigrpWire.SyslogHistory(_topology,_device)).Concat(_topology==null?Array.Empty<string>():TopologyIpSla.History(_topology,_device)).Concat(_r84eConfigHistory).Concat(_topology==null?Array.Empty<string>():TopologyDhcpClientEvents.History(_topology,_device).Split('\n',StringSplitOptions.RemoveEmptyEntries));
            if (_topology != null) history = history.Concat(TopologyBgpVrf.SyslogHistory(_topology, _device))
                .Concat(TopologyDiscovery.History(_topology, _device))
                .Concat(TopologyTimeSync.History(_topology, _device))
                .Concat(TopologySpanningTree.History(_topology, _device));
            string output = OrderSyslogLines(history.Concat(TopologySwitchSecurity.Syslog(_device, 0, out _)), DateTime.Now);
            return output.Length == 0
                ? "No syslog events recorded."
                : output;
        }
        private string ShowBgpNeighborDiagnostics()
        {
            if (!_state.BgpEnabled) return "% BGP is not configured";
            if (_topology == null) return "% Topology unavailable";
            var established=BgpRoutingR82.Peers(_device,_topology).Select(p=>p.remoteIp)
                .ToHashSet(StringComparer.OrdinalIgnoreCase);
            var output=new List<string>{ $"BGP neighbor diagnostics (simulated), local AS {_state.BgpAs}" };
            if (_state.BgpPeers.Count==0) output.Add("No BGP neighbors configured.");
            foreach (var peer in _state.BgpPeers.OrderBy(x=>x.Key))
            {
                string state=established.Contains(peer.Key)?"Established":"Idle";
                string detail=state=="Established"?"reciprocal configured BGP session; internal IGP/static underlay reachable"
                    :"verify reciprocal remote-as, update-source, underlay reachability and eBGP multihop";
                output.Add($"Neighbor {peer.Key}, remote AS {peer.Value}: {state} (simulated)");
                output.Add("  " + detail);
                output.Add("  "+TopologyBgpTimers.Detail(_topology,_device,peer.Key));
            }
            return string.Join("\n",output);
        }
        private void RecordInterfaceChange(string name, bool up)
        {
            // Educational model: interface state changes, not a real IOS syslog service.
            string state = up ? "up" : (_state.Running.TryGetValue(name,out var configured) && configured.AdminUp ? "down" : "administratively down");
            string stamp = TopologyTimeSync.SyslogTimestamp(_topology, _device);
            _pendingSyslog.Add($"*{stamp}: %LINK-5-CHANGED: Interface {name}, changed state to {state}");
            // Physical state observation emits LINEPROTO when the link actually changes.
            // Avoid assuming that `no shutdown` creates carrier on a disconnected interface.
        }
        private bool IsSwitch => _device.Kind == "Switch" || _device.Kind == "Layer3Switch";
        private bool HasIosFlash => IsSwitch && !IsNxos;

        private Dictionary<int, string> FlashVlanDatabase() =>
            _state.FlashVlans ?? (_state.Vlans.Keys.Any(id => id != 1) ? _state.Vlans : _state.StartupVlans);

        private void SaveFlashVlanDatabase()
        {
            if (HasIosFlash) _state.FlashVlans = new(_state.Vlans);
        }

        private string ShowFlash()
        {
            string image = _device.ComponentModel switch
            {
                "Cisco3650" => "cat3k_caa-universalk9.16.03.02.SPA.bin",
                "Cisco2960" => "c2960-lanbasek9-mz.bin",
                _ => "ios-switch.bin"
            };
            string database = FlashVlanDatabase().Keys.Any(id => id != 1) ? "\n   2  vlan.dat" : "";
            return $"System flash directory (simulated):\nFile  Name/status\n   1  {image}{database}";
        }

        private IEnumerable<string[]> FlashExecGrammar()
        {
            if (!HasIosFlash) yield break;
            yield return new[] { "show", "flash" };
            yield return new[] { "show", "flash:" };
            yield return new[] { "dir", "flash:" };
            yield return new[] { "delete", "flash:vlan.dat" };
            yield return new[] { "delete", "flash:/vlan.dat" };
        }
        private bool IsLayer3Switch => _device.Kind == "Layer3Switch";
        public TopologyCliEngine(TopologyDevice device, NetworkTopologyData? topology = null)
        {
            _device = device;
            _topology = topology;
            if (topology != null) SkipBufferedConsoleEvents(topology);
            ConfigurationChanged += () => _r84eConfigDirty = true;
            bool fresh = device.Cli == null;
            _state = device.Cli ??= new TopologyCliState();
            if (string.IsNullOrWhiteSpace(_state.Hostname)) _state.Hostname = device.Name;
            _state.Management ??= new();
            _state.StartupManagement ??= new();
            _state.Hosts ??= new(StringComparer.OrdinalIgnoreCase);
            _state.StartupHosts ??= new(StringComparer.OrdinalIgnoreCase);
            _state.Dhcp ??= new();
            _state.StartupDhcp ??= new();
            _state.Running ??= new(StringComparer.OrdinalIgnoreCase);
            _state.Startup ??= new(StringComparer.OrdinalIgnoreCase);
            _state.Vlans ??= new();
            _state.StartupVlans ??= new();
            _state.StaticRoutes ??= new();
            _state.StartupStaticRoutes ??= new();
            if (IsSwitch && !_state.Vlans.ContainsKey(1)) _state.Vlans[1] = "default";
            foreach (var port in device.Interfaces ?? new List<string>())
                if (!_state.Running.ContainsKey(port))
                    _state.Running[port] = new TopologyCliInterface {
                        AdminUp = TopologyLinkRuntime.DefaultAdministrativeUp(device)
                    };
            TopologyIpv4Canonical.NormalizeState(_state);
            if (_topology != null)
                foreach (var peer in _topology.Devices) TopologyIpv4Canonical.NormalizeState(peer.Cli);
            // Never overwrite legacy interface administrative state on an existing CLI object.
        }
        private string _selectedLine = "";
        // Shared by instructor designer and student lab consoles.
        public bool ConsoleLoggingSynchronous =>
            _state.Lines != null &&
            _state.Lines.TryGetValue("console 0", out var line) &&
            line.LoggingSynchronous;
        public string Prompt => AwaitingPassword ? "Password:" : _state.Hostname + (_mode switch { MstConfigMode => "(config-mst)#", CoppClassMode => "(config-cmap)#", CoppPolicyMode => "(config-pmap)#", CoppPolicyClassMode => "(config-pmap-c)#", CoppInterfaceMode => "(config-cp)#", FlowMonitorMode => "(config-flow-monitor)#", Ipv6AclMode => "(config-ipv6-acl)#", MacAclMode => "(config-ext-macl)#", VlanMapMode => "(config-access-map)#", RipngMode or Ospfv3Mode or NxosEigrpMode or EigrpIpv6ClassicMode => "(config-router)#", Ospfv3VirtualLinkMode => "(config-router-vlink)#", EigrpIpv6InterfaceMode => "(config-router-af-interface)#", BgpIpv6Mode or EigrpIpv6FamilyMode or NxosEigrpIpv6Mode or Ospfv3FamilyMode or 29 or 28 or 27 => "(config-router-af)#", 26 => "(config-router)#", 25 => "(config-router-af)#", 21 => "(config-router)#", 22 => "(config-router-af)#", 23 => "(config-router-af-interface)#", 24 => "(config-router-af-topology)#", IkeKeyringMode => "(config-ikev2-keyring)#", IkePeerMode => "(config-ikev2-keyring-peer)#", IkeProfileMode => "(config-ikev2-profile)#", IpsecTransformMode => "(cfg-crypto-trans)#", IpsecProfileMode => "(ipsec-profile)#", 20 => "(config-ip-sla)#", 18 => "(config-keychain)#", 19 => "(config-keychain-key)#", 17 => "(config-network-object-group)#", 16 => "(config-network-object)#", 14 => "(config-pmap)#", 15 => "(config-pmap-c)#", 13 => "(config-router)#", 12 => _state.RoutingFeatures.AccessLists.FirstOrDefault(a=>a.Name.Equals(_accessListName,StringComparison.OrdinalIgnoreCase))?.Extended==true?"(config-ext-nacl)#":"(config-std-nacl)#", 11 => "(dhcp-config)#", 8 => "(config-line)#", 0 => ">", 1 => "#", 2 => "(config)#", 4 => "(config-vlan)#", 5 => "(config-router)#", 6 => "(config-router)#", 7 => "(config-router)#", 9 => "(config-router)#", 10 => "(config-route-map)#", _ => "(config-if)#" });
        private static readonly string[][] PrivilegedCommands =
        {
            new[]{"show","aaa"},new[]{"show","aaa","accounting"},
            new[]{"show","ipv6","route"},new[]{"show","ipv6","route","static"},new[]{"show","ipv6","route","isis"},new[]{"show","ipv6","route","ospf"},new[]{"show","ipv6","route","ospfv3"},new[]{"show","ipv6","route","eigrp"},
            new[]{"show","hosts"},new[]{"show","hosts","<name>"},new[]{"show","ip","ssh"},new[]{"show","ssh"},new[]{"show","users"},new[]{"logout"},new[]{"ssh","-l","<username>","<destination>"},new[]{"ssh","<username>@<destination>"},new[]{"telnet","<destination>"},new[]{"telnet","<destination>","<port>"},
            new[]{"ping","vrf","<name>","<destination>"}, new[]{"ping","vrf","<name>","ipv6","<destination>"}, new[]{"show","ipv6","route","vrf","<name>"}, new[]{"show","ipv6","route","vrf","<name>","isis"}, new[]{"show","ipv6","cef","vrf","<name>","<destination>"},new[]{"show","ip","route","vrf","<name>"},new[]{"show","ip","route","vrf","<name>","isis"},new[]{"show","ip","route","vrf","<name>","<destination>"},
            new[]{"disable"}, new[]{"configure","terminal"}, new[]{"ping","<destination>"}, new[]{"ping","<destination>","repeat","<count>"}, new[]{"traceroute","<destination>"}, new[]{"traceroute","<destination>","port","<port>"},
            new[]{"show","ip","route"}, new[]{"show","ip","route","<destination>"}, new[]{"show","ip","protocols"},new[]{"show","ip","ospf","neighbor"},new[]{"show","ip","ospf","<process>","neighbor"},new[]{"show","ip","ospf","interface"},
            new[]{"show","ip","ospf","wire"},new[]{"show","ip","route","ospf"},new[]{"show","ip","ospf"},new[]{"show","eigrp","address-family","ipv4","vrf","<name>","neighbors"},
            new[]{"show","eigrp","address-family","ipv4","vrf","<name>","topology"},
            new[]{"show","ip","eigrp","neighbors"},new[]{"show","ip","eigrp","interfaces"},new[]{"show","ip","route","eigrp"},new[]{"show","ip","bgp"},new[]{"show","ip","bgp","summary"},new[]{"show","ipv6","route","bgp"},new[]{"show","ip","bgp","neighbors"},new[]{"show","logging"},new[]{"show","ip","route","bgp"},new[]{"show","ip","eigrp","topology","neighbors"},new[]{"show","ip","eigrp","dual","pending"},new[]{"debug","eigrp","dual","step"},new[]{"show","ip","eigrp","topology"},new[]{"show","ip","eigrp","events"},new[]{"show","ip","eigrp","wire"},new[]{"show","bfd","neighbors"},new[]{"show","bfd","neighbors","details"},new[]{"show","ip","interface","brief"},new[]{"show","isis","neighbors"},new[]{"show","clns","neighbors"},new[]{"show","isis","database"},new[]{"show","ip","route","isis"},
            new[]{"show","route-map"}, new[]{"show","route-map","<name>"}, new[]{"show","ipv6","prefix-list"}, new[]{"show","ipv6","prefix-list","<name>"}, new[]{"show","ip","prefix-list"}, new[]{"show","ip","prefix-list","<name>"}, new[]{"show","running-config"}, new[]{"show","running-config","interface","<interface>"}, new[]{"show","startup-config"}, new[]{"show","version"},
            new[]{"copy","running-config","startup-config"},
            new[]{"write","erase"}, new[]{"erase","startup-config"}, new[]{"delete","startup-config"},
            new[]{"reload"},
            new[]{"write","memory"}, new[]{"write"}, new[]{"terminal","monitor"}, new[]{"terminal","no","monitor"}, new[]{"show","interfaces","trunk"}, new[]{"show","interfaces","switchport"},new[]{"show","vlan","brief"}, new[]{"show","interfaces","vlan","<vlan>"}, new[]{"exit"}
        };
        private string _routeMapName = "";
        private int _routeMapSequence;
        private IEnumerable<string[]> DhcpClientExecGrammar()=>TopologyDhcpServer.ClientSupported(_device)?new[]{new[]{"show","dhcp","lease"},new[]{"show","arp"},new[]{"show","ip","arp"},new[]{"clear","arp-cache"},new[]{"clear","ip","arp"},new[]{"clear","ip","arp","<ipv4>"}}:Array.Empty<string[]>();
        private IEnumerable<string[]> Ipv6Grammar(int mode)
        {
            if (mode == 2 && (_device.Kind == "Router" || IsNxos))
            {
                foreach (var target in new[] { "<next-hop>", "<next-hop> <value>", "tunnel <number>", "tunnel <number> <value>" })
                foreach (bool remove in new[] { false, true })
                {
                    var command = $"ipv6 route <ipv6-prefix> {target}".Split(' ');
                    if (remove) command = command.Prepend("no").ToArray();
                    yield return command;
                    yield return command.Append("<value>").ToArray();
                    if (!IsNxos)
                    {
                        int routeIndex = remove ? 3 : 2;
                        var vrfCommand = command.Take(routeIndex).Concat(new[] { "vrf", "<name>" }).Concat(command.Skip(routeIndex)).ToArray();
                        yield return vrfCommand;
                        yield return vrfCommand.Append("<value>").ToArray();
                    }
                }
            }
            if(mode==2)
            {
                foreach(string action in new[]{"permit","deny"})
                {
                    var rule=new[]{"ipv6","prefix-list","<name>","seq","<seq>",action,"<prefix>"};
                    yield return rule;
                    foreach(string bound in new[]{"ge","le"})yield return rule.Concat(new[]{bound,"<length>"}).ToArray();
                    yield return rule.Concat(new[]{"ge","<ge>","le","<le>"}).ToArray();
                }
                yield return new[]{"no","ipv6","prefix-list","<name>"};
                yield return new[]{"no","ipv6","prefix-list","<name>","seq","<seq>"};
            }
            if(mode==10)
            {
                yield return new[]{"match","ipv6","address","prefix-list","<name>"};
                yield return new[]{"no","match","ipv6","address","prefix-list"};
                yield return new[]{"no","match","ipv6","address","prefix-list","<name>"};
            }
            if(mode==13)
            {
                foreach(string level in new[]{"level-1","level-2"})
                {
                    var rule=new[]{"redistribute","isis","ipv6",level,"into",level=="level-1"?"level-2":"level-1"};
                    var mapped=rule.Concat(new[]{"route-map","<name>"}).ToArray();
                    yield return rule;
                    yield return mapped;
                    yield return rule.Prepend("no").ToArray();
                    yield return mapped.Prepend("no").ToArray();
                }
            }
            if(mode==2&&!IsNxos)
            {
                yield return new[]{"ipv6","unicast-routing"};
                yield return new[]{"no","ipv6","unicast-routing"};
            }
            if(mode!=3)yield break;
            if (!IsNxos && _device.Kind == "Router")
            {
                yield return new[] { "ipv6", "nd", "ra", "suppress", "all" };
                yield return new[] { "no", "ipv6", "nd", "ra", "suppress", "all" };
                yield return new[] { "ipv6", "nd", "managed-config-flag" };
                yield return new[] { "no", "ipv6", "nd", "managed-config-flag" };
                yield return new[] { "ipv6", "dhcp", "address-range", "<start>", "<end>" };
                yield return new[] { "no", "ipv6", "dhcp", "address-range" };
                yield return new[] { "ipv6", "nd", "other-config-flag" };
                yield return new[] { "no", "ipv6", "nd", "other-config-flag" };
                yield return new[] { "ipv6", "dhcp", "dns-server", "<ipv6-address>" };
                yield return new[] { "no", "ipv6", "dhcp", "dns-server" };
                yield return new[] { "ipv6", "dhcp", "domain-name", "<name>" };
                yield return new[] { "no", "ipv6", "dhcp", "domain-name" };
            }
            yield return new[]{"ipv6","address","<ipv6-prefix>"};
            yield return new[]{"ipv6","address","<ipv6-address>","link-local"};
            yield return new[]{"no","ipv6","address","<ipv6-address>","link-local"};
            yield return new[]{"no","ipv6","address"};
            yield return new[]{"no","ipv6","address","<ipv6-prefix>"};
            foreach(var prefix in new[]{new[]{"ipv6","router","isis"},new[]{"no","ipv6","router","isis"}})
            {
                yield return prefix;
                yield return prefix.Append("<tag>").ToArray();
            }
        }
        private IEnumerable<string[]> SpanningTreeExecGrammar() =>
            IsSwitch ? new[] { new[] { "show", "spanning-tree" }, new[] { "show", "spanning-tree", "vlan", "<vlan>" }, new[] { "show", "spanning-tree", "inconsistentports" } }
                : Array.Empty<string[]>();

        private bool SupportsSpanningTreeStatus =>
            IsSwitch && !IsNxos && TopologyDiscovery.Ethernet(_iface) &&
            !TopologyVlans.Subinterface(_iface) && _state.Running.GetValueOrDefault(_iface) is { RoutedPort: false };

        private string[][] GrammarForMode(int mode)
        {
            if(mode==25)return new[]{new[]{"distribute","level-1","into","level-2","all"},new[]{"no","distribute","level-1","into","level-2","all"},new[]{"distribute","level-2","into","level-1","all"},new[]{"distribute","level-2","into","level-1","route-map","<name>"},new[]{"no","distribute","level-2","into","level-1","all"},new[]{"no","distribute","level-2","into","level-1","route-map","<name>"},new[]{"exit"},new[]{"end"}}.Concat(IsisLanGrammar(mode)).Concat(IsisAdvancedGrammar(mode)).ToArray();
            if (mode == EigrpIpv6ClassicMode) return EigrpIpv6Grammar(mode).ToArray();
            if(mode is >=21 and <=24 or 27 or EigrpIpv6FamilyMode or EigrpIpv6InterfaceMode)return EigrpNamedGrammar(mode).Concat(EigrpIpv6Grammar(mode)).ToArray();
            if (mode == 0) return Ipv6DiagnosticGrammar.Concat(TimeSyncGrammar(0)).Concat(DiscoveryGrammar(0)).Concat(new[] {new[]{"show","hosts"},new[]{"show","hosts","<name>"}, new[]{"logout"},new[]{"ssh","-l","<username>","<destination>"},new[]{"ssh","<username>@<destination>"},new[]{"telnet","<destination>"},new[]{"telnet","<destination>","<port>"},new[]{"enable"}, new[]{"exit"}, new[]{"show","version"}, new[]{"show","ip","interface","brief"}, new[]{"ping","<destination>"}, new[]{"ping","<destination>","repeat","<count>"}, new[]{"traceroute","<destination>"}, new[]{"traceroute","<destination>","port","<port>"} }).ToArray();
            if (mode == 1) return PrivilegedCommands.Concat(Ipv6AclGrammar(1)).Concat(FlashExecGrammar()).Concat(IsSwitch ? new[] {
                new[] { "show", "etherchannel", "summary" }, new[] { "show", "etherchannel", "detail" },
                new[] { "show", "etherchannel", "<value>", "detail" } } : Array.Empty<string[]>()).Concat(TimeSyncGrammar(1)).Concat(SnmpGrammar(1)).Concat(LocalSpanGrammar(1)).Concat(YangManagementGrammar(1)).Concat(FlowMonitorGrammar(1)).Concat(CoppGrammar(1)).Concat(DiscoveryGrammar(1)).Concat(GreGrammar(1)).Concat(DmvpnGrammar(1)).Concat(SerialGrammar(1)).Concat(IpsecGrammar(1)).Concat(BgpShowGrammar).Concat(Ipv6DiagnosticGrammar).Concat(Ospfv3Grammar(1)).Concat(RipngGrammar(1)).Concat(EigrpIpv6Grammar(1)).Concat(MulticastGrammar(1)).Concat(new[]{new[]{"enable"}}).Concat(EigrpControlsGrammar(mode)).Concat(AuthenticationGrammar(mode)).Concat(DhcpClientExecGrammar()).Concat(SpanningTreeExecGrammar()).Concat(SwitchDiagnosticsGrammar()).Concat(MstGrammar(1)).Concat(MplsGrammar(1)).Concat(NatGrammar(mode)).Concat(Nat64Grammar(mode)).Concat(GatewayGrammar(mode)).Concat(AccessGrammar(mode)).Concat(SwitchAclGrammar(mode)).Concat(SwitchSecurityGrammar(mode)).Concat(RoutingFeatureGrammar(mode)).Concat(RedistributionGrammar(mode)).Concat(TopologyDhcpServer.Supported(_device) ? DhcpExecGrammar : Array.Empty<string[]>()).ToArray();
            string[][] configCommands = Array.Empty<string[]>();
            if (mode == 2)
            {
                var list = new List<string[]> { new[]{"ip","prefix-list","<name>","seq","<seq>","permit","<prefix>"},new[]{"ip","prefix-list","<name>","seq","<seq>","deny","<prefix>"},
                    new[]{"ip","prefix-list","<name>","seq","<seq>","permit","<prefix>","ge","<ge>","le","<le>"},
                    new[]{"ip","prefix-list","<name>","seq","<seq>","deny","<prefix>","ge","<ge>","le","<le>"},
                    new[]{"no","ip","prefix-list","<name>"},new[]{"no","ip","prefix-list","<name>","seq","<seq>"},
                    new[]{"route-map","<name>","permit","<seq>"},new[]{"route-map","<name>","deny","<seq>"},
                    new[]{"no","route-map","<name>"},new[]{"no","route-map","<name>","permit","<seq>"},new[]{"no","route-map","<name>","deny","<seq>"},
                    new[]{"hostname","<name>"},new[]{"banner","motd","<delimiter>"},new[]{"no","banner","motd"}, new[]{"no","ip","domain-lookup"}, new[]{"ip","domain-lookup"}, new[]{"interface","<interface>"}, new[]{"no","interface","<interface>"}, new[]{"line","console","0"}, new[]{"line","aux","0"}, new[]{"line","vty","<first>","<last>"}, new[]{"router","rip"}, new[]{"no","router","rip"}, new[]{"router","ospf","<process>"},new[]{"no","router","ospf","<process>"},new[]{"router","ospf","<process>","vrf","<name>"},new[]{"no","router","ospf","<process>","vrf","<name>"},new[]{"router","eigrp","<as-or-name>"},new[]{"router","isis"},new[]{"router","isis","<tag>"},new[]{"no","router","isis"},new[]{"no","router","isis","<tag>"},new[]{"router","bgp","<as>"},new[]{"no","router","bgp","<as>"},new[]{"no","router","eigrp","<as-or-name>"},new[]{"ip","route","vrf","<name>","<network>","<mask>","<next-hop>"},new[]{"ip","route","vrf","<name>","<network>","<mask>","<next-hop>","nexthop-vrf","<name>"},
                    new[]{"no","ip","route","vrf","<name>","<network>","<mask>","<next-hop>"},new[]{"no","ip","route","vrf","<name>","<network>","<mask>","<next-hop>","nexthop-vrf","<name>"},
                    new[]{"ip","route","<network>","<mask>","<next-hop>"}, new[]{"ip","route","<network>","<mask>","<interface>","<next-hop>"}, new[]{"no","ip","route","<network>","<mask>","<next-hop>"}, new[]{"no","ip","route","<network>","<mask>","<interface>","<next-hop>"}, new[]{"end"}, new[]{"exit"} };
                if (IsSwitch)
                {
                    list.AddRange(new[] { new[]{"vlan","<vlan>"}, new[]{"ip","default-gateway","<ipv4>"}, new[]{"spanning-tree","vlan","<vlan>","priority","<value>"}, new[]{"no","spanning-tree","vlan","<vlan>","priority"}, new[]{"spanning-tree","mode","pvst"}, new[]{"spanning-tree","mode","rapid-pvst"}, new[]{"spanning-tree","vlan","<vlan>"}, new[]{"no","spanning-tree","vlan","<vlan>"} });
                    foreach (string command in new[] { "spanning-tree portfast default", "no spanning-tree portfast default",
                        "spanning-tree portfast bpduguard default", "no spanning-tree portfast bpduguard default" })
                        list.Add(command.Split(' '));
                    if (IsLayer3Switch) { list.Add(new[]{"ip","routing"}); list.Add(new[]{"no","ip","routing"}); }
                }
                configCommands = list.ToArray();
            }
            else if (mode == 11)
                configCommands = new[] { new[]{"end"}, new[]{"exit"} };
            else if (mode == BgpIpv6Mode)
                configCommands = new[] {"redistribute isis <tag> route-map <name>", "no redistribute isis <tag>", "redistribute eigrp <as> route-map <name>", "no redistribute eigrp <as>", "redistribute ospf <process> route-map <name>", "no redistribute ospf <process>", "redistribute rip <name> route-map <name>", "no redistribute rip <name>", "redistribute static", "redistribute static route-map <name>", "no redistribute static", "network <ipv6-prefix>", "no network <ipv6-prefix>", "neighbor <ipv6-address> activate",
                    "no neighbor <ipv6-address> activate", "neighbor <ipv6-address> next-hop-self",
                    "neighbor <ipv6-address> route-reflector-client", "no neighbor <ipv6-address> route-reflector-client",
                    "neighbor <ipv6-address> default-originate", "no neighbor <ipv6-address> default-originate",
                    "no neighbor <ipv6-address> next-hop-self", "neighbor <ipv6-address> send-community",
                    "no neighbor <ipv6-address> send-community", "neighbor <ipv6-address> send-community standard",
                    "no neighbor <ipv6-address> send-community standard", "neighbor <ipv6-address> route-map <name> in",
                    "no neighbor <ipv6-address> route-map <name> in", "neighbor <ipv6-address> route-map <name> out",
                    "no neighbor <ipv6-address> route-map <name> out", "exit-address-family", "exit", "end"}.Select(c => c.Split(' ')).ToArray();
            else if (mode == 9)
                configCommands = new[] {new[]{"address-family","ipv6","unicast"},new[]{"no","address-family","ipv6","unicast"},new[]{"neighbor","<ipv4>","fall-over","bfd"},new[]{"no","neighbor","<ipv4>","fall-over","bfd"},new[]{"neighbor","<ipv4>","remote-as","<as>"},
                    new[]{"no","neighbor","<ipv4>"},
                    new[]{"network","<network>","mask","<mask>"},
                    new[]{"no","network","<network>","mask","<mask>"},
                    new[]{"bgp","router-id","<ipv4>"},new[]{"no","bgp","router-id"},
                    new[]{"bgp","log-neighbor-changes"},new[]{"no","bgp","log-neighbor-changes"},
                    new[]{"redistribute","connected"},new[]{"no","redistribute","connected"},
                    new[]{"redistribute","static"},new[]{"no","redistribute","static"},
                    new[]{"redistribute","ospf","<process>"},new[]{"no","redistribute","ospf","<process>"},
                    new[]{"redistribute","eigrp","<as>"},new[]{"no","redistribute","eigrp","<as>"},
                    new[]{"end"},new[]{"exit"}};
            else if (mode == 7)
                configCommands = new[] {new[]{"bfd","all-interfaces"},new[]{"no","bfd","all-interfaces"},new[]{"bfd","interface","<interface>"},new[]{"no","bfd","interface","<interface>"},new[]{"network","<network>"},
                    new[]{"network","<network>","<wildcard>"},
                    new[]{"no","network","<network>"},
                    new[]{"no","network","<network>","<wildcard>"},
                    new[]{"passive-interface","<interface>"},new[]{"no","passive-interface","<interface>"},
                    new[]{"no","auto-summary"},new[]{"auto-summary"},
                    new[]{"redistribute","bgp","<as>","metric","<bandwidth>","<delay>","<reliability>","<load>","<mtu>"},
                    new[]{"no","redistribute","bgp","<as>"},
                    new[]{"end"},new[]{"exit"} };
            else if (mode == 26)
                configCommands = new[] { new[]{"router-id","<ipv4>"},new[]{"no","router-id"},
                    new[]{"log-adjacency-changes"},new[]{"log-adjacency-changes","detail"},new[]{"no","log-adjacency-changes"},
                    new[]{"network","<network>","<wildcard>","area","<area>"},
                    new[]{"no","network","<network>","<wildcard>","area","<area>"},
                    new[]{"end"},new[]{"exit"} };
            else if (mode == 6)
                configCommands = new[] {new[]{"bfd","all-interfaces"},new[]{"no","bfd","all-interfaces"},new[]{"passive-interface","<interface>"},new[]{"no","passive-interface","<interface>"},
                    new[]{"redistribute","bgp","<as>","subnets"},
                    new[]{"redistribute","bgp","<as>","subnets","metric","<metric>"},
                    new[]{"redistribute","bgp","<as>","subnets","metric-type","<type>"},
                    new[]{"redistribute","bgp","<as>","subnets","metric","<metric>","metric-type","<type>"},
                    new[]{"redistribute","bgp","<as>","subnets","route-map","<name>"},
                    new[]{"redistribute","bgp","<as>","subnets","metric","<metric>","route-map","<name>"},
                    new[]{"redistribute","bgp","<as>","subnets","metric-type","<type>","route-map","<name>"},
                    new[]{"redistribute","bgp","<as>","subnets","metric","<metric>","metric-type","<type>","route-map","<name>"},
                    new[]{"no","redistribute","bgp","<as>","subnets"}, new[]{"network","<network>","<wildcard>","area","<area>"},
                    new[]{"no","network","<network>","<wildcard>","area","<area>"},
                    new[]{"router-id","<ipv4>"},new[]{"no","router-id"},
                    new[]{"auto-cost","reference-bandwidth","<mbps>"},
                    new[]{"no","auto-cost","reference-bandwidth"},
                    new[]{"log-adjacency-changes"},new[]{"log-adjacency-changes","detail"},
                    new[]{"no","log-adjacency-changes"},
                    new[]{"end"},new[]{"exit"} };
            else if (mode == 5)
                configCommands = new[] { new[]{"bfd","all-interfaces"},new[]{"no","bfd","all-interfaces"},new[]{"version","2"}, new[]{"network","<network>"},
                    new[]{"no","network","<network>"}, new[]{"no","auto-summary"},
                    new[]{"auto-summary"}, new[]{"end"},new[]{"exit"} };
            else if (mode == 8)
                configCommands = new[] { new[]{"logging","synchronous"},new[]{"no","logging","synchronous"},
                    new[]{"login","local"},new[]{"no","login","local"},
                     new[]{"login"},new[]{"no","login"},
                    new[]{"transport","input","<protocol>"},new[]{"exec-timeout","<minutes>","<seconds>"},
                    new[]{"exec-timeout","<minutes>"},new[]{"no","exec-timeout"},
                    new[]{"end"},new[]{"exit"} };
            else if (mode is 28 or 29)
                configCommands = Array.Empty<string[]>();
            else if (mode is 18 or 19 or 20)
                configCommands = new[]{new[]{"end"},new[]{"exit"}};
            else if (mode == 10)
                configCommands = new[] {new[]{"match","ip","address","prefix-list","<name>"},
                    new[]{"no","match","ip","address","prefix-list"},
                    new[]{"no","match","ip","address","prefix-list","<name>"},
                    new[]{"end"},new[]{"exit"}};
            else if (mode == 12)
                configCommands = Array.Empty<string[]>();
            else if (mode == 13)
                configCommands = new[] {new[]{"net","<net>"},new[]{"no","net","<net>"},
                    new[]{"vrf","<name>"},new[]{"no","vrf"},new[]{"metric-style","wide"},new[]{"no","metric-style","wide"},new[]{"log-adjacency-changes"},new[]{"no","log-adjacency-changes"},
                    new[]{"is-type","level-1"},new[]{"is-type","level-1-2"},new[]{"is-type","level-2-only"},
                    new[]{"end"},new[]{"exit"}}.Concat(IsNxos?new[]{new[]{"address-family","ipv4","unicast"},new[]{"is-type","level-2"}}:new[]{new[]{"redistribute","static","ipv6","route-map","<name>"},new[]{"no","redistribute","static","ipv6"},new[]{"redistribute","bgp","<as>","ipv6","route-map","<name>"},new[]{"no","redistribute","bgp","<as>","ipv6"},new[]{"redistribute","rip","<name>","ipv6","route-map","<name>"},new[]{"no","redistribute","rip","<name>","ipv6"},new[]{"redistribute","ospf","<process>","ipv6","route-map","<name>"},new[]{"no","redistribute","ospf","<process>","ipv6"},new[]{"redistribute","eigrp","<as>","ipv6","route-map","<name>"},new[]{"no","redistribute","eigrp","<as>","ipv6"},new[]{"redistribute","isis","ip","level-1","into","level-2"},new[]{"redistribute","isis","ip","level-1","into","level-2","route-map","<name>"},new[]{"no","redistribute","isis","ip","level-1","into","level-2"},new[]{"no","redistribute","isis","ip","level-1","into","level-2","route-map","<name>"},new[]{"redistribute","isis","ip","level-2","into","level-1"},new[]{"redistribute","isis","ip","level-2","into","level-1","route-map","<name>"},new[]{"no","redistribute","isis","ip","level-2","into","level-1"},new[]{"no","redistribute","isis","ip","level-2","into","level-1","route-map","<name>"}}).ToArray();
            else if (mode == 4)
                configCommands = new[] { new[]{"name","<text>"}, new[]{"end"}, new[]{"exit"} };
            else if (mode is RipngMode or MstConfigMode or FlowMonitorMode or CoppClassMode or CoppPolicyMode or CoppPolicyClassMode or CoppInterfaceMode) configCommands = new[] { new[] { "exit" }, new[] { "end" } };
            else if (mode is not (Ospfv3Mode or Ospfv3FamilyMode or Ospfv3VirtualLinkMode or NxosEigrpMode or NxosEigrpIpv6Mode))
            {
                var list = new List<string[]> { new[]{"ip","mtu","<bytes>"}, new[]{"no","ip","mtu"}, new[]{"ip","address","<ipv4>","<mask>"},new[]{"ip","address","dhcp"},new[]{"no","ip","address","dhcp"},
                    new[]{"vrf","forwarding","<name>"},new[]{"no","vrf","forwarding"},new[]{"ip","router","isis"},new[]{"ip","router","isis","<tag>"},new[]{"no","ip","router","isis"},new[]{"no","ip","router","isis","<tag>"},
                    new[]{"isis","circuit-type","level-1"},new[]{"isis","circuit-type","level-1-2"},new[]{"isis","circuit-type","level-2-only"},new[]{"no","isis","circuit-type"},
                    new[]{"isis","network","point-to-point"},new[]{"no","isis","network","point-to-point"},
                    new[]{"isis","metric","<metric>"},new[]{"no","isis","metric"},
                    new[]{"bandwidth","<kbps>"},new[]{"no","bandwidth"},
                    new[]{"delay","<tens-usec>"},new[]{"no","delay"},
                    new[]{"ip","eigrp","<as>","bfd"},new[]{"no","ip","eigrp","<as>","bfd"},
                    new[]{"bfd","interval","<milliseconds>","min_rx","<milliseconds>","multiplier","<value>"},
                    new[]{"no","bfd","interval"},new[]{"no","bfd","echo"},new[]{"ip","ospf","bfd"},new[]{"no","ip","ospf","bfd"},new[]{"ip","ospf","bfd","disable"},new[]{"no","ip","ospf","bfd","disable"},
                    new[]{"ip","ospf","cost","<cost>"},new[]{"no","ip","ospf","cost"},
                    new[]{"ip","ospf","hello-interval","<seconds>"},new[]{"no","ip","ospf","hello-interval"},
                    new[]{"ip","ospf","dead-interval","<seconds>"},new[]{"no","ip","ospf","dead-interval"},
                    new[]{"ip","ospf","<process>","area","<area>"},
                    new[]{"no","ip","ospf","<process>","area","<area>"}, new[]{"no","ip","address"}, new[]{"no","ip","address","<ipv4>","<mask>"}, new[]{"shutdown"}, new[]{"no","shutdown"}, new[]{"description","<text>"},new[]{"end"},new[]{"exit"} };
                if (IsSwitch && !_iface.StartsWith("Vlan",StringComparison.OrdinalIgnoreCase))
                {
                    list.Add(new[]{"switchport","access","vlan","<vlan>"});
                    foreach(string channelMode in new[]{"active","passive","desirable","auto","on"})
                        list.Add(new[]{"channel-group","<value>","mode",channelMode});
                    list.Add(new[]{"no","channel-group"});
                    if (IsLayer3Switch)
                    {
                        list.Add(new[]{"no","switchport"});
                        list.Add(new[]{"switchport"});
                    }
                }
                if (mode == 3 && IsSwitch)
                    foreach (string command in new[] { "spanning-tree portfast", "spanning-tree portfast trunk",
                        "spanning-tree portfast disable", "no spanning-tree portfast", "spanning-tree bpduguard enable",
                        "spanning-tree bpduguard disable", "no spanning-tree bpduguard", "spanning-tree guard root",
                        "no spanning-tree guard root", "no spanning-tree guard" })
                        list.Add(command.Split(' '));
                if (mode == 3 && SupportsSpanningTreeStatus)
                {
                    list.Add(new[]{"logging","event","spanning-tree","status"});
                    list.Add(new[]{"no","logging","event","spanning-tree","status"});
                }
                list.AddRange(VlanGrammar(mode));
                configCommands = list.ToArray();
            }
            // IOS 'do' executes privileged EXEC commands from either configuration mode.
            // Exclude mode transitions; 'do configure terminal' would be misleading.
            var allowed = PrivilegedCommands.Concat(SpanningTreeExecGrammar()).Concat(SwitchDiagnosticsGrammar()).Concat(MstGrammar(1)).Concat(MplsGrammar(1)).Concat(Ipv6AclGrammar(1)).Concat(TimeSyncGrammar(1)).Concat(SnmpGrammar(1)).Concat(LocalSpanGrammar(1)).Concat(YangManagementGrammar(1)).Concat(FlowMonitorGrammar(1)).Concat(CoppGrammar(1)).Concat(DiscoveryGrammar(1)).Concat(GreGrammar(1)).Concat(DmvpnGrammar(1)).Concat(SerialGrammar(1)).Concat(IpsecGrammar(1)).Concat(BgpShowGrammar).Concat(Ipv6DiagnosticGrammar).Concat(Ospfv3Grammar(1)).Concat(RipngGrammar(1)).Concat(EigrpIpv6Grammar(1)).Concat(MulticastGrammar(1)).Concat(EigrpControlsGrammar(1)).Concat(AuthenticationGrammar(1)).Concat(DhcpClientExecGrammar()).Concat(NatGrammar(1)).Concat(Nat64Grammar(1)).Concat(GatewayGrammar(1)).Concat(AccessGrammar(1)).Concat(SwitchAclGrammar(1)).Concat(SwitchSecurityGrammar(1)).Concat(RoutingFeatureGrammar(1)).Concat(TopologyDhcpServer.Supported(_device) ? DhcpExecGrammar : Array.Empty<string[]>()).Where(x => x[0] == "show" || x[0] == "clear" || x[0] == "copy" || x[0] == "write" || x[0] == "terminal" || x[0] == "ping" || x[0] == "traceroute" || x[0] == "reload");
            return configCommands.Concat(mode == 7 ? ClassicEigrpRouterGrammar() : Array.Empty<string[]>()).Concat(GreGrammar(mode)).Concat(DmvpnGrammar(mode)).Concat(SerialGrammar(mode)).Concat(IpsecGrammar(mode)).Concat(RipngGrammar(mode)).Concat(Ospfv3Grammar(mode)).Concat(EigrpIpv6Grammar(mode)).Concat(MulticastGrammar(mode)).Concat(Ipv6Grammar(mode)).Concat(Ipv6AclGrammar(mode)).Concat(TimeSyncGrammar(mode)).Concat(SnmpGrammar(mode)).Concat(LocalSpanGrammar(mode)).Concat(YangManagementGrammar(mode)).Concat(FlowMonitorGrammar(mode)).Concat(CoppGrammar(mode)).Concat(MstGrammar(mode)).Concat(MplsGrammar(mode)).Concat(DiscoveryGrammar(mode)).Concat(mode==2?new[]{new[]{"logging","host","<ipv4>"},new[]{"no","logging","host","<ipv4>"},new[]{"logging","trap","<severity>"},new[]{"no","logging","trap"}}:Array.Empty<string[]>()).Concat(EigrpControlsGrammar(mode)).Concat(AuthenticationGrammar(mode)).Concat(NatGrammar(mode)).Concat(Nat64Grammar(mode)).Concat(GatewayGrammar(mode)).Concat(AccessGrammar(mode)).Concat(SwitchAclGrammar(mode)).Concat(SwitchSecurityGrammar(mode)).Concat(RoutingFeatureGrammar(mode)).Concat(RedistributionGrammar(mode)).Concat(ManagementGrammar(mode)).Concat(DhcpGrammar(mode)).Concat(HostGrammar(mode)).Concat(allowed.Select(x => new[]{"do"}.Concat(x).ToArray())).ToArray();
        }
        private static string[] Words(string s) => s.Split(' ',StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        private static bool Parameter(string s) => s.StartsWith("<",StringComparison.Ordinal);
        private static bool Match(string entered,string full) => full.StartsWith(entered,StringComparison.OrdinalIgnoreCase);
        // Resolve from left to right so an exact keyword wins before examining
        // later arguments. "do missing" must not become "domain-name missing".
        private static List<string[]> MatchKeywordPrefix(IEnumerable<string[]> grammar,string[] words,int count)
        {
            var rules=grammar.ToList();
            for(int i=0;i<count;i++)
            {
                int position=i;
                rules=rules.Where(rule=>rule.Length>position &&
                    (Parameter(rule[position]) || Match(words[position],rule[position]))).ToList();
                var exact=rules.Where(rule=>!Parameter(rule[position]) &&
                    string.Equals(words[position],rule[position],StringComparison.OrdinalIgnoreCase)).ToList();
                if(exact.Count>0)rules=exact;
                else if (position > 0 && Match(words[position - 1], "router") &&
                    Match(words[position], "ospf") &&
                    rules.Any(rule => rule[position] == "ospf") &&
                    rules.Any(rule => rule[position] == "ospfv3"))
                {
                    // Preserve established IPv4 OSPF abbreviations such as "router os".
                    rules = rules.Where(rule => rule[position] == "ospf").ToList();
                }
                else
                {
                    // A keyword abbreviation wins over a free-form argument at
                    // the same position, just as the full keyword does.
                    var keywords=rules.Where(rule=>!Parameter(rule[position])).ToList();
                    if(keywords.Count>0&&rules.Select(rule=>string.Join(" ",rule.Take(position))).Distinct(StringComparer.OrdinalIgnoreCase).Count()==1)rules=keywords;
                }
            }
            return rules;
        }
        // All supported configuration submodes have global configuration as their parent.
        // Keep ownership for dispatch; sibling-specific commands are not inherited.
        private IEnumerable<int> CommandModes()
        {
            yield return _mode;
            if(_mode==19)yield return 18;
            if (_mode == Ospfv3VirtualLinkMode) yield return Ospfv3Mode;
            if (_mode > 2) yield return 2;
        }
        private IEnumerable<(int Mode, string[] Rule)> CommandRules()
        {
            foreach(int mode in CommandModes())
                foreach(var rule in GrammarForMode(mode))
                    yield return (mode,rule);
        }
        private string[] Candidates(string typed, bool trailingSpace)
        {
            var words=Words(typed);
            var prefixCount=trailingSpace ? words.Length : Math.Max(0,words.Length-1);
            var partial=trailingSpace ? "" : words.LastOrDefault() ?? "";
            var matches=MatchKeywordPrefix(CommandRules().Select(x=>x.Rule),words,words.Length).Where(rule=>rule.Length>prefixCount);
            var options=new List<string>();
            foreach(var rule in matches)
            {
                var token=rule[prefixCount];
                if(token=="<interface>") options.AddRange(InterfaceOptions(partial));
                else options.Add(token);
            }
            return options.Distinct(StringComparer.OrdinalIgnoreCase).OrderBy(x=>x).ToArray();
        }
        private string[] InterfaceOptions(string input)
        {
            var ports=(_device.Interfaces ?? new List<string>()).ToList();
            ports.AddRange(_state.Running.Keys.Where(TopologyVlans.Subinterface));
            if(_device.Kind=="Router"&&input.Contains('.'))
            {
                var parts=input.Split('.');
                if(parts.Length==2&&int.TryParse(parts[1],out int sub)&&sub>0&&sub<=4094)
                    ports.AddRange((_device.Interfaces??new()).Where(p=>p.Contains("Ethernet",StringComparison.OrdinalIgnoreCase)).Where(p=>InterfaceNameMatches(p, parts[0])).Select(p=>p+"."+sub));
            }
            ports.AddRange(_state.Running.Keys.Where(p => p.StartsWith("Loopback",StringComparison.OrdinalIgnoreCase)));
            if (_device.Kind == "Router" && !IsNxos)
            {
                ports.AddRange(_state.Running.Keys.Where(TopologyGre.IsTunnel));
                if (TopologyGre.IsTunnel(input)) ports.Add("Tunnel" + int.Parse(input.AsSpan(6)));
            }
            var loopName = input.StartsWith("loopback",StringComparison.OrdinalIgnoreCase) ? input.Substring(8)
                : input.StartsWith("lo",StringComparison.OrdinalIgnoreCase) ? input.Substring(2) : null;
            if(loopName != null && loopName.Length>0 && int.TryParse(loopName,out var loopId) && loopId>=0 && loopId<=2147483647)
                ports.Add("Loopback"+loopId);
            if (IsSwitch)
            {
                ports.AddRange(_state.Running.Keys.Where(port => TopologyEtherChannel.GroupNumber(port, out _)));
                if (TopologyEtherChannel.GroupNumber(input, out int group)) return new[] { "Port-channel" + group };
                foreach (int id in _state.Vlans.Keys) ports.Add("Vlan" + id);
                ports.AddRange(_state.Running.Keys.Where(x => x.StartsWith("Vlan", StringComparison.OrdinalIgnoreCase)));
                if (input.StartsWith("vlan",StringComparison.OrdinalIgnoreCase) ||
                    (input.Length>0 && input.StartsWith("v",StringComparison.OrdinalIgnoreCase)))
                {
                    if (int.TryParse(input.StartsWith("vlan",StringComparison.OrdinalIgnoreCase) ? input.Substring(4) : input.Substring(1),out var requested)
                        && requested>=1 && requested<=4094) ports.Add("Vlan"+requested);
                }
            }
            if (_device.Kind == "Router" && InterfaceNameMatches("Vlan1", input))
                ports.Add("Vlan1");
            var distinct = ports.Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
            var exact = distinct.Where(port => port.Equals(input, StringComparison.OrdinalIgnoreCase)).ToArray();
            if (exact.Length > 0) return exact;
            var abbreviated = distinct.Where(port => InterfaceNameMatches(port, input)).ToArray();
            if (abbreviated.Length > 0) return abbreviated;
            return distinct.Where(port => InterfaceNameMatches(port, input, allowPartialNumber: true)).ToArray();
        }

        internal static bool InterfaceNameMatches(string port, string input, bool allowPartialNumber = false)
        {
            const StringComparison comparison = StringComparison.OrdinalIgnoreCase;
            if (port.Equals(input, comparison) || Alias(port).Equals(input, comparison)) return true;
            int inputNumber = input.IndexOfAny("0123456789".ToCharArray());
            if (inputNumber < 0) return allowPartialNumber &&
                (port.StartsWith(input, comparison) || Alias(port).StartsWith(input, comparison));
            int portNumber = port.IndexOfAny("0123456789".ToCharArray());
            if (inputNumber == 0 || portNumber < 0 || !port[..portNumber].StartsWith(input[..inputNumber], comparison))
                return false;
            return allowPartialNumber ? port[portNumber..].StartsWith(input[inputNumber..], comparison)
                : port[portNumber..].Equals(input[inputNumber..], comparison);
        }
        internal static string Alias(string name)
        {
            foreach(var p in new[]{("TenGigabitEthernet","Te"),("GigabitEthernet","G"),("FastEthernet","F"),("Serial","Se"),("Ethernet","Eth")})
                if(name.StartsWith(p.Item1,StringComparison.OrdinalIgnoreCase))return p.Item2+name.Substring(p.Item1.Length);
            return name;
        }
        private static string SwitchShowDescription(string option) => option switch
        {
            "aaa" => "Display AAA method lists and accounting",
            "access-list" or "access-lists" => "Display access control lists",
            "arp" => "Display the IPv4 ARP cache",
            "bfd" => "Display Bidirectional Forwarding Detection sessions",
            "bgp" => "Display BGP neighbors and routes",
            "cdp" => "Display Cisco Discovery Protocol information",
            "clns" => "Display CLNS and IS-IS information",
            "clock" => "Display the simulated system clock",
            "controllers" => "Display interface controller information",
            "crypto" => "Display cryptographic settings and sessions",
            "dhcp" => "Display DHCP client information",
            "dot1x" => "Display wired 802.1X authentication state",
            "dmvpn" => "Display Dynamic Multipoint VPN peers",
            "eigrp" => "Display EIGRP protocol information",
            "etherchannel" => "Display EtherChannel groups and members",
            "feature" => "Display feature status",
            "flash" or "flash:" => "List files in flash storage",
            "flow" => "Display flow monitors and cache entries",
            "glbp" => "Display Gateway Load Balancing Protocol status",
            "hosts" => "Display hostname resolution settings and entries",
            "interface" or "interfaces" => "Display interface status and configuration",
            "ip" => "Display IPv4 protocol and configuration information",
            "ipv6" => "Display IPv6 protocol and configuration information",
            "isis" => "Display IS-IS protocol information",
            "key" => "Display authentication key chains",
            "lldp" => "Display Link Layer Discovery Protocol information",
            "logging" => "Display logging settings and recorded messages",
            "mac" or "mac-address-table" => "Display MAC address information",
            "monitor" => "Display configured SPAN monitoring sessions",
            "mpls" => "Display MPLS labels and LDP neighbors",
            "nat" => "Display network address translation information",
            "nat64" => "Display IPv6-to-IPv4 translation information",
            "ntp" => "Display Network Time Protocol status and associations",
            "ospfv3" => "Display OSPFv3 protocol information",
            "policy-map" => "Display service policy information and counters",
            "port-security" => "Display secure port settings and violations",
            "ptp" => "Display Precision Time Protocol clocks and ports",
            "route" => "Display routing information",
            "route-map" => "Display configured route maps",
            "run" or "running-config" => "Display the active configuration",
            "snmp" => "Display SNMP configuration and status",
            "spanning-tree" => "Display spanning-tree topology and port state",
            "ssh" => "Display Secure Shell status",
            "standby" => "Display Hot Standby Router Protocol status",
            "startup-config" => "Display the saved startup configuration",
            "track" => "Display tracked object status",
            "tunnel" => "Display tunnel status",
            "users" => "Display active terminal sessions",
            "version" => "Display system hardware and software information",
            "vlan" => "Display VLAN configuration and port membership",
            "vrrp" => "Display Virtual Router Redundancy Protocol status",
            "yang-management" => "Display NETCONF and RESTCONF service status",
            _ => ""
        };

        private static string DescribeHelpCommand(string command, int mode) => command switch
        {
            "enable" when mode >= 2 => "Configure privileged EXEC authentication",
            "ip" when mode < 2 => "Run IPv4 operational commands",
            "ipv6" when mode < 2 => "Run IPv6 operational commands",
            "enable" => "Enter privileged EXEC mode",
            "disable" => "Return to user EXEC mode",
            "exit" => "Leave the current CLI mode",
            "logout" => "Close the console session",
            "ping" => "Test reachability with ICMP echo requests",
            "show" => "Display system and protocol information",
            "ssh" => "Open an SSH client session",
            "telnet" => "Open a Telnet client session",
            "traceroute" => "Trace the path to a destination",
            "clear" => "Reset operational state or counters",
            "clock" => "Manage the device clock",
            "configure" => "Enter configuration mode",
            "copy" => "Copy a configuration",
            "debug" => "Enable diagnostic output",
            "delete" => "Delete a simulated configuration file",
            "erase" => "Erase saved configuration",
            "no" => "Negate a command or reset a setting",
            "reload" => "Restart the simulated device",
            "simulate" => "Trigger a simulated event",
            "terminal" => "Set terminal session options",
            "test" => "Run a diagnostic test",
            "undebug" => "Disable diagnostic output",
            "write" => "Save or display the running configuration",
            "aaa" => "Configure authentication, authorization, and accounting",
            "access-list" => "Add or remove access list entries",
            "banner" => "Configure a login message",
            "cdp" => "Configure Cisco Discovery Protocol",
            "class-map" => "Define traffic classification rules",
            "control-plane" => "Configure control-plane policy",
            "crypto" => "Configure cryptographic settings",
            "do" => "Run an EXEC command from configuration mode",
            "end" => "Return to privileged EXEC mode",
            "flow" => "Configure flow monitoring",
            "hostname" => "Set the device hostname",
            "interface" => "Select an interface to configure",
            "ip" => "Configure IPv4 features",
            "ipv6" => "Configure IPv6 features",
            "key" => "Configure key chains",
            "line" => "Configure console or remote access lines",
            "lldp" => "Configure Link Layer Discovery Protocol",
            "logging" => "Configure system logging",
            "nat64" => "Configure IPv6-to-IPv4 translation",
            "netconf-yang" => "Configure the NETCONF service",
            "ntp" => "Configure Network Time Protocol",
            "policy-map" => "Configure traffic policy actions",
            "ptp" => "Configure Precision Time Protocol",
            "radius-server" => "Configure RADIUS servers",
            "restconf" => "Configure the RESTCONF service",
            "route-map" => "Configure routing policy",
            "router" => "Configure a routing process",
            "service" => "Configure device services",
            "snmp-server" => "Configure SNMP",
            "tacacs-server" => "Configure TACACS+ servers",
            "track" => "Configure object tracking",
            "username" => "Configure a local user",
            "vlan" => "Configure a VLAN",
            "spanning-tree" => "Configure loop prevention for switched links",
            "description" => "Set the interface description",
            "shutdown" => "Administratively disable the interface",
            "switchport" => "Configure Layer 2 port settings",
            "network" => "Select networks for the routing process",
            "redistribute" => "Import routes from another source",
            "passive-interface" => "Suppress routing updates or adjacencies on an interface",
            "permit" => "Allow matching traffic",
            "deny" => "Reject matching traffic",
            "vrf" => "Configure a virtual routing instance",
            "mac" => "Configure MAC settings",
            "mac-address-table" => "Configure the MAC address table",
            "port-channel" => "Configure a link aggregation group",
            "monitor" => "Configure traffic monitoring",
            "encapsulation" => "Set interface encapsulation",
            "bandwidth" => "Set the interface bandwidth metric",
            "speed" => "Set the interface link speed",
            "duplex" => "Set the interface duplex mode",
            "channel-group" => "Assign a port to a link aggregation group",
            "router-id" => "Set the routing process identifier",
            "standby" => "Configure HSRP",
            "vrrp" => "Configure VRRP",
            "glbp" => "Configure GLBP",
            "mpls" => "Configure MPLS",
            "bfd" => "Configure Bidirectional Forwarding Detection",
            "isis" => "Configure IS-IS",
            "remark" => "Add an access list comment",
            "neighbor" => "Configure a routing neighbor",
            "address-family" => "Enter an address-family configuration mode",
            _ => ""
        };

        private string DescribeContextHelp(string typed, string output)
        {
            var lines = output.Split('\n');
            var words = Words(typed);
            int length = typed.Length > 0 && char.IsWhiteSpace(typed[^1]) ? words.Length : Math.Max(0, words.Length - 1);
            var context = words.Take(length).Select(word => word.ToLowerInvariant()).ToArray();
            if (context.FirstOrDefault() == "do") context = context[1..];
            var path = string.Join(" ", context);
            int width = lines.Where(line => line.StartsWith("  ", StringComparison.Ordinal))
                .Select(line => line.Trim()).Where(line => line.Length > 0 && !line.Any(char.IsWhiteSpace))
                .Select(line => line.Length).DefaultIfEmpty().Max() + 3;
            for (int i = 0; i < lines.Length; i++)
            {
                if (!lines[i].StartsWith("  ", StringComparison.Ordinal)) continue;
                var token = lines[i].Trim();
                if (token.Length == 0 || token == "<cr>" || token.Any(char.IsWhiteSpace)) continue;
                lines[i] = "  " + token.PadRight(width) + DescribeHelpOption(path, token);
            }
            return string.Join("\n", lines);
        }

        private string DescribeHelpOption(string path, string token)
        {
            string option = token.ToLowerInvariant();
            if (path.Length == 0 && DescribeHelpCommand(option, _mode) is { Length: > 0 } command)
                return command;
            if (path == "show" && SwitchShowDescription(option) is { Length: > 0 } show)
                return show;
            return (path, option) switch
            {
                ("aaa", "accounting") => "Configure accounting method lists",
                ("aaa", "authentication") => "Configure authentication method lists",
                ("aaa", "authorization") => "Configure authorization method lists",
                ("aaa", "new-model") => "Enable AAA services",
                ("show ntp", "associations") => "Display NTP peers and synchronization details",
                ("show ntp", "status") => "Display the local NTP synchronization status",
                ("show ptp", "clock") => "Display the local PTP clock",
                ("show ptp", "port") => "Display PTP port state",
                ("show cdp" or "show lldp", "entry") => "Display information for a named neighbor",
                ("show cdp" or "show lldp", "interface") => "Display protocol settings on local interfaces",
                ("show cdp" or "show lldp", "neighbors") => "Display discovered neighbors",
                ("show cdp" or "show lldp", "traffic") => "Display protocol packet counters",
                ("show cdp neighbors" or "show lldp neighbors", "detail") => "Include detailed neighbor information",
                ("ping" or "traceroute", "ipv6") => "Use IPv6 for the test",
                ("ssh", "-l") => "Specify the remote login username",
                (_, "<destination>") => "Enter the destination address or hostname",
                (_, "<interface>") => "Enter an interface name",
                (_, "<name>") => "Enter a name",
                (_, "<vlan>") => "Enter a VLAN ID",
                (_, "<as>") => "Enter an autonomous system number",
                (_, "<process>") => "Enter a routing process ID",
                (_, "<prefix>") => "Enter a network prefix",
                (_, "<mask>") => "Enter a subnet mask",
                (_, "include") when path.Contains('|') => "Display lines that match the expression",
                (_, "exclude") when path.Contains('|') => "Omit lines that match the expression",
                (_, "begin") when path.Contains('|') => "Start output at the first matching line",
                (_, "section") when path.Contains('|') => "Display matching sections",
                _ when token.StartsWith('<') && token.EndsWith('>') =>
                    $"Enter the {token[1..^1].Replace('-', ' ')} value for '{path}'",
                _ when path.StartsWith("no ", StringComparison.Ordinal) => $"Remove or reset '{path[3..]} {token}'",
                _ when path.StartsWith("show ", StringComparison.Ordinal) => $"Display '{path[5..]} {token}' information",
                _ when path.Length == 0 => $"Run the '{token}' command in this mode",
                _ => $"Use '{token}' with '{path}'"
            };
        }

        public string Help(string typed) => DescribeContextHelp(typed, HelpCore(typed));

        private string HelpCore(string typed)
        {
            if(IsAsa && !typed.Contains('|'))return string.Join("\n",AsaCandidates(typed,typed.EndsWith(' ')).Select(x=>"  "+x));
            int pipe=typed.IndexOf('|');
            if(pipe>=0)
            {
                var tail=typed[(pipe+1)..].TrimStart();
                if(tail.Contains(' '))return "  LINE  Case-sensitive regular expression";
                return string.Join("\n",new[]{"include","exclude","begin","section"}.Where(x=>x.StartsWith(tail,StringComparison.OrdinalIgnoreCase)).Select(x=>"  "+x));
            }
            if (string.IsNullOrWhiteSpace(typed))
            {
                var commands = GrammarForMode(_mode).Select(rule => rule[0])
                    .Distinct(StringComparer.OrdinalIgnoreCase).OrderBy(command => command, StringComparer.OrdinalIgnoreCase).ToArray();
                if (commands.Length == 0) return "% No matching commands.";
                int width = commands.Max(command => command.Length) + 3;
                return string.Join("\n", commands.Select(command =>
                {
                    string description = DescribeHelpCommand(command, _mode);
                    return "  " + (description.Length == 0 ? command : command.PadRight(width) + description);
                }));
            }


            // ? immediately after a token displays completions; ? following whitespace displays next-token choices.
            var words = Words(typed);
            int pingIndex = _mode >= 2 ? 1 : 0;
            if (typed.EndsWith(' ') && words.Length == pingIndex + 2 &&
                Resolve(typed, out _, out _) is { } pingTokens && pingTokens[pingIndex] == "ping")
                return string.Join("\n", TopologyPingOptions.Keywords.Append("<cr>").Select(option => "  " + option));
            var list=Candidates(typed,typed.EndsWith(' '));
            var context = words.Take(typed.EndsWith(' ') ? words.Length : Math.Max(0, words.Length - 1)).ToArray();
            if (context.FirstOrDefault() == "do") context = context[1..];
            if (IsSwitch && context.Length == 1 && Match(context[0], "show") && list.Length > 0)
            {
                int width = list.Max(option => option.Length) + 2;
                return string.Join("\n", list.Select(option =>
                {
                    string description = SwitchShowDescription(option);
                    return description.Length == 0 ? "  " + option : "  " + option.PadRight(width) + description;
                }));
            }
            if (context.Length >= 2 && Match(context[0], "show") &&
                context[1].Equals("bgp", StringComparison.OrdinalIgnoreCase) && list.Length > 0)
            {
                var choices = list.AsEnumerable();
                if (typed.EndsWith(' ') && Resolve(typed, out _, out _) != null) choices = choices.Append("<cr>");
                return string.Join("\n", choices.Select(BgpHelpLine));
            }
            if (context.Length >= 2 && Match(context[0], "show") && context[1].Equals("ipv6", StringComparison.OrdinalIgnoreCase) &&
                (context.Length == 2 || Match(context[2], "interface") || Match(context[2], "neighbors") || Match(context[2], "cef") || Match(context[2], "traffic")) && list.Length > 0)
            {
                var choices = list.AsEnumerable();
                if (typed.EndsWith(' ') && Resolve(typed, out _, out _) != null) choices = choices.Append("<cr>");
                return string.Join("\n", choices.Select(Ipv6HelpLine));
            }
            if(list.Length==0 && Words(typed).Length>0)
            {
                var result=Resolve(typed,out var error,out _);
                if(result!=null && error==null) return "<cr>";
                return "% Unrecognized or unavailable command at this position.";
            }
            if (_mode == 13 && !IsNxos && words.Length > 0 &&
                "is-type".StartsWith(words[0], StringComparison.OrdinalIgnoreCase) &&
                (words.Length == 1 && typed.EndsWith(' ') || words.Length == 2 && !typed.EndsWith(' ')))
                return string.Join("\n", list.Select(option => option switch
                {
                    "level-1" => "  level-1       Act as a station router only",
                    "level-1-2" => "  level-1-2     Act as both a station router and an area router",
                    "level-2-only" => "  level-2-only  Act as an area router only",
                    _ => "  " + option
                }));
            return list.Length==0 ? "% No matching commands." : string.Join("\n",list.Select(x=>"  "+x));
        }
        public string Complete(string typed)
        {
            if(IsAsa && !typed.Contains('|'))
            {
                var candidates=AsaCandidates(typed,typed.EndsWith(' '));
                if(candidates.Length!=1 || Parameter(candidates[0]))return typed;
                var words=Words(typed).ToList();if(typed.EndsWith(' ')||words.Count==0)words.Add(candidates[0]);else words[^1]=candidates[0];return string.Join(" ",words)+" ";
            }
            int pipe=typed.IndexOf('|');
            if(pipe>=0)
            {
                var tail=typed[(pipe+1)..].TrimStart();
                if(tail.Contains(' '))return typed;
                var options=new[]{"include","exclude","begin","section"}.Where(x=>x.StartsWith(tail,StringComparison.OrdinalIgnoreCase)).ToArray();
                return options.Length==1?typed[..(pipe+1)]+" "+options[0]+" ":typed;
            }
            var trailing=typed.EndsWith(' ');
            var list=Candidates(typed,trailing);
            if(list.Length!=1 || Parameter(list[0]))return typed;
            var parts=Words(typed).ToList();
            if(trailing)parts.Add(list[0]);else if(parts.Count>0)parts[^1]=list[0];else parts.Add(list[0]);
            return string.Join(" ",parts)+" ";
        }
        internal int? InvalidCommandOffset { get; private set; }

        private void LocateInvalidCommand(string input)
        {
            var words = Words(input);
            var rules = CommandRules().Select(entry => entry.Rule).ToArray();
            int offset = 0;
            for (int index = 0; index < words.Length; index++)
            {
                offset = input.IndexOf(words[index], offset, StringComparison.Ordinal);
                if (offset < 0) return;
                if (MatchKeywordPrefix(rules, words, index + 1).Count == 0)
                {
                    InvalidCommandOffset = offset;
                    return;
                }
                offset += words[index].Length;
            }
        }

        private string[]? Resolve(string input,out string? error,out int commandMode)
        {
            error=null;
            commandMode=_mode;
            var words=Words(input);
            if(words.Length==0)return Array.Empty<string>();
            // Normalize IOS two-word logical tunnel names in mode-changing commands.
            int interfaceIndex = words[0].Equals("no", StringComparison.OrdinalIgnoreCase) ? 1 : 0;
            if (words.Length == interfaceIndex + 3 && Match(words[interfaceIndex], "interface") &&
                words[interfaceIndex + 1].Equals("tunnel", StringComparison.OrdinalIgnoreCase) &&
                TopologyGre.IsTunnel("Tunnel" + words[interfaceIndex + 2]))
                words = words.Take(interfaceIndex + 1).Append("Tunnel" + words[interfaceIndex + 2]).ToArray();
            // Parse a variable-length ping tail after resolving the normal EXEC or do prefix.
            int pingIndex = _mode >= 2 ? 1 : 0;
            if (words.Length > pingIndex + 1 && "ping".StartsWith(words[pingIndex], StringComparison.OrdinalIgnoreCase))
            {
                int destinationIndex = pingIndex + 1;
                if (words.Length > destinationIndex + 1 && words[destinationIndex].Equals("ip", StringComparison.OrdinalIgnoreCase))
                    destinationIndex++;
                if (words.Length > pingIndex + 2)
                {
                    var prefix = Resolve(string.Join(" ", words.Take(pingIndex + 1).Append(words[destinationIndex])), out _, out commandMode);
                    if (prefix != null && prefix[pingIndex] == "ping")
                        return prefix.Concat(words.Skip(destinationIndex + 1)).ToArray();
                }
            }
            var rules=CommandRules().ToList();
            // Exact keywords win across the hierarchy: "router rip" must not be
            // interpreted as an abbreviated local "router-id" with argument "rip".
            var matches=MatchKeywordPrefix(rules.Select(x=>x.Rule),words,words.Length).Where(rule=>rule.Length==words.Length).ToList();
            if(matches.Count==0){error="% Invalid input detected or incomplete command.";return null;}
            var unique=matches.Select(x=>string.Join(" ",x)).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
            if(unique.Length>1){error="% Ambiguous command: "+input;return null;}
            // Identical shared rules (exit/end/do) belong to the current mode first.
            var selected=matches[0];
            commandMode=rules.First(x=>ReferenceEquals(x.Rule,selected)).Mode;
            return selected.Select((word,i)=>Parameter(word)?words[i]:word).ToArray();
        }
        internal bool TryLivePingArguments(string command,out string address,out int count)
        {
            bool valid = TryLivePingArguments(command, out address, out TopologyPingOptions options, out _);
            count = options.Count;
            return valid;
        }
        internal bool TryLivePingArguments(string command, out string address, out TopologyPingOptions options, out string source, bool allowRoutedDns = false)
        {
            address = source = "";
            options = TopologyPingOptions.Default;
            if (IsAsa) return false;
            var tokens = Resolve(command, out _, out _);
            int index = _mode >= 2 ? 1 : 0;
            if (tokens == null || tokens.Length < index + 2 || tokens[index] != "ping" ||
                (index == 1 && tokens[0] != "do")) return false;
            if (!TopologyPingOptions.TryParse(tokens[(index + 2)..], out options, out _) ||
                !options.TrySource(_device, _topology, out _, out source)) return false;
            string destination=tokens[index+1];
            if(ResolveDestination(destination,out address,out _))return true;
            if(!allowRoutedDns||!CanUseRoutedDns(destination))return false;
            address=destination;
            return true;
        }
        private bool CanUseRoutedDns(string destination) =>
            _topology!=null&&_state.DomainLookupEnabled&&TopologyHostResolver.Name(destination,out _)&&
            TopologyCloudHost.External(_topology,TopologyDhcpServer.Dns(_device))&&TopologyCloudBridge.RoutingConfigured(_topology);
        internal async System.Threading.Tasks.Task<(string Address,string Error)> ResolveLivePingAsync(string destination,System.Threading.CancellationToken token)
        {
            if(ResolveDestination(destination,out string address,out string error))return (address,"");
            if(!CanUseRoutedDns(destination))return ("",error);
            string server=TopologyDhcpServer.Dns(_device);
            var reply=await TopologyCloudBridge.RoutedDnsAsync(_topology!,_device,destination,server,token);
            if(!reply.Success&&reply.Status is ("NXDOMAIN" or "NOERROR")&&!destination.Contains('.')&&TopologyHostResolver.Name(_state.Management.DomainName,out string domain))
                reply=await TopologyCloudBridge.RoutedDnsAsync(_topology!,_device,destination+"."+domain,server,token);
            if(reply.Success&&reply.Values is {Length:>0})return (reply.Values[0],"");
            string status=reply.Handled?(reply.Status=="NOERROR"?"No IPv4 answer.":reply.Status):"Routed Ethernet DNS unavailable.";
            return ("",$"DNS lookup via {server} failed: {status}");
        }
        internal bool TryLiveTraceArguments(string command,out string address)
        {
            address="";if(_topology==null||!TopologyCloudBridge.RoutingConfigured(_topology))return false;
            var tokens=Resolve(command,out _,out _);if(tokens==null)return false;
            if(_mode>=2){if(tokens.Length<2||tokens[0]!="do")return false;tokens=tokens.Skip(1).ToArray();}
            return tokens.Length==2&&tokens[0]=="traceroute"&&ResolveDestination(tokens[1],out address,out _);
        }
        internal System.Threading.Tasks.Task<string> RoutedTraceAsync(string address,System.Threading.CancellationToken token,Action<string> line)=>
            TopologyCloudBridge.RoutedTraceAsync(_topology!,_device,address,false,token,line);
        internal bool CanStartLivePing => _mode==0 || _mode==1;
        internal bool PhysicalPingConfigured=>_topology!=null&&TopologyCloudPhysicalDhcp.Configured(_topology)&&TopologyDhcpServer.ClientPorts(_device).Any(p=>_state.Running.GetValueOrDefault(p)?.DhcpEnabled==true);
        internal async System.Threading.Tasks.Task<TopologyCloudResult> ProbePingAsync(string destination, System.Threading.CancellationToken token, TopologyPingOptions? options = null)
        {
            options ??= TopologyPingOptions.Default;
            if (!TopologyStaticRouting.ParseIp(destination,out _) && CanUseRoutedDns(destination))
            {
                var resolved=await ResolveLivePingAsync(destination,token);
                if(resolved.Address.Length==0)return new(true,false,resolved.Error,Origin:"routed Ethernet bridge");
                destination=resolved.Address;
            }
            if (_topology != null)
            {
                var routed = await TopologyCloudBridge.RoutedPingAsync(_topology, _device, destination, token, options);
                if (routed.Handled) return routed;
                if (!options.NeedsRoutedBridge)
                {
                    var result = await TopologyCloudPhysicalDhcp.Flow(_topology, _device, destination, null, token);
                    if (result.Handled) return result;
                }
                else if (TopologyCloudPhysicalDhcp.Configured(_topology) && TopologyCloudHost.External(_topology, destination))
                    return new(true, false, "Extended IPv4 ping options require routed Ethernet transport.", Origin: "physical Ethernet");
            }
            return TopologyPingSimulator.Probe(_device, _topology, destination, options);
        }
        internal bool ProbePing(string destination)
        {
            return TopologyPingSimulator.Ping(_device,_topology,destination)
                .Contains("Success rate is 100 percent",StringComparison.Ordinal);
        }
        internal void ObservePingProbe(string destination,bool success,long probeId=0)
        {
            if(_topology!=null)TopologyStaticRouting.ObservePingProbe(_device,_topology,destination,success,probeId);
        }
        public string Execute(string input)
        {
            InvalidCommandOffset = null;
            if(!_device.PoweredOn)return "% Device is powered off.";
            if(BootInProgress || _state.IsBooting)return "% Device is booting.";
            if(IsNxos)_state.IpRouting=true;
            if(_topology!=null)TopologySyslog.Tick(_topology);
            if(IsNxos && !AwaitingPassword && !AwaitingMotdBanner && !AwaitingConfirmation && PrepareNxos(ref input,out var nxosResponse))return nxosResponse;
            int previousMode=_mode;
            string response=ExecuteShowPipeline(input);
            if(_topology!=null)TopologySyslog.Tick(_topology);
            // Validation failures must not move the caller out of its configuration context.
            if(response.StartsWith('%'))_mode=previousMode;
            return response;
        }
        private string ExecuteCore(string input)
        {
            if(IsAsa && !AwaitingPassword && !AwaitingMotdBanner && !AwaitingConfirmation)return ExecuteAsa(input.Trim());
            return ExecuteIosCore(input);
        }
        private bool KnownIpv4Vrf(string name) =>
            _state.Running.Values.Any(port => port.Vrf.Equals(name, StringComparison.OrdinalIgnoreCase)) ||
            _state.StaticRoutes.Any(route => route.Vrf.Equals(name, StringComparison.OrdinalIgnoreCase));

        private bool TryIpv6Command(string input, out string response)
        {
            response = "";
            var words = Words(input.ToLowerInvariant());
            bool remove = words.FirstOrDefault() == "no";
            if (remove) words = words.Skip(1).ToArray();
            int configMode = _mode;
            if (_mode >= 2 && words.Length > 0 && Match(words[0], "ipv6"))
            {
                var resolved = Resolve(input, out _, out configMode);
                if (resolved == null) return false;
                words = resolved.Skip(remove ? 1 : 0).ToArray();
            }
            if (configMode == 2 && (_device.Kind == "Router" || IsNxos) &&
                words.Length >= 4 && words[0] == "ipv6" && words[1] == "route")
            {
                bool scopedRoute = words[2] == "vrf";
                string vrf = scopedRoute ? words[3] : "";
                int prefixIndex = scopedRoute ? 4 : 2;
                if (scopedRoute && (vrf.Length > 64 || vrf.Any(ch => !char.IsLetterOrDigit(ch) && ch != '-' && ch != '_')))
                { response = "% Invalid IPv6 VRF name."; return true; }
                if (!TopologyIpv6StaticForwarding.Prefix(words[prefixIndex], out var prefix))
                {
                    response = "% Expected an IPv6 destination prefix.";
                    return true;
                }
                var arguments = words.Skip(prefixIndex + 1).ToList();
                if (arguments.Count > 1 && arguments[0] == "tunnel" && int.TryParse(arguments[1], out int tunnel) && tunnel >= 0)
                {
                    arguments[0] = $"Tunnel{tunnel}";
                    arguments.RemoveAt(1);
                }
                int distance = 1;
                bool hasDistance = arguments.Count > 1 && int.TryParse(arguments[^1], out distance);
                if (hasDistance)
                {
                    if (distance is < 1 or > 254)
                    { response = "% Administrative distance must be 1 through 254."; return true; }
                    arguments.RemoveAt(arguments.Count - 1);
                }
                else distance = 1;
                string nextHop = "", port = "";
                if (arguments.Count == 1 && TopologyIpv6StaticForwarding.StaticNextHop(arguments[0], out var global))
                {
                    if (global.IsIPv6LinkLocal)
                    { response = "% Specify an exit interface for a link-local next hop."; return true; }
                    nextHop = global.ToString();
                }
                else if (arguments.Count is 1 or 2 && InterfaceOptions(arguments[0]) is [var exit] &&
                    !exit.StartsWith("Loopback", StringComparison.OrdinalIgnoreCase))
                {
                    port = exit;
                    if (arguments.Count == 2)
                    {
                        if (!TopologyIpv6StaticForwarding.StaticNextHop(arguments[1], out var scoped))
                        { response = "% Expected a unicast IPv6 next hop."; return true; }
                        nextHop = scoped.ToString();
                    }
                }
                else
                { response = "% Expected an IPv6 next hop or exit interface."; return true; }

                var routes = _state.RoutingFeatures.Ipv6StaticRoutes;
                // Preserve the original representation of interface-only routes in existing topology files.
                var route = nextHop.Length == 0 ? new TopologyIpv6StaticRoute(prefix, port, Distance: distance, Vrf: vrf)
                    : new TopologyIpv6StaticRoute(prefix, nextHop, port, distance, vrf);
                if (remove) routes.RemoveAll(existing => existing.Prefix == route.Prefix &&
                    existing.NextHop == route.NextHop && existing.ExitInterface == route.ExitInterface &&
                    existing.Vrf.Equals(vrf, StringComparison.OrdinalIgnoreCase) &&
                    (!hasDistance || existing.Distance == distance));
                else if (!routes.Contains(route)) routes.Add(route);
                _mode = configMode;
                ConfigurationChanged?.Invoke();
                return true;
            }
            if (configMode == 2 && !IsNxos && words.SequenceEqual(new[] { "ipv6", "unicast-routing" }))
            {
                _state.Ipv6UnicastRouting = !remove;
                _mode = configMode;
                ConfigurationChanged?.Invoke();
                return true;
            }
            if (_mode == 3 && words.FirstOrDefault() == "ipv6" &&
                _state.Running.TryGetValue(_iface, out var iface))
            {
                if (!IsNxos && _device.Kind == "Router" &&
                    words.SequenceEqual(new[] { "ipv6", "nd", "ra", "suppress", "all" }))
                    iface.Ipv6SuppressRa = !remove;
                else if (!IsNxos && _device.Kind == "Router" &&
                    words.SequenceEqual(new[] { "ipv6", "nd", "other-config-flag" }))
                    iface.Ipv6OtherConfig = !remove;
                else if (!IsNxos && _device.Kind == "Router" &&
                    words.SequenceEqual(new[] { "ipv6", "nd", "managed-config-flag" }))
                    iface.Ipv6ManagedConfig = !remove;
                else if (!IsNxos && _device.Kind == "Router" && words.Length == (remove ? 3 : 5) &&
                    words[1] == "dhcp" && words[2] == "address-range")
                {
                    if (remove)
                        iface.Ipv6DhcpRangeStart = iface.Ipv6DhcpRangeEnd = "";
                    else if (TopologyIpv6StaticForwarding.ValidDhcpRange(iface.Ipv6Address, words[3], words[4],
                        out var first, out var last))
                    {
                        iface.Ipv6DhcpRangeStart = first.ToString();
                        iface.Ipv6DhcpRangeEnd = last.ToString();
                    }
                    else
                    {
                        response = "% Enter an ordered range of up to 4096 usable IPv6 addresses on this interface's /64.";
                        return true;
                    }
                }
                else if (!IsNxos && _device.Kind == "Router" && words.Length == (remove ? 3 : 4) && words[1] == "dhcp")
                {
                    if (words[2] == "dns-server")
                    {
                        if (remove) iface.Ipv6DhcpDnsServer = "";
                        else if (TopologyIpv6StaticForwarding.Unicast(words[3], out var dns) && !dns.IsIPv6LinkLocal)
                            iface.Ipv6DhcpDnsServer = dns.ToString();
                        else { response = "% Expected a non-link-local IPv6 unicast DNS server address."; return true; }
                    }
                    else if (words[2] == "domain-name")
                    {
                        if (remove) iface.Ipv6DhcpDomain = "";
                        else if (TopologyHostResolver.Name(words[3], out var domain)) iface.Ipv6DhcpDomain = domain;
                        else { response = "% Expected a valid DNS search domain."; return true; }
                    }
                    else return false;
                }
                else if (words.Length >= 2 && words[1] == "address")
                {
                    if (words is ["ipv6", "address", var manualAddress, "link-local"])
                    {
                        if (!IPAddress.TryParse(manualAddress, out var local) || !local.IsIPv6LinkLocal || local.ScopeId != 0)
                        {
                            response = "% Expected an unscoped IPv6 link-local address.";
                            return true;
                        }
                        if (!remove || iface.Ipv6LinkLocalAddress == local.ToString())
                        {
                            iface.Ipv6LinkLocalAddress = remove ? "" : local.ToString();
                            TopologyIpv6Neighbors.ClearPort(_device, _iface);
                        }
                    }
                    else if (remove && words.Length == 2)
                    {
                        iface.Ipv6Address = "";
                        iface.Ipv6LinkLocalAddress = "";
                        TopologyIpv6Neighbors.ClearPort(_device, _iface);
                    }
                    else if (words.Length != 3 || !TopologyIsisRouting.ParseIpv6Address(words[2], out var ip, out int length))
                    { response = "% Expected a unicast IPv6 address and prefix length."; return true; }
                    else if (!remove) iface.Ipv6Address = $"{ip}/{length}";
                    else if (iface.Ipv6Address == $"{ip}/{length}") iface.Ipv6Address = "";
                }
                else if (words.Length is 3 or 4 && words[1] == "router" && words[2] == "isis")
                {
                    string tag = words.Length == 4 ? words[3] : "";
                    if (!remove && (!iface.IsisEnabled || !iface.IsisProcessTag.Equals(tag, StringComparison.OrdinalIgnoreCase)))
                    { response = "% Enable IPv4 IS-IS with the same process tag first."; return true; }
                    if (!remove || words.Length == 3 || iface.IsisProcessTag.Equals(tag, StringComparison.OrdinalIgnoreCase))
                        iface.IsisIpv6Enabled = !remove;
                }
                else return false;
                ConfigurationChanged?.Invoke();
                return true;
            }
            if (_mode >= 2 && words.FirstOrDefault() == "do") words = words.Skip(1).ToArray();
            else if (_mode >= 2) return false;
            if (!remove && words.Length is 3 or 4 && Match(words[0], "show") &&
                Match(words[1], "ipv6") && Match(words[2], "route"))
            {
                var command = Resolve(input, out _, out _);
                if (command == null) return false;
                var show = command.Skip(_mode >= 2 ? 1 : 0).ToArray();
                if (!show.Take(3).SequenceEqual(new[] { "show", "ipv6", "route" })) return false;
                response = _topology == null ? "% Topology unavailable" : show.ElementAtOrDefault(3) switch
                {
                    "bgp" => string.Join("\n", TopologyBgpIpv6.RouteLines(_topology, _device).DefaultIfEmpty("No IPv6 BGP routes.")),
                    "rip" => TopologyRipng.ShowRoutes(_topology, _device),
                    "isis" => TopologyIsisRouting.ShowIpv6Routes(_device, _topology),
                    "ospf" or "ospfv3" => ShowOspfv3Routes(),
                    "eigrp" => ShowEigrpIpv6Routes(),
                    "static" => string.Join("\n", TopologyIpv6StaticForwarding.ShowRoutes(_topology, _device)
                        .DefaultIfEmpty("No IPv6 static routes installed.")),
                    _ => TopologyIsisRouting.ShowIpv6RoutingTable(_device, _topology)
                };
                return true;
            }
            if (!remove && words is ["show", "ipv6", "route", "vrf", var routeVrf])
            {
                response = _topology == null ? "% Topology unavailable" : TopologyIsisRouting.ShowIpv6RoutingTable(_device, _topology, routeVrf);
                return true;
            }
            if (!remove && words is ["show", "ipv6", "route", "vrf", var isisVrf, "isis"])
            {
                response = _topology == null ? "% Topology unavailable" : TopologyIsisRouting.ShowIpv6Routes(_device, _topology, isisVrf);
                return true;
            }
            if (!remove && words is ["show", "ipv6", "cef", "vrf", var cefVrf, var selector])
            {
                response = _topology == null ? "% Topology unavailable" :
                    TopologyIpv6StaticForwarding.ShowCef(_topology, _device, selector, vrf: cefVrf);
                return true;
            }
            if (!remove && words is ["ping", "vrf", var pingVrf, "ipv6", var vrfTarget] &&
                System.Net.IPAddress.TryParse(vrfTarget, out var vrfAddress) &&
                vrfAddress.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6)
            {
                bool reachable = _topology != null && TopologyIpv6StaticForwarding.Ping(_topology, _device, vrfAddress, vrf: pingVrf);
                response = reachable ? "!!!!!\nSuccess rate is 100 percent (5/5) (simulated IPv6)" :
                    ".....\nSuccess rate is 0 percent (0/5) (simulated IPv6)";
                return true;
            }
            string? ipv6Target = words switch
            {
                ["ping", var target] => target,
                ["ping", "ipv6", var target] => target,
                _ => null
            };
            if (ipv6Target != null && ipv6Target.Contains(':') &&
                System.Net.IPAddress.TryParse(ipv6Target, out var destination) &&
                destination.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6)
            {
                bool success = _topology != null && TopologyIpv6StaticForwarding.Ping(_topology, _device, destination);
                response = success ? "!!!!!\nSuccess rate is 100 percent (5/5) (simulated IPv6)" :
                    ".....\nSuccess rate is 0 percent (0/5) (simulated IPv6)";
                return true;
            }
            return false;
        }
        private string ExecuteIosCore(string input)
        {
            if (AwaitingPassword)
            {
                AwaitingPassword = false;
                if (TopologyCredential.Verify(input, _state.Management.EnableSecret)) { _mode = 1; return ""; }
                return "% Access denied.";
            }
            var raw=input.Trim();
            if(AwaitingMotdBanner)
            {
                int close=input.IndexOf(_motdDelimiter);
                if(close<0){_motdBuffer.Append(input).Append("\n");return "";}
                _motdBuffer.Append(input.Substring(0,close));
                _state.BannerMotd=_motdBuffer.ToString().TrimEnd('\n','\r');
                AwaitingMotdBanner=false;_motdBuffer.Clear();
                ConfigurationChanged?.Invoke();return "";
            }
            if (AwaitingReloadConfirmation)
            {
                AwaitingReloadConfirmation = false;
                if (raw.Length == 0 || raw.Equals("y", StringComparison.OrdinalIgnoreCase) ||
                    raw.Equals("yes", StringComparison.OrdinalIgnoreCase))
                {
                    RecordSystemMessage("%SYS-5-RELOAD: Reload requested by console. Reload Reason: Reload Command. (simulated)");
                    BootInProgress = true;
                    _state.IsBooting = true;
                    TopologyTimeSync.ResetSynchronization(_topology, _device);
                    if(_topology!=null){TopologyOspfDatabase.Reset(_topology,_device);TopologyOspfVirtualTimers.Reset(_topology,_device);TopologyBgpTimers.Reset(_topology,_device);TopologyIpSla.Reset(_topology,_device);TopologyRipRouting.Reset(_topology,_device);}
                    ConfigurationChanged?.Invoke();
                    return "Reloading simulated device...";
                }
                return "Reload cancelled.";
            }
            if (_awaitingVlanDatabaseDelete)
            {
                _awaitingVlanDatabaseDelete = false;
                if (raw.Length != 0 && !raw.Equals("y", StringComparison.OrdinalIgnoreCase) &&
                    !raw.Equals("yes", StringComparison.OrdinalIgnoreCase))
                    return "Delete cancelled.";
                _state.FlashVlans = new();
                ConfigurationChanged?.Invoke();
                return "Deleted flash:/vlan.dat.";
            }
            if (AwaitingEraseConfirmation)
            {
                AwaitingEraseConfirmation = false;
                if (raw.Length == 0 || raw.Equals("y", StringComparison.OrdinalIgnoreCase) ||
                    raw.Equals("yes", StringComparison.OrdinalIgnoreCase))
                {
                    _state.Startup.Clear();
                    _state.StartupLines.Clear();
                    _state.StartupManagement = new();
                    _state.StartupDhcp = new();
                    _state.StartupHosts.Clear();
                    if (HasIosFlash && _state.FlashVlans == null)
                        _state.FlashVlans = new(FlashVlanDatabase());
                    _state.StartupVlans.Clear();
                    _state.StartupSpanningTreePriority=null;
                    _state.StartupSpanningTreeVlanPriorities.Clear();
                    _state.StartupSpanningTreeDisabledVlans.Clear();
                    _state.StartupSpanningTreePortFastDefault = false;
                    _state.StartupSpanningTreeBpduGuardDefault = false;
                    _state.StartupSpanningTreeDisabled=false;
                    _state.StartupSpanningTreeRapid=false;
                    _state.StartupDefaultGateway = "";
                    _state.StartupSyslog = new();
                    _state.StartupIpRouting = false;
                    _state.StartupIpv6UnicastRouting = false;
                    _state.StartupHostDnsServer = "";
                    _state.StartupDomainLookupEnabled = true;
                    _state.StartupStaticRoutes.Clear();
                    _state.StartupRipEnabled=false;_state.StartupRipNetworks.Clear();_state.StartupOspfEnabled=false;_state.StartupOspfNetworks.Clear();_state.StartupPrefixLists.Clear();_state.StartupRouteMaps.Clear();_state.StartupLocalPolicyRouteMap="";
                    _state.StartupRipVersion=2; _state.StartupRipAutoSummary=false;
                    _state.StartupBgpOspfPolicy=new(); _state.StartupBgpRedistributeOspfProcess=0; _state.StartupBgpEnabled=false; _state.StartupBgpAs=0; _state.StartupBgpRouterId=""; _state.StartupBgpPeers.Clear(); _state.StartupBgpNetworks.Clear();
                _state.StartupEigrpEnabled=false; _state.StartupEigrpAs=100; _state.StartupEigrpNetworks.Clear(); _state.StartupEigrpPassiveInterfaces.Clear(); _state.StartupOspfPassiveInterfaces.Clear();
                    _state.StartupEigrpRedistributeBgp=false;_state.StartupEigrpRedistributeBgpAs=0;
                    _state.StartupOspfRedistributeBgp=false;_state.StartupOspfRedistributeBgpAs=0;
                    _state.StartupAsa=new();_state.StartupRoutingFeatures=new();_state.StartupOspfExternalMetric=20;_state.StartupOspfExternalType=2;_state.StartupOspfBgpRouteMap="";
                    _state.StartupDot1xEnabled = false;
                    _state.StartupOspfProcessId=1; _state.StartupHostname=""; _state.StartupBannerMotd="";
                    _state.StartupOspfReferenceBandwidthMbps=100;
                    _state.StartupOspfRouterId="";_state.StartupOspfLogAdjacency=true;
                    _state.StartupOspfLogDetail=false;
                    ConfigurationChanged?.Invoke();
                    return "[OK]\nErase of nvram: complete (simulated)";
                }
                return "Erase cancelled.";
            }
            if(BootInProgress || AwaitingBootReturn) return "% Device is booting; commands unavailable.";
            if(raw.Length==0)return "";
            // Cisco configuration paste: separators and comment lines are noncommands.
            if(raw.StartsWith("!",StringComparison.Ordinal) || raw.StartsWith("#",StringComparison.Ordinal))return "";
            if (_mode == 2 && (IsSwitch || _device.Kind == "Router") && !IsNxos)
            {
                string platformCommand = string.Join(" ", Words(raw)).ToLowerInvariant();
                if (IsIosPlatformCommand(platformCommand) || (_device.Kind == "Router" && platformCommand == "spanning-tree mode pvst"))
                {
                    if (platformCommand.StartsWith("license udi ", StringComparison.Ordinal))
                        platformCommand = string.Join(" ", Words(raw));
                    var commands = _state.RoutingFeatures.IosPlatformCommands;
                    if (platformCommand.StartsWith("license udi ", StringComparison.OrdinalIgnoreCase))
                        commands.RemoveAll(command => command.StartsWith("license udi ", StringComparison.OrdinalIgnoreCase));
                    if (platformCommand is "service password-encryption" or "no service password-encryption")
                        commands.RemoveAll(command => command is "service password-encryption" or "no service password-encryption");
                    if (!commands.Contains(platformCommand))
                    {
                        commands.Add(platformCommand);
                        ConfigurationChanged?.Invoke();
                    }
                    return "";
                }
            }
            if (_mode == 3 && !IsNxos && _state.Running.TryGetValue(_iface, out var iosInterface))
            {
                string command = string.Join(" ", Words(raw)).ToLowerInvariant();
                if (SupportsSpanningTreeStatus && command is "logging event spanning-tree status" or "no logging event spanning-tree status")
                {
                    iosInterface.LogSpanningTreeStatus = command == "logging event spanning-tree status";
                    ConfigurationChanged?.Invoke();
                    return "";
                }
                bool ethernet = _iface.Contains("Ethernet", StringComparison.OrdinalIgnoreCase) && !TopologyVlans.Subinterface(_iface);
                if (ethernet && (IsSwitch || _device.Kind == "Router") && command is "speed auto" or "no speed" or "duplex auto" or "no duplex")
                {
                    if (command.EndsWith("speed", StringComparison.Ordinal) || command.StartsWith("speed", StringComparison.Ordinal))
                        iosInterface.ExplicitAutoSpeed = command == "speed auto";
                    else
                        iosInterface.ExplicitAutoDuplex = command == "duplex auto";
                    ConfigurationChanged?.Invoke();
                    return "";
                }
                if (IsSwitch && !iosInterface.RoutedPort && (ethernet || TopologyEtherChannel.GroupNumber(_iface, out _)) &&
                    command is "switchport trunk encapsulation dot1q" or "no switchport trunk encapsulation")
                {
                    iosInterface.ExplicitDot1qTrunkEncapsulation = command == "switchport trunk encapsulation dot1q";
                    ConfigurationChanged?.Invoke();
                    return "";
                }
            }
            if (!IsAsa && TryIpv6Command(raw, out var ipv6Response)) return ipv6Response;

            var bannerParts=raw.Split(' ',3,StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
            if(_mode>=2 && bannerParts.Length==3 && Match(bannerParts[0],"banner") && Match(bannerParts[1],"motd") &&
                Resolve(bannerParts[0]+" "+bannerParts[1]+" delimiter",out _,out var bannerMode) is { Length: 3 } bannerTokens &&
                bannerTokens[0]=="banner" && bannerTokens[1]=="motd")
            {
                _mode=bannerMode;
                var arg=bannerParts[2];
                if(arg.Length<1)return "% Missing banner delimiter.";
                _motdDelimiter=arg[0];_motdBuffer.Clear();
                int close=arg.IndexOf(_motdDelimiter,1);
                if(close>=0){_state.BannerMotd=arg.Substring(1,close-1);ConfigurationChanged?.Invoke();return "";}
                if(arg.Length>1)_motdBuffer.Append(arg.Substring(1)).Append("\n");
                AwaitingMotdBanner=true;return "Enter text message. End with the character "+_motdDelimiter+".";
            }
            if(raw.EndsWith('?'))return Help(raw[..^1]);
            if(raw.Equals("?",StringComparison.OrdinalIgnoreCase))return Help("");
            // Shell shortcut: show in configuration mode via "do".
            var parserText=raw;
            // Accept logical loopback interface names including IOS `lo0` shorthand.
            // IOS writes `interface vlan 10`; resolve this as the logical Vlan10 interface.
            // Accept IOS unique-prefix abbreviations: int vlan 4, interface vlan 4, etc.
            // Normalize the two-word SVI token to a logical VlanN identifier before
            // the ordinary mode-aware command resolver runs.
            if (_mode >= 2 && IsSwitch)
            {
                var sviWords = Words(raw);
                if (sviWords.Length == 3 &&
                    sviWords[0].Length >= 1 &&
                    "interface".StartsWith(sviWords[0], StringComparison.OrdinalIgnoreCase) &&
                    sviWords[1].Equals("vlan", StringComparison.OrdinalIgnoreCase) &&
                    int.TryParse(sviWords[2], out var requestedVlan))
                {
                    parserText = "interface Vlan" + requestedVlan;
                }
            }
            // Description and VLAN names consume all remaining words as one argument.
            var inputWords=Words(raw);
            if(inputWords.Length>2 && _mode==3 && "description".StartsWith(inputWords[0],StringComparison.OrdinalIgnoreCase))
                parserText=inputWords[0]+" "+string.Join("\u001f",inputWords.Skip(1));
            if(inputWords.Length>2 && _mode==4 && "name".StartsWith(inputWords[0],StringComparison.OrdinalIgnoreCase))
                parserText=inputWords[0]+" "+string.Join("\u001f",inputWords.Skip(1));
            // Accept both IOS-style serial interface spellings in the show commands.
            int execOffset = inputWords.Length > 0 && inputWords[0].Equals("do", StringComparison.OrdinalIgnoreCase) ? 1 : 0;
            if (inputWords.Length == execOffset + 3 &&
                inputWords[execOffset].Equals("show", StringComparison.OrdinalIgnoreCase) &&
                TopologyConnectionRules.IsSerial(inputWords[execOffset + 2]) &&
                inputWords[execOffset + 2].Length > "Serial".Length &&
                ("interfaces".StartsWith(inputWords[execOffset + 1], StringComparison.OrdinalIgnoreCase) ||
                 "controllers".StartsWith(inputWords[execOffset + 1], StringComparison.OrdinalIgnoreCase)))
                parserText = string.Join(" ", inputWords.Take(execOffset + 2)) + " serial " +
                    inputWords[execOffset + 2]["Serial".Length..];
            var tokens=Resolve(parserText,out var error,out var commandMode);
            if (tokens == null)
            {
                if (error == "% Invalid input detected or incomplete command.")
                    LocateInvalidCommand(raw);
                return error!;
            }
            _mode=commandMode;
            if (TryMpls(tokens, out var mplsResponse)) return mplsResponse;
            if (TryMst(tokens, out var mstResponse)) return mstResponse;
            if (TryCopp(tokens, out var coppResponse)) return coppResponse;
            if (TryLocalSpan(tokens, out var spanResponse)) return spanResponse;
            if (TryFlowMonitor(tokens, out var flowResponse)) return flowResponse;
            if (TryYangManagement(tokens, out var yangResponse)) return yangResponse;
            if (TrySnmp(tokens, out var snmpResponse)) return snmpResponse;
            if (TryTimeSync(tokens, out var timeSyncResponse)) return timeSyncResponse;
            if (TryDiscoveryCommand(string.Join(" ", tokens), out var discoveryResponse)) return discoveryResponse;
            var showTokens = tokens[0] == "do" ? tokens[1..] : tokens;
            if (showTokens.Length >= 3 && showTokens[0] == "show" && showTokens[1] == "ipv6" &&
                showTokens[2] is "interface" or "neighbors" or "protocols" or "static" or "cef" or "traffic") return ShowIpv6Diagnostic(showTokens);
            if (TryIpsec(tokens, out var ipsec)) return ipsec;
            if (_mode == 2 && tokens is ["no", "interface", var interfaceName] &&
                InterfaceOptions(interfaceName) is [var loopback] &&
                loopback.StartsWith("Loopback", StringComparison.OrdinalIgnoreCase))
            {
                if (!_state.Running.Remove(loopback)) return "% Unknown loopback interface.";
                if (_state.RoutingFeatures.EigrpIpv6.ClassicBindings.Remove(loopback))
                    _state.RoutingFeatures.EigrpIpv6.Summaries.Remove(loopback);
                TopologyIpv6Neighbors.ClearPort(_device, loopback);
                ConfigurationChanged?.Invoke();
                return "";
            }
            if (TryDmvpn(tokens, out var dmvpnResponse)) return dmvpnResponse;
            if (TryGre(tokens, out var gre)) return gre;
            if (TrySerial(tokens, out var serial)) return serial;
            if (ExecuteIpv6Acl(tokens, out var acl6)) return acl6;
            if (TryBgpIpv6(tokens, out var bgp6)) return bgp6;
            if (TryRipng(tokens, out var ripngOutput)) return ripngOutput;
            if (TryOspfv3(tokens, out var ospfv3Response)) return ospfv3Response;
            var c=string.Join(" ",tokens);
            if (ExecuteMulticast(tokens, out var multicastResponse)) return multicastResponse;
            if (ExecuteSwitchSecurity(tokens, out var switchSecurityResponse)) return switchSecurityResponse;
            if (ExecuteSwitchAcl(tokens, out var switchAclResponse)) return switchAclResponse;
            if (ExecuteVlan(tokens,out var vlanResponse)) return vlanResponse;
            if (ExecuteEigrpIpv6(tokens, out var eigrpIpv6Response)) return eigrpIpv6Response;
            if (ExecuteClassicEigrpRouter(tokens, out var classicEigrpResponse)) return classicEigrpResponse;
            if (ExecuteEigrpControls(tokens,out var eigrpControlsResponse)) return eigrpControlsResponse;
            if (ExecuteAuthentication(tokens,out var authResponse)) return authResponse;
            if (ExecuteNat64(tokens, out var natResponse) || ExecuteNat(tokens, out natResponse)) return natResponse;
            if (ExecuteGateway(tokens, out var gatewayResponse)) return gatewayResponse;
            if (ExecuteAccess(tokens, out var accessResponse)) return accessResponse;
            if (_mode is 5 or 6 or 7 && c is "bfd all-interfaces" or "no bfd all-interfaces")
            {
                if (IsNxos) return "% This BFD command requires the simulated IOS router.";
                bool enabled = tokens[0] != "no";
                if (_mode == 5) _state.RoutingFeatures.Rip.BfdAllInterfaces = enabled;
                if (_mode == 6) _state.RoutingFeatures.OspfBfdAllInterfaces = enabled;
                if (_mode == 7) _state.RoutingFeatures.EigrpBfdAllInterfaces = enabled;
                ConfigurationChanged?.Invoke();
                return "";
            }
            if (_mode == 7 && (c.StartsWith("bfd interface ", StringComparison.Ordinal) ||
                c.StartsWith("no bfd interface ", StringComparison.Ordinal)))
            {
                var names = InterfaceOptions(tokens[^1]);
                if (IsNxos || names.Length != 1) return "% Specify an unambiguous IOS EIGRP interface.";
                var ports = _state.RoutingFeatures.EigrpBfdInterfaces;
                ports.RemoveAll(port => port.Equals(names[0], StringComparison.OrdinalIgnoreCase));
                if (tokens[0] != "no") ports.Add(names[0]);
                ConfigurationChanged?.Invoke();
                return "";
            }
            if (ExecuteRoutingFeature(tokens, c, out var routingFeatureResponse)) return routingFeatureResponse;
            if (ExecuteIgpRedistribution(tokens,out var igpResponse)) return igpResponse;
            if (ExecuteRedistribution(tokens, c, out var redistributionResponse)) return redistributionResponse;
            if (ExecuteHosts(tokens, c, out var hostResponse)) return hostResponse;
            if (ExecuteDhcp(tokens, c, out var dhcpResponse)) return dhcpResponse;
            if (ExecuteManagement(tokens, c, out var managementResponse)) return managementResponse;
            if(c=="enable"&&_mode==0)return EnableCommand();
            if(c=="enable"&&_mode==1)return "";
            if(c=="disable"&&_mode==1){_mode=0;return "";}
            if(c=="configure terminal"&&_mode==1){_mode=2;return "Enter configuration commands, one per line. End with CNTL/Z.";}
            if(c=="exit"&&_mode is 26 or RipngMode or Ipv6AclMode or MacAclMode or VlanMapMode){_mode=2;return "";}
            if(c=="exit"&&_mode is 18 or 19 or 20){_mode=_mode==19?18:2;return "";}
            if(c=="exit"){_mode=(_mode==FlowMonitorMode || _mode==3 || _mode==4 || _mode==5 || _mode==6 || _mode==7 || _mode==8 || _mode==9 || _mode==10 || _mode==11 || _mode==12 || _mode==13)?2:_mode==2?1:0;return "";}
            if(c=="end"&&_mode>=2){R84eLogConfigEnd();_mode=1;return "";}
            if(_mode==2 && TopologySyslog.Configure(_state.Syslog,c,out var syslogResult))
            {if(syslogResult.Length==0)ConfigurationChanged?.Invoke();return syslogResult;}
            if(_mode==2 && tokens.Length>=3 && tokens[0]=="line")
            {
                string lineId="";
                if(tokens.Length==3 && tokens[1]=="console" && tokens[2]=="0")lineId="console 0";
                if(tokens.Length==3 && tokens[1]=="aux" && tokens[2]=="0")lineId="aux 0";
                if(tokens.Length==4 && tokens[1]=="vty" && int.TryParse(tokens[2],out int first) &&
                    int.TryParse(tokens[3],out int last) && first >= 0 && last >= first && last <= 15)
                    lineId="vty "+first+" "+last;
                if(lineId.Length==0)return "% Unsupported line range.";
                _selectedLine=lineId;
                if(!_state.Lines.ContainsKey(lineId))_state.Lines[lineId]=new TopologyLineSettings { LoginRequired = lineId.StartsWith("vty ") };
                _mode=8;ConfigurationChanged?.Invoke();return "";
            }
            // CERTEXAM_R82R1_LINE_DO_EXEC: dispatch do EXEC commands outside line-setting validation.
            if(_mode==8 && !(tokens.Length>1 && tokens[0]=="do"))
            {
                if(!_state.Lines.TryGetValue(_selectedLine,out var settings))return "% No line selected.";
                if(c=="login" || c=="no login")
                     { settings.LoginRequired=c=="login"; if(settings.LoginRequired)settings.LoginLocal=false; }
                 else if(c=="logging synchronous" || c=="no logging synchronous")
                    settings.LoggingSynchronous=c=="logging synchronous";
                else if(c=="login local" || c=="no login local")
                    { settings.LoginLocal=c=="login local"; if(settings.LoginLocal)settings.LoginRequired=false; }
                else if(tokens.Length==3 && tokens[0]=="transport" && tokens[1]=="input")
                {
                    if(!new[]{"ssh","telnet","all","none"}.Contains(tokens[2]))return "% Invalid transport protocol.";
                    settings.TransportInput=tokens[2];
                }
                else if(tokens.Length>=2 && tokens[0]=="exec-timeout")
                {
                    if(!int.TryParse(tokens[1],out int mins) || mins<0 || mins>35791)return "% Invalid exec-timeout minutes.";
                    int secs=0;
                    if(tokens.Length==3 && (!int.TryParse(tokens[2],out secs) || secs<0 || secs>59))return "% Invalid exec-timeout seconds.";
                    settings.ExecTimeoutMinutes=mins;settings.ExecTimeoutSeconds=secs;
                }
                else if(c=="no exec-timeout")
                { settings.ExecTimeoutMinutes=10;settings.ExecTimeoutSeconds=0; }
                else return "% Command unavailable in line configuration mode.";
                ConfigurationChanged?.Invoke();return "";
            }
            // Execute 'do' commands using the same behavior as privileged EXEC,
            // while retaining the caller's configuration mode and interface context.
            if(tokens.Length > 1 && tokens[0] == "do" && _mode >= 2)
            {
                c = string.Join(" ", tokens.Skip(1));
                int eigrpCallerMode=_mode;
                try
                {
                    _mode=1;
                    if(ExecuteAaa(tokens[1..], out var aaaOutput))return aaaOutput;
                    if(ExecuteMulticast(tokens.Skip(1).ToArray(),out var multicastOutput))return multicastOutput;
                    if (ExecuteSwitchAcl(tokens[1..], out var switchAclOutput)) return switchAclOutput;
                    if (ExecuteAccess(tokens[1..], out var accessOutput)) return accessOutput;
                    if (ExecuteSwitchSecurity(tokens[1..], out var switchSecurityOutput)) return switchSecurityOutput;
                    if(ExecuteVlan(tokens.Skip(1).ToArray(),out var vlanOutput))return vlanOutput;
                    if(ExecuteEigrpIpv6(tokens[1..], out var ipv6EigrpOutput))return ipv6EigrpOutput;
                    if(ExecuteEigrpControls(tokens.Skip(1).ToArray(),out var eigrpOutput))return eigrpOutput;
                }
                finally{_mode=eigrpCallerMode;}
                if (ExecuteAuthentication(tokens.Skip(1).ToArray(),out var authOutput))return authOutput;
                if (ExecuteNat64(tokens[1..], out var natOutput) || ExecuteNat(tokens[1..], out natOutput)) return natOutput;
                if (ExecuteGateway(tokens.Skip(1).ToArray(), out var gatewayOutput)) return gatewayOutput;
                if (ExecuteRoutingFeature(tokens.Skip(1).ToArray(), c, out var featureOutput)) return featureOutput;
                if (ExecuteHosts(tokens.Skip(1).ToArray(), c, out var hostsOutput)) return hostsOutput;
                if (ExecuteDhcp(tokens.Skip(1).ToArray(), c, out var dhcpOutput)) return dhcpOutput;
                if (ExecuteManagement(tokens.Skip(1).ToArray(), c, out var managementOutput)) return managementOutput;
                tokens=tokens.Skip(1).ToArray();
            }
            if (HasIosFlash && c is "show flash" or "show flash:" or "dir flash:")
                return ShowFlash();
            if (HasIosFlash && c is "delete flash:vlan.dat" or "delete flash:/vlan.dat")
            {
                if (!FlashVlanDatabase().Keys.Any(id => id != 1))
                    return "% Error opening flash:/vlan.dat (No such file).";
                _awaitingVlanDatabaseDelete = true;
                return "Delete flash:/vlan.dat? [confirm]";
            }
            if (c=="reload")
            {
                AwaitingReloadConfirmation = true;
                return "System configuration may have been modified. Save it before reload if needed. Proceed with reload? [confirm]";
            }
            if (c=="write erase" || c=="erase startup-config" || c=="delete startup-config")
            {
                AwaitingEraseConfirmation = true;
                return "Erasing the nvram filesystem will remove startup configuration files! Continue? [confirm]";
            }
            if(c=="terminal monitor") { _terminalMonitor=true; return ""; }
            if(c=="terminal no monitor") { _terminalMonitor=false; return ""; }
            if(TopologyDhcpServer.ClientSupported(_device)&&_topology!=null)
            {
                if(c is "show arp" or "show ip arp")return TopologyHostDiagnostics.DeviceArp(_topology,_device);
                if(c is "clear arp-cache" or "clear ip arp" || (tokens.Length==4&&tokens[0]=="clear"&&tokens[1]=="ip"&&tokens[2]=="arp"))
                {
                    string address=tokens.Length==4?tokens[3]:"*";
                    if(address!="*"&&!IPv4(address))return "% Invalid IPv4 address.";
                    TopologyHostDiagnostics.ClearNeighbors(_topology,_device,address);return "ARP entry/entries cleared.";
                }
            }
            if(c=="show dhcp lease"&&TopologyDhcpServer.ClientSupported(_device))
            {
                if(_topology!=null)TopologyDhcpServer.Tick(_topology);
                return string.Join("\n\n",TopologyDhcpServer.ClientPorts(_device).Where(p=>_state.Running.GetValueOrDefault(p)?.DhcpEnabled==true).Select(p=>p+"\n  Address: "+_state.Running[p].Address+" "+_state.Running[p].Mask+"\n  Gateway: "+TopologyDhcpServer.Gateway(_device)+"\n  DNS: "+TopologyDhcpServer.Dns(_device)+"\n  MAC: "+_device.MacAddressFor(p)+"\n"+TopologyDhcpServer.DescribeClient(_device,p)));
            }
            if (IsSwitch && tokens.Length >= 3 && tokens[0] == "show" && tokens[1] == "etherchannel")
            {
                var channels = _topology == null ? new TopologyEtherChannel() : TopologyEtherChannel.Compute(_topology);
                if (tokens.Length == 3 && tokens[2] is "summary" or "detail")
                    return channels.Show(_device, detail: tokens[2] == "detail");
                if (tokens.Length == 4 && tokens[3] == "detail" && int.TryParse(tokens[2], out int group) && group is >= 1 and <= 48)
                    return channels.Show(_device, detail: true, requestedGroup: group);
            }
            if (IsSwitch && c == "show spanning-tree")
                return TopologySpanningTree.Compute(_topology).Show(_topology, _device);
            if (IsSwitch && c == "show spanning-tree inconsistentports")
                return TopologySpanningTree.Compute(_topology).ShowInconsistentPorts(_device);
            if (IsSwitch && tokens is ["show", "spanning-tree", "vlan", var stpVlan])
                return ValidVlan(stpVlan, out int shownVlan) ?
                    TopologySpanningTree.Compute(_topology).Show(_topology, _device, shownVlan) : "% Invalid VLAN.";
            if(c=="show vlan brief" && IsSwitch) return ShowVlans();
            if(tokens.Length==4 && c.StartsWith("show interfaces vlan ",StringComparison.OrdinalIgnoreCase) && IsSwitch)
                return ShowSvi(tokens[3]);
            if (tokens[0] == "traceroute")
            {
                bool explicitIpv6 = tokens.Length == 3 && tokens[1] == "ipv6";
                string target = explicitIpv6 ? tokens[2] : tokens[1];
                if (explicitIpv6 || target.Contains(':'))
                {
                    if (tokens.Length == 4) return "% The UDP port option is available for IPv4 traceroute.";
                    if (!TopologyIpv6StaticForwarding.Unicast(target, out _)) return "% Expected a unicast IPv6 destination.";
                    if (_topology == null) return "% No network topology available.";
                    return TopologyIpv6StaticForwarding.Trace(_topology, _device, target);
                }
                int port = 33434;
                // Reserve room for three probes at each of the 16 simulated hops.
                if (tokens.Length == 4 && (!int.TryParse(tokens[3], out port) || port is < 1 or > 65488))
                    return "% Specify a UDP base port from 1 to 65488.";
                return TopologyStaticRouting.Trace(_device, _topology, tokens[1], basePort: port);
            }
            if(tokens.Length==4&&tokens[0]=="ping"&&tokens[1]=="vrf")
                return _topology!=null&&TopologyStaticRouting.CanPing(_device,_topology,tokens[3],vrf:tokens[2])
                    ? "Success rate is 100 percent (5/5)" : "Success rate is 0 percent (0/5)";
            if(tokens.Length==5&&c.StartsWith("show ip route vrf ",StringComparison.OrdinalIgnoreCase))
                return KnownIpv4Vrf(tokens[4]) ? TopologyStaticRouting.Show(_device, _topology, tokens[4]) : "% Unknown IPv4 VRF.";
            if(tokens.Length==6&&c.StartsWith("show ip route vrf ",StringComparison.OrdinalIgnoreCase)&&tokens[5]=="isis")
                return _topology==null ? "% Topology unavailable" : TopologyIsisRouting.ShowRoutes(_device,_topology,tokens[4]);
            if(tokens.Length==6&&c.StartsWith("show ip route vrf ",StringComparison.OrdinalIgnoreCase))
                return KnownIpv4Vrf(tokens[4]) ? ShowDestinationRoute(tokens[5], tokens[4]) : "% Unknown IPv4 VRF.";
            if(c.StartsWith("ping ", StringComparison.OrdinalIgnoreCase)) return TopologyPingSimulator.Ping(_device, _topology, c.Substring(5));
            if(c=="show ip ospf") return _state.OspfEnabled
                ? $"Routing Process \"ospf {_state.OspfProcessId}\" (simulated)\nRouter ID {TopologyOspfRouting.RouterId(_device)}\nAdjacency logging: {(_state.OspfLogAdjacency?"enabled":"disabled")}" 
                : "OSPF not configured.";
            if(c=="show ip ospf wire") return _topology==null ? "% Topology unavailable" : TopologyOspfWire.Diagnostics(_topology,_device);
            if(c=="show ip ospf interface") return _topology==null ? "% Topology unavailable" :
                TopologyOspfRouting.ShowInterfaces(_device,_topology);
            if(c=="show ip route ospf") return _topology==null ? "% Topology unavailable" :
                TopologyStaticRouting.ShowOspf(_device,_topology);
            if (tokens.Length == 5 && c.StartsWith("show ip ospf ", StringComparison.Ordinal) && tokens[4] == "neighbor")
            {
                if (!int.TryParse(tokens[3], out int processId)) return "% Invalid OSPF process ID.";
                var vrfProcess = _state.RoutingFeatures.OspfVrfProcesses.Find(process => process.Id == processId);
                if (_topology == null) return "% Topology unavailable";
                if (vrfProcess != null) return TopologyOspfVrf.Neighbors(_device, _topology, vrfProcess);
                return _state.OspfEnabled && _state.OspfProcessId == processId
                    ? ShowOspfNeighborStates() : "% OSPF process is not configured.";
            }
            if(c=="show ip ospf neighbor") return _topology==null ? "% Topology unavailable" :
                ShowOspfNeighborStates();
            if(c=="show isis wire") return _topology==null?"% Topology unavailable":TopologyIsisWire.Diagnostics(_topology,_device);
            if(c=="show isis neighbors" || c=="show clns neighbors") return _topology==null ? "% Topology unavailable" : TopologyIsisRouting.ShowNeighbors(_device,_topology);
            if(c=="show isis database") return _topology==null ? "% Topology unavailable" : TopologyIsisRouting.ShowDatabase(_device,_topology);
            if(c=="show ip route isis") return _topology==null ? "% Topology unavailable" : TopologyIsisRouting.ShowRoutes(_device,_topology);
            // CERTEXAM_R85A_DUAL_NEIGHBOR_SNAPSHOTS
            // CERTEXAM_R85B_DUAL_PENDING_COMMAND
            // CERTEXAM_R85B1_DUAL_STATE_FIX
            if(c=="debug eigrp dual step")return _topology==null ? "% Topology unavailable" :
                TopologyEigrpRouting.StepDual(_device,_topology);
            if(c=="show ip eigrp dual pending")return _topology==null ? "% Topology unavailable" :
                TopologyEigrpRouting.ShowDualPending(_device,_topology);
            if(c=="show ip eigrp topology neighbors")return _topology==null ? "% Topology unavailable" :
                TopologyEigrpRouting.ShowNeighborAdvertisements(_device,_topology);
            if(c=="show ip eigrp topology")return _topology==null ? "% Topology unavailable" :
                TopologyEigrpRouting.ShowTopology(_device,_topology)+TopologyIgpRedistribution.EigrpDetail(_device,_topology)+TopologyEigrpWire.RouteTopology(_topology,_device);
            if(c=="show ip eigrp events")return _topology==null ? "% Topology unavailable" :
                TopologyEigrpRouting.ShowDualEvents(_device,_topology);
            if(c=="show ip route eigrp")return _topology==null ? "% Topology unavailable" :
                TopologyStaticRouting.ShowEigrp(_device,_topology);
            if(c=="show ip eigrp wire")return _topology==null?"% Topology unavailable":TopologyEigrpWire.Diagnostics(_topology,_device);
            if (tokens.Length == 7 && c.StartsWith("show eigrp address-family ipv4 vrf ", StringComparison.Ordinal))
                return _topology == null ? "% Topology unavailable." :
                    TopologyEigrpVrf.Show(_device, _topology, tokens[5], tokens[6]);
            if(c=="show ip eigrp neighbors")return ShowEigrpNeighbors();
            if(c=="show ip eigrp interfaces")return ShowEigrpInterfaces();
            if(c=="show ip protocols" && _state.EigrpEnabled)
                return "Routing Protocol is EIGRP (simulated), AS " + _state.EigrpAs +
                    "\n  Networks: " + string.Join(", ", _state.EigrpNetworks);
            if(c=="show ip protocols" && _state.OspfEnabled)
                return "Routing Protocol is OSPF (simulated), process " + _state.OspfProcessId +
                    "\nNetworks: " + string.Join(", ",_state.OspfNetworks.Select(n =>
                        n.Network+" "+n.Wildcard+" area "+n.Area));
            if(c=="show ip protocols")return _state.RipEnabled
                ? "Routing Protocol is RIP (simulated)\n  version " + _state.RipVersion +
                  "\n  Auto-summary " + (_state.RipAutoSummary ? "enabled" : "disabled") +
                  "\n  Timers: update " + _state.RoutingFeatures.Rip.Update + ", invalid " + _state.RoutingFeatures.Rip.Invalid + ", holddown " + _state.RoutingFeatures.Rip.Holddown + ", flush " + _state.RoutingFeatures.Rip.Flush + " seconds" +
                  "\n  Networks: " + string.Join(", ",_state.RipNetworks)
                : "No dynamic routing protocol configured.";
            if(c=="show logging") return TopologySyslog.Configuration(_state.Syslog)+"\n"+ShowBgpLogHistory();
            if(c=="show ip bgp neighbors") return ShowBgpNeighborDiagnostics();
            if(c=="show ip bgp summary" || c=="show bgp ipv4 unicast summary")
                return _topology==null?"% Topology unavailable":BgpRoutingR82.Summary(_device,_topology);
            if(c=="show ip bgp" || c=="show bgp ipv4 unicast")
                return _topology==null?"% Topology unavailable":BgpRoutingR82.Table(_device,_topology);
            if(c=="show ip route bgp")
                return _topology==null?"% Topology unavailable":TopologyStaticRouting.ShowBgp(_device,_topology);
            if(tokens.Length==4 && tokens[0]=="show" && tokens[1]=="ip" && tokens[2]=="route")return ShowDestinationRoute(tokens[3]);
            if(c=="show ip route")return TopologyStaticRouting.Show(_device,_topology);
            if(c=="show bfd neighbors" || c=="show bfd neighbors details")
                return _topology == null ? "No single-hop BFD sessions." : TopologyBfd.Show(_topology, _device);
            if(c=="show ip interface brief")return ShowInterfaces();
            if(c=="show version")return ShowVersion();
            if(tokens.Length>=3 && tokens[0]=="show" && (tokens[1] is "ip" or "ipv6") && tokens[2]=="prefix-list")
            {
                bool ipv6=tokens[1]=="ipv6";
                var records=_state.PrefixLists.Where(e=>e.Network.Contains(':')==ipv6 &&
                    (tokens.Length==3 || e.Name.Equals(tokens[3],StringComparison.OrdinalIgnoreCase)))
                    .OrderBy(e=>e.Name,StringComparer.OrdinalIgnoreCase).ThenBy(e=>e.Sequence).ToList();
                return records.Count==0?"% No matching IP prefix-list entries.":
                    string.Join("\n",records.Select(e=>$"{tokens[1]} prefix-list {e.Name} seq {e.Sequence} {(e.Permit?"permit":"deny")} {e.Network}/{e.Length}"+
                    (e.Ge.HasValue?$" ge {e.Ge.Value}":"")+(e.Le.HasValue?$" le {e.Le.Value}":"")));
            }
            if(tokens.Length>=2 && tokens[0]=="show" && tokens[1]=="route-map")
            {
                var maps=_state.RouteMaps.Where(e=>tokens.Length==2 ||
                    e.Name.Equals(tokens[2],StringComparison.OrdinalIgnoreCase))
                    .OrderBy(e=>e.Name,StringComparer.OrdinalIgnoreCase).ThenBy(e=>e.Sequence).ToList();
                return maps.Count==0?"% No matching route-map entries.":
                    string.Join("\n",maps.Select(TopologyRedistribution.RouteMapText));
            }
            if(tokens.Length==4 && tokens[0]=="show" && tokens[1]=="running-config" && tokens[2]=="interface")
            {
                var ports=InterfaceOptions(tokens[3]);
                if(ports.Length!=1 || !_state.Running.ContainsKey(ports[0]))return "% Invalid or ambiguous interface name.";
                return SelectConfigSection(FormatConfig(_state.Running),"^interface "+System.Text.RegularExpressions.Regex.Escape(ports[0])+"$");
            }
            if(c=="show running-config")return FormatConfig(_state.Running);
            if(c=="show startup-config")return !_state.StartupDot1xEnabled && _state.Startup.Count==0 && _state.StartupLines.Count==0 && _state.StartupHosts.Count==0 && _state.StartupDhcp.Pools.Count==0 && _state.StartupDhcp.Exclusions.Count==0 && _state.StartupDhcp.Enabled && !_state.StartupBgpEnabled && !_state.StartupRipEnabled && !(_state.StartupRoutingFeatures.Isis.Enabled || _state.StartupRoutingFeatures.Multicast.Configured || _state.StartupRoutingFeatures.Discovery.Configured || _state.StartupRoutingFeatures.TimeSync.Configured || _state.StartupRoutingFeatures.ControlPlane.Configured || _state.StartupRoutingFeatures.FlowMonitors.Monitors.Count > 0 || _state.StartupRoutingFeatures.YangManagement.Configured || _state.StartupRoutingFeatures.Snmp.Configured || _state.StartupRoutingFeatures.HasIosSwitchSettings) && _state.StartupRoutingFeatures.OspfVrfProcesses.Count==0 && _state.StartupRoutingFeatures.EigrpVrfAddressFamilies.Count==0 && _state.StartupRoutingFeatures.NxosFeatures.Count==0 && _state.StartupRoutingFeatures.Ipv6StaticRoutes.Count==0 && _state.StartupRoutingFeatures.Ospfv3.Process.Length==0 && _state.StartupRoutingFeatures.RipngProcesses.Count==0 && _state.StartupRoutingFeatures.EigrpIpv6.Asn==0?"Startup configuration is not present.":FormatConfig(_state.Startup);
            if(c=="copy running-config startup-config"||c=="write memory"||c=="write")
            {
                _state.Startup=JsonSerializer.Deserialize<Dictionary<string,TopologyCliInterface>>(JsonSerializer.Serialize(_state.Running))!;
                foreach(var nic in _state.Startup.Values.Where(n=>n.DhcpEnabled)){nic.Address="unassigned";nic.Mask="";}
                _state.StartupLines=JsonSerializer.Deserialize<Dictionary<string,TopologyLineSettings>>(
                    JsonSerializer.Serialize(_state.Lines))!;
                _state.StartupAsa=_state.Asa.Clone();
                _state.StartupRoutingFeatures = _state.RoutingFeatures.Clone();
                _state.StartupManagement = _state.Management.Clone();
                _state.StartupDhcp = _state.Dhcp.Clone();
                _state.StartupHosts = TopologyHostResolver.Clone(_state.Hosts);
                _state.StartupSpanningTreePriority=_state.SpanningTreePriority;
                _state.StartupSpanningTreeVlanPriorities = new(_state.SpanningTreeVlanPriorities);
                _state.StartupSpanningTreeDisabledVlans = new(_state.SpanningTreeDisabledVlans);
                _state.StartupSpanningTreePortFastDefault = _state.SpanningTreePortFastDefault;
                _state.StartupSpanningTreeBpduGuardDefault = _state.SpanningTreeBpduGuardDefault;
                _state.StartupSpanningTreeDisabled=_state.SpanningTreeDisabled;
                _state.StartupSpanningTreeRapid=_state.SpanningTreeRapid;
                _state.StartupVlans=new Dictionary<int,string>(_state.Vlans);
                _state.StartupDefaultGateway=_state.DefaultGateway;
                _state.StartupSyslog=_state.Syslog.Clone();
                _state.StartupIpRouting=_state.IpRouting;
                _state.StartupIpv6UnicastRouting=_state.Ipv6UnicastRouting;
                _state.StartupHostDnsServer=_state.HostDnsServer;
                _state.StartupDomainLookupEnabled=_state.DomainLookupEnabled;
                _state.StartupStaticRoutes=JsonSerializer.Deserialize<List<TopologyStaticRoute>>(JsonSerializer.Serialize(_state.StaticRoutes))!;
                _state.StartupDot1xEnabled = _state.Dot1xEnabled;
                _state.StartupHostname=_state.Hostname;
                _state.StartupBannerMotd=_state.BannerMotd;
                _state.StartupBgpEnabled=_state.BgpEnabled;
                _state.StartupBgpAs=_state.BgpAs;
                _state.StartupBgpRouterId=_state.BgpRouterId;
                _state.StartupBgpPeers=new Dictionary<string,int>(_state.BgpPeers,StringComparer.OrdinalIgnoreCase);
                _state.StartupBgpNetworks=new List<string>(_state.BgpNetworks);
                _state.StartupBgpLogNeighborChanges=_state.BgpLogNeighborChanges;
                _state.StartupBgpRedistributeConnected=_state.BgpRedistributeConnected;
                _state.StartupBgpRedistributeStatic=_state.BgpRedistributeStatic;
                _state.StartupBgpOspfPolicy=_state.BgpOspfPolicy.Clone();
                _state.StartupBgpRedistributeOspfProcess=_state.BgpRedistributeOspfProcess;
                _state.StartupBgpRedistributeEigrpAs=_state.BgpRedistributeEigrpAs;
                _state.StartupEigrpEnabled=_state.EigrpEnabled;
                _state.StartupEigrpAs=_state.EigrpAs;
                _state.StartupEigrpNetworks=new List<string>(_state.EigrpNetworks);
                _state.StartupEigrpPassiveInterfaces=new List<string>(_state.EigrpPassiveInterfaces);
                _state.StartupOspfPassiveInterfaces=new List<string>(_state.OspfPassiveInterfaces);
                _state.StartupEigrpRedistributeBgp=_state.EigrpRedistributeBgp;
                _state.StartupEigrpRedistributeBgpAs=_state.EigrpRedistributeBgpAs;
                _state.StartupEigrpBgpBandwidth=_state.EigrpBgpBandwidth;
                _state.StartupEigrpBgpDelay=_state.EigrpBgpDelay;
                _state.StartupEigrpBgpReliability=_state.EigrpBgpReliability;
                _state.StartupEigrpBgpLoad=_state.EigrpBgpLoad;
                _state.StartupEigrpBgpMtu=_state.EigrpBgpMtu;
                _state.StartupRipEnabled=_state.RipEnabled;
                _state.StartupRipVersion=_state.RipVersion;
                _state.StartupRipAutoSummary=_state.RipAutoSummary;
                _state.StartupRipNetworks=new List<string>(_state.RipNetworks);
                _state.StartupOspfEnabled=_state.OspfEnabled;
                _state.StartupOspfProcessId=_state.OspfProcessId;
                _state.StartupOspfReferenceBandwidthMbps=_state.OspfReferenceBandwidthMbps;
                _state.StartupOspfRouterId=_state.OspfRouterId;
                _state.StartupOspfLogAdjacency=_state.OspfLogAdjacency;
                _state.StartupOspfLogDetail=_state.OspfLogDetail;
                _state.StartupLocalPolicyRouteMap=_state.LocalPolicyRouteMap;
                _state.StartupRouteMaps=JsonSerializer.Deserialize<List<TopologyRouteMapEntry>>(JsonSerializer.Serialize(_state.RouteMaps))!;
                _state.StartupPrefixLists=JsonSerializer.Deserialize<List<TopologyPrefixListEntry>>(JsonSerializer.Serialize(_state.PrefixLists))!;
                _state.StartupOspfBgpRouteMap=_state.OspfBgpRouteMap;
                _state.StartupOspfRedistributeBgp=_state.OspfRedistributeBgp;
                _state.StartupOspfRedistributeBgpAs=_state.OspfRedistributeBgpAs;
                _state.StartupOspfExternalMetric=_state.OspfExternalMetric;
                _state.StartupOspfExternalType=_state.OspfExternalType;
                _state.StartupOspfNetworks=JsonSerializer.Deserialize<List<TopologyOspfNetwork>>(
                    JsonSerializer.Serialize(_state.OspfNetworks))!;
                return "Building configuration...\n[OK]";
            }
            if(_mode==2 && tokens.Length==4 && tokens[0]=="route-map")
            {
                if((tokens[2]!="permit" && tokens[2]!="deny") ||
                    !int.TryParse(tokens[3],out int sequence) || sequence<1 || sequence>65535)
                    return "% Invalid route-map sequence.";
                var map=_state.RouteMaps.FirstOrDefault(e=>e.Name.Equals(tokens[1],StringComparison.OrdinalIgnoreCase)
                    && e.Sequence==sequence);
                if(map==null)
                    _state.RouteMaps.Add(new TopologyRouteMapEntry{Name=tokens[1],Sequence=sequence,Permit=tokens[2]=="permit"});
                else map.Permit=tokens[2]=="permit";
                _routeMapName=tokens[1];_routeMapSequence=sequence;_mode=10;
                ConfigurationChanged?.Invoke();return "";
            }
            if(_mode==2 && tokens.Length>=3 && tokens[0]=="no" && tokens[1]=="route-map")
            {
                if(tokens.Length==3)_state.RouteMaps.RemoveAll(e=>e.Name.Equals(tokens[2],StringComparison.OrdinalIgnoreCase));
                else if(tokens.Length==5 && (tokens[3]=="permit" || tokens[3]=="deny") &&
                    int.TryParse(tokens[4],out int sequence))
                    _state.RouteMaps.RemoveAll(e=>e.Name.Equals(tokens[2],StringComparison.OrdinalIgnoreCase)
                        && e.Sequence==sequence && e.Permit==(tokens[3]=="permit"));
                else return "% Invalid route-map removal syntax.";
                ConfigurationChanged?.Invoke();return "";
            }
            if(_mode==10 && tokens.Length>=4 && tokens[0]=="match" && (tokens[1] is "ip" or "ipv6") &&
                tokens[2]=="address" && tokens[3]=="prefix-list")
            {
                if(tokens.Length!=5)return "% A prefix-list name is required.";
                var map=_state.RouteMaps.FirstOrDefault(e=>e.Name.Equals(_routeMapName,StringComparison.OrdinalIgnoreCase)
                    && e.Sequence==_routeMapSequence);
                if(map==null)return "% No active route-map sequence.";
                if(tokens[1]=="ipv6")map.MatchIpv6PrefixList=tokens[4];else map.MatchPrefixList=tokens[4];ConfigurationChanged?.Invoke();return "";
            }
            if(_mode==10 && tokens.Length>=4 && tokens[0]=="no" && tokens[1]=="match" &&
                (tokens[2] is "ip" or "ipv6") && tokens[3]=="address" && tokens.Length>=5 && tokens[4]=="prefix-list")
            {
                var map=_state.RouteMaps.FirstOrDefault(e=>e.Name.Equals(_routeMapName,StringComparison.OrdinalIgnoreCase)
                    && e.Sequence==_routeMapSequence);
                if(map==null)return "% No active route-map sequence.";
                if(tokens.Length==5 || (tokens.Length==6 && tokens[5].Equals(tokens[2]=="ipv6"?map.MatchIpv6PrefixList:map.MatchPrefixList,StringComparison.OrdinalIgnoreCase)))
                {if(tokens[2]=="ipv6")map.MatchIpv6PrefixList="";else map.MatchPrefixList="";}
                else return "% Match condition does not exist.";
                ConfigurationChanged?.Invoke();return "";
            }
            if(_mode==2 && tokens.Length>=4 && (tokens[0] is "ip" or "ipv6") && tokens[1]=="prefix-list")
            {
                if(tokens.Length!=7 && tokens.Length!=9 && tokens.Length!=11)return "% Invalid prefix-list syntax.";
                if(tokens[3]!="seq" || !int.TryParse(tokens[4],out int seq) || seq<1 ||
                   (tokens[5]!="permit" && tokens[5]!="deny"))return "% Invalid prefix-list sequence or action.";
                bool ipv6=tokens[0]=="ipv6";
                int maxLength=ipv6?128:32;
                var prefix=tokens[6].Split('/');
                if(prefix.Length!=2||!int.TryParse(prefix[1],out int length)||length<0||length>maxLength)
                    return "% Invalid prefix.";
                string network;
                if(ipv6)
                {
                    if(!System.Net.IPAddress.TryParse(prefix[0],out var address)||address.AddressFamily!=System.Net.Sockets.AddressFamily.InterNetworkV6||address.ScopeId!=0)
                        return "% Invalid IPv6 prefix.";
                    network=IsisLeafCodec.Ipv6Network(address.GetAddressBytes(),length).ToString();
                }
                else
                {
                    if(!TopologyStaticRouting.ParseIp(prefix[0],out uint address))return "% Invalid IPv4 prefix.";
                    uint mask=length==0?0:0xffffffffu << (32-length);
                    network=TopologyStaticRouting.Format(address&mask);
                }
                int? ge=null,le=null;
                for(int at=7;at<tokens.Length;at+=2)
                {
                    if(!int.TryParse(tokens[at+1],out int value) || value<length || value>maxLength)
                        return "% Invalid prefix length range.";
                    if(tokens[at]=="ge" && !ge.HasValue)ge=value;
                    else if(tokens[at]=="le" && !le.HasValue)le=value;
                    else return "% Invalid prefix length range.";
                }
                if(ge.HasValue && le.HasValue && ge>le)return "% Invalid prefix length range.";
                _state.PrefixLists.RemoveAll(e=>e.Name.Equals(tokens[2],StringComparison.OrdinalIgnoreCase) && e.Sequence==seq && e.Network.Contains(':')==ipv6);
                _state.PrefixLists.Add(new TopologyPrefixListEntry{Name=tokens[2],Sequence=seq,Permit=tokens[5]=="permit",
                    Network=network,Length=length,Ge=ge,Le=le});
                ConfigurationChanged?.Invoke();return "";
            }
            if(_mode==2 && tokens.Length>=4 && tokens[0]=="no" && (tokens[1] is "ip" or "ipv6") && tokens[2]=="prefix-list")
            {
                bool ipv6=tokens[2]=="ipv6";
                if(tokens.Length==4)_state.PrefixLists.RemoveAll(e=>e.Name.Equals(tokens[3],StringComparison.OrdinalIgnoreCase)&&e.Network.Contains(':')==ipv6);
                else if(tokens.Length==6 && tokens[4]=="seq" && int.TryParse(tokens[5],out int seq))
                    _state.PrefixLists.RemoveAll(e=>e.Name.Equals(tokens[3],StringComparison.OrdinalIgnoreCase) && e.Sequence==seq && e.Network.Contains(':')==ipv6);
                else return "% Invalid prefix-list removal syntax.";
                ConfigurationChanged?.Invoke();return "";
            }
            if(_mode==2 && c=="no banner motd")
            { _state.BannerMotd="";ConfigurationChanged?.Invoke();return ""; }
            if(_mode==2 && tokens.Length==3 && tokens[0]=="router" && tokens[1]=="bgp")
            {
                if(_device.Kind!="Router" && _device.Kind!="Layer3Switch")return "% BGP requires a router or Layer 3 switch.";
                if(!int.TryParse(tokens[2],out int asn) || asn<1)
                    return "% Invalid BGP autonomous system number.";
                // CERTEXAM_R83_BGP_DIAGNOSTICS: one local BGP AS per routing instance.
                // Re-entering the same AS is legal, but a different AS must not replace it.
                if (_state.BgpEnabled && _state.BgpAs != asn)
                    return $"% BGP is already running under AS {_state.BgpAs}; use no router bgp {_state.BgpAs} first.";
                _state.BgpEnabled=true;_state.BgpAs=asn;_mode=9;ConfigurationChanged?.Invoke();return "";
            }
            if(_mode==2 && tokens.Length==4 && tokens[0]=="no" && tokens[1]=="router" && tokens[2]=="bgp")
            {
                if(int.TryParse(tokens[3],out int asn) && _state.BgpEnabled && asn==_state.BgpAs)
                { if(_topology!=null)TopologyBgpTimers.Reset(_topology,_device); _state.RoutingFeatures.BgpIpv6=new();_state.BgpEnabled=false;_state.BgpAs=0;_state.BgpRouterId="";_state.BgpPeers.Clear();_state.BgpNetworks.Clear();_state.RoutingFeatures.BgpAggregates.Clear();_state.RoutingFeatures.BgpClusterId="";_state.RoutingFeatures.BgpClientToClientReflection=true;_state.RoutingFeatures.BgpTimers=null;_state.RoutingFeatures.BgpNeighbors.Clear();_state.RoutingFeatures.BgpVrfFamilies.Clear();_state.RoutingFeatures.BgpMaximumPaths=1;_state.RoutingFeatures.BgpLocalPreference=100;_state.BgpLogNeighborChanges=false;_state.BgpRedistributeConnected=false;_state.BgpRedistributeStatic=false;_state.BgpRedistributeEigrpAs=0;_state.BgpRedistributeOspfProcess=0;_state.RoutingFeatures.BgpIsisImport=null;_state.RoutingFeatures.BgpRipImport=null;_state.BgpOspfPolicy=new();ConfigurationChanged?.Invoke();return ""; }
                return "% BGP AS not configured.";
            }
            if (_mode == 9 && tokens.TakeLast(2).SequenceEqual(new[] {"fall-over", "bfd"}))
            {
                string peer = tokens[^3];
                if (!_state.BgpPeers.ContainsKey(peer) || IsNxos)
                    return "% Configure the IOS BGP neighbor before enabling BFD.";
                var options = _state.RoutingFeatures.BgpNeighbors.GetValueOrDefault(peer, new());
                options.Bfd = tokens[0] != "no";
                _state.RoutingFeatures.BgpNeighbors[peer] = options;
                ConfigurationChanged?.Invoke();
                return "";
            }
            if(_mode==9)
            {
                if(tokens.Length==3 && tokens[0]=="bgp" && tokens[1]=="router-id")
                {
                    if(!TopologyStaticRouting.ParseIp(tokens[2],out uint rid) || rid==0 || rid==uint.MaxValue)
                        return "% Invalid BGP router ID.";
                    _state.BgpRouterId=TopologyStaticRouting.Format(rid);
                    ConfigurationChanged?.Invoke();return "";
                }
                if(c=="no bgp router-id")
                { _state.BgpRouterId="";ConfigurationChanged?.Invoke();return ""; }
                if(tokens.Length==3 && tokens[0]=="neighbor" && tokens[2]=="remote-as")
                    return "% Incomplete neighbor remote-as command.";
                if(tokens.Length==4 && tokens[0]=="neighbor" && tokens[2]=="remote-as")
                {
                    if(!TopologyStaticRouting.ParseIp(tokens[1],out _) || !int.TryParse(tokens[3],out int neighborAs) || neighborAs<1)
                        return "% Invalid BGP neighbor or autonomous system.";
                    _state.BgpPeers[tokens[1]]=neighborAs;ConfigurationChanged?.Invoke();return "";
                }
                if(tokens.Length==3 && tokens[0]=="no" && tokens[1]=="neighbor")
                { if(_topology!=null)TopologyBgpTimers.Suppress(_topology,_device,tokens[2],false); _state.BgpPeers.Remove(tokens[2]);_state.RoutingFeatures.BgpNeighbors.Remove(tokens[2]);ConfigurationChanged?.Invoke();return ""; }
                if(tokens.Length==4 && tokens[0]=="network" && tokens[2]=="mask")
                {
                    if(!TopologyStaticRouting.ParseIp(tokens[1],out _) || !TopologyStaticRouting.ParseIp(tokens[3],out _))return "% Invalid BGP network or mask.";
                    string network=tokens[1]+" "+tokens[3];
                    if(!_state.BgpNetworks.Contains(network,StringComparer.OrdinalIgnoreCase))_state.BgpNetworks.Add(network);
                    ConfigurationChanged?.Invoke();return "";
                }
                if(tokens.Length==5 && tokens[0]=="no" && tokens[1]=="network" && tokens[3]=="mask")
                { _state.BgpNetworks.RemoveAll(n=>n==tokens[2]+" "+tokens[4]);ConfigurationChanged?.Invoke();return ""; }
                if(c=="redistribute connected" || c=="no redistribute connected")
                { _state.BgpRedistributeConnected=c=="redistribute connected";ConfigurationChanged?.Invoke();return ""; }
                if((tokens.Length==3 && tokens[0]=="redistribute" && tokens[1]=="eigrp") ||
                   (tokens.Length==4 && tokens[0]=="no" && tokens[1]=="redistribute" && tokens[2]=="eigrp"))
                {
                    bool remove=tokens[0]=="no";
                    if(!int.TryParse(tokens[remove?3:2],out int sourceAs) || sourceAs<1 || sourceAs>65535)
                        return "% Invalid EIGRP autonomous system number.";
                    if(!remove && (!_state.EigrpEnabled || _state.EigrpAs!=sourceAs))
                        return "% EIGRP source process is not configured for that AS.";
                    if(remove && _state.BgpRedistributeEigrpAs!=sourceAs)
                        return "% EIGRP AS is not redistributed into BGP.";
                    _state.BgpRedistributeEigrpAs=remove?0:sourceAs;
                    ConfigurationChanged?.Invoke();return "";
                }
                if(c=="redistribute static" || c=="no redistribute static")
                { _state.BgpRedistributeStatic=c=="redistribute static";ConfigurationChanged?.Invoke();return ""; }
                if(c=="bgp log-neighbor-changes" || c=="no bgp log-neighbor-changes")
                { _state.BgpLogNeighborChanges=c=="bgp log-neighbor-changes";ConfigurationChanged?.Invoke();return ""; }
                if(tokens[0]!="interface") return "% BGP command not supported in R82.";
            }
            if(_mode==2 && tokens.Length==3 && tokens[0]=="router" && tokens[1]=="eigrp")
            {
                if(_device.Kind!="Router" && _device.Kind!="Layer3Switch")
                    return "% EIGRP requires a router or Layer 3 switch.";
                if(!int.TryParse(tokens[2],out int asn) || asn<1 || asn>65535)
                    return "% Invalid EIGRP autonomous system number.";
                if (_state.EigrpEnabled && _state.EigrpAs != asn)
                    return "% Another IPv4 EIGRP AS is already configured.";
                _state.EigrpAs=asn;_state.EigrpEnabled=true;_mode=7;
                ConfigurationChanged?.Invoke();return "";
            }
            if(_mode==2 && tokens.Length==4 && tokens[0]=="no" && tokens[1]=="router" && tokens[2]=="eigrp")
            {
                if (int.TryParse(tokens[3], out int asn) && _state.EigrpEnabled && asn == _state.EigrpAs)
                {
                    RemoveEigrp();
                    ConfigurationChanged?.Invoke();
                    return "";
                }
                return "% EIGRP autonomous system not configured.";
            }
            if((_mode==6 || _mode==7) && (tokens[0]=="passive-interface" ||
                (tokens.Length>1 && tokens[0]=="no" && tokens[1]=="passive-interface")))
            {
                bool remove=tokens[0]=="no";
                int offset=remove?1:0;
                if(tokens.Length!=offset+2)return "% Usage: [no] passive-interface <interface>";
                string requested=tokens[offset+1];
                // Use the same alias/completion resolver as interface selection, but
                // passive-interface must never create an unconfigured logical port.
                var found=InterfaceOptions(requested).Where(name=>
                    _state.Running.Keys.Any(key=>string.Equals(key,name,StringComparison.OrdinalIgnoreCase)) ||
                    (_device.Interfaces ?? new List<string>()).Contains(name,StringComparer.OrdinalIgnoreCase)).ToArray();
                var exact=found.Where(name=>string.Equals(name,requested,StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(Alias(name),requested,StringComparison.OrdinalIgnoreCase)).ToArray();
                if(exact.Length>0)found=exact;
                if(found.Length==0)return "% Interface not found.";
                if(found.Length>1)return "% Ambiguous interface: "+requested;
                string ifaceName=found[0];
                var passive=_mode==7?_state.EigrpPassiveInterfaces:_state.OspfPassiveInterfaces;
                passive.RemoveAll(x=>string.Equals(x,ifaceName,StringComparison.OrdinalIgnoreCase));
                if(!remove)passive.Add(ifaceName);
                ConfigurationChanged?.Invoke();return "";
            }
            if(_mode==7 && (tokens[0]=="network" || (tokens.Length>1 && tokens[0]=="no" && tokens[1]=="network"))) // CERTEXAM_R84F1_EIGRP_NO_NETWORK_DISPATCH
            {
                int offset=tokens[0]=="no"?1:0;
                if(tokens.Length!=offset+2 && tokens.Length!=offset+3)return "% Invalid EIGRP network statement.";
                if(tokens[offset]!="network" || !TopologyStaticRouting.ParseIp(tokens[offset+1],out _))
                    return "% Invalid EIGRP network address.";
                string wildcard=tokens.Length==offset+3?tokens[offset+2]:"";
                if(wildcard.Length>0 && !TopologyStaticRouting.ParseIp(wildcard,out _))
                    return "% Invalid wildcard mask.";
                string expression=tokens[offset+1]+(wildcard.Length>0?" "+wildcard:"");
                _state.EigrpNetworks.RemoveAll(n=>string.Equals(n,expression,StringComparison.OrdinalIgnoreCase));
                if(offset==0)_state.EigrpNetworks.Add(expression);
                ConfigurationChanged?.Invoke();return "";
            }
            if(_mode==7 && tokens.Length>0 && ((tokens[0]=="redistribute") ||
                (tokens.Length>1 && tokens[0]=="no" && tokens[1]=="redistribute")))
            {
                bool remove=tokens[0]=="no";
                int p=remove?1:0;
                if(tokens.Length< p+3 || tokens[p+1]!="bgp" || !int.TryParse(tokens[p+2],out int asn) || asn<1)
                    return "% Invalid BGP redistribution autonomous system.";
                if(remove)
                {
                    if(tokens.Length!=4 || !_state.EigrpRedistributeBgp || asn!=_state.EigrpRedistributeBgpAs)
                        return "% BGP redistribution is not configured for that AS.";
                    _state.EigrpRedistributeBgp=false;
                    ConfigurationChanged?.Invoke();return "";
                }
                if(tokens.Length!=9 || !_state.BgpEnabled || _state.BgpAs!=asn)
                    return "% Configure a matching BGP process before redistribution.";
                if(!int.TryParse(tokens[4],out int bw) || bw<1 || bw>10000000 ||
                   !int.TryParse(tokens[5],out int delay) || delay<1 || delay>16777215 ||
                   !int.TryParse(tokens[6],out int reliability) || reliability<1 || reliability>255 ||
                   !int.TryParse(tokens[7],out int load) || load<1 || load>255 ||
                   !int.TryParse(tokens[8],out int mtu) || mtu<1 || mtu>65535)
                    return "% Invalid EIGRP redistribution seed metric.";
                // Initial educational classic K1/K3 metric model; preserve explicit input.
                _state.EigrpRedistributeBgp=true;
                _state.EigrpRedistributeBgpAs=asn;
                _state.EigrpBgpBandwidth=bw;
                _state.EigrpBgpDelay=delay;
                _state.EigrpBgpReliability=reliability;
                _state.EigrpBgpLoad=load;
                _state.EigrpBgpMtu=mtu;
                ConfigurationChanged?.Invoke();return "";
            }
            if(_mode==7 && c=="auto-summary")
                return "% EIGRP auto-summary configuration is not implemented in this foundation release.";
            if (_mode == 2 && (tokens.Length == 5 && c.StartsWith("router ospf ", StringComparison.Ordinal) ||
                tokens.Length == 6 && c.StartsWith("no router ospf ", StringComparison.Ordinal)))
                return ConfigureOspfVrf(tokens);
            if (_mode == 2 && !IsNxos && tokens.Length == 4 &&
                tokens[0] == "no" && tokens[1] == "router" && tokens[2] == "ospf")
            {
                if (!int.TryParse(tokens[3], out int process) || process is < 1 or > 65535)
                    return "% Invalid OSPF process ID.";
                if (!_state.OspfEnabled || _state.OspfProcessId != process)
                    return "% OSPF process not configured.";
                RemoveGlobalOspf(process);
                ConfigurationChanged?.Invoke();
                return "";
            }
            if (_mode == 26) return ConfigureOspfVrfProcess(tokens);
            if(_mode==2 && tokens.Length==3 && tokens[0]=="router" && tokens[1]=="ospf")
            {
                if(!int.TryParse(tokens[2],out int process) || process<1 || process>65535)
                    return "% Invalid OSPF process ID.";
                if (_state.RoutingFeatures.OspfVrfProcesses.Any(item => item.Id == process))
                    return "% OSPF process ID is assigned to a VRF.";
                _state.OspfEnabled=true;_state.OspfProcessId=process;_mode=6;
                ConfigurationChanged?.Invoke();return "";
            }
            if(_mode==6 && tokens.Length==2 && tokens[0]=="router-id")
            {
                if(!TopologyStaticRouting.ParseIp(tokens[1],out uint rid) || rid==0) return "% Invalid OSPF router ID.";
                _state.OspfRouterId=TopologyStaticRouting.Format(rid);
                ConfigurationChanged?.Invoke();return "";
            }
            if(_mode==6 && ((tokens.Length>=4 && tokens[0]=="redistribute" && tokens[1]=="bgp") ||
                               (tokens.Length>=4 && tokens[0]=="no" && tokens[1]=="redistribute" && tokens[2]=="bgp")))
            {
                bool remove=tokens[0]=="no";
                int offset=remove?1:0;
                if(tokens.Length<offset+4 || !int.TryParse(tokens[offset+2],out int bgpAs) || bgpAs<1 ||
                   tokens[offset+3]!="subnets")
                    return "% Usage: redistribute bgp <as> subnets [metric <value>] [metric-type 1|2].";
                if(remove)
                {
                    if(tokens.Length!=5)return "% Invalid redistribution removal syntax.";
                    _state.OspfRedistributeBgp=false;
                    _state.OspfRedistributeBgpAs=0;
                    _state.OspfBgpRouteMap="";
                    _state.OspfExternalMetric=20;
                    _state.OspfExternalType=2;
                    ConfigurationChanged?.Invoke();return "";
                }
                if(!_state.BgpEnabled || bgpAs!=_state.BgpAs)
                    return "% BGP source AS is not configured on this router.";
                int metric=20,type=2;
                string policy="";
                for(int x=4;x<tokens.Length;x+=2)
                {
                    if(x+1>=tokens.Length)return "% Invalid OSPF external route option.";
                    if(tokens[x]=="route-map")
                    {
                        if(x+2!=tokens.Length)return "% Route-map must be the final option.";
                        policy=tokens[x+1];

                    }
                    else
                    {
                        if(!int.TryParse(tokens[x+1],out int value))return "% Invalid OSPF external route option.";
                        if(tokens[x]=="metric" && value>=1 && value<=16777214)metric=value;
                        else if(tokens[x]=="metric-type" && (value==1 || value==2))type=value;
                        else return "% Invalid OSPF external route option.";
                    }
                }
                _state.OspfRedistributeBgp=true;_state.OspfRedistributeBgpAs=bgpAs;
                _state.OspfBgpRouteMap=policy;
                _state.OspfExternalMetric=metric;_state.OspfExternalType=type;
                ConfigurationChanged?.Invoke();return "";
            }
            if(_mode==6 && c=="no router-id")
            {
                _state.OspfRouterId=""; ConfigurationChanged?.Invoke();return "";
            }
            if(_mode==6 && (c=="log-adjacency-changes" || c=="log-adjacency-changes detail" || c=="no log-adjacency-changes"))
            {
                _state.OspfLogAdjacency=c!="no log-adjacency-changes";
                _state.OspfLogDetail=c=="log-adjacency-changes detail";
                ConfigurationChanged?.Invoke();return "";
            }
            if(_mode==6 && tokens.Length==3 && tokens[0]=="auto-cost" && tokens[1]=="reference-bandwidth")
            {
                if(!int.TryParse(tokens[2],out int value) || value<1 || value>1000000)
                    return "% Invalid reference bandwidth.";
                _state.OspfReferenceBandwidthMbps=value;ConfigurationChanged?.Invoke();return "";
            }
            if(_mode==6 && c=="no auto-cost reference-bandwidth")
            { _state.OspfReferenceBandwidthMbps=100;ConfigurationChanged?.Invoke();return ""; }
            if(_mode==6 && (tokens[0]=="network" || tokens[0]=="no"))
            {
                int offset=tokens[0]=="no"?1:0;
                if(tokens.Length!=offset+5 || tokens[offset]!="network" ||
                    tokens[offset+3]!="area" ||
                    !TopologyStaticRouting.ParseIp(tokens[offset+1],out _) ||
                    !TopologyStaticRouting.ParseIp(tokens[offset+2],out _) ||
                    !int.TryParse(tokens[offset+4],out int area) || area<0 || area>65535)
                    return "% Invalid OSPF network statement.";
                _state.OspfNetworks.RemoveAll(x=>x.Network==tokens[offset+1] &&
                    x.Wildcard==tokens[offset+2] && x.Area==area);
                if(offset==0) _state.OspfNetworks.Add(new TopologyOspfNetwork {
                    Network=tokens[1],Wildcard=tokens[2],Area=area});
                ConfigurationChanged?.Invoke();return "";
            }
            if(_mode==2 && tokens.Length is 2 or 3 && tokens[0]=="router" && tokens[1]=="isis")
            {
                if(_device.Kind!="Router" && _device.Kind!="Layer3Switch")return "% IS-IS requires a router or Layer 3 switch.";
                string tag=tokens.Length==3?tokens[2]:"";
                if(tag.Length>64 || tag.Any(ch=>!char.IsLetterOrDigit(ch)&&ch!='-'&&ch!='_'))return "% Invalid IS-IS process tag.";
                var features=_state.RoutingFeatures;
                var settings=features.FindIsisProcess(tag);
                if(settings==null)
                {
                    if(!features.Isis.Enabled)settings=features.Isis;
                    else
                    {
                        if(IsNxos)return "% Multiple IS-IS processes require the IOS router profile.";
                        settings=new();
                        features.AdditionalIsisProcesses.Add(settings);
                    }
                }
                _isisProcessTag=tag;
                settings.Enabled=true;settings.Tag=tag;_mode=13;ConfigurationChanged?.Invoke();return "";
            }
            if(_mode==2 && (c=="no router isis" || tokens.Length==4 && tokens[0]=="no" && tokens[1]=="router" && tokens[2]=="isis"))
            {
                var features=_state.RoutingFeatures;
                var settings=tokens.Length==4?features.FindIsisProcess(tokens[3]):features.Isis;
                if(settings?.Enabled!=true)return "% IS-IS process is not configured.";
                var boundInterfaces=_state.Running.Values.Where(i=>features.BoundIsisTag(i.IsisProcessTag).Equals(settings.Tag,StringComparison.OrdinalIgnoreCase)).ToArray();
                if(settings==features.Isis)
                {
                    features.Isis=features.AdditionalIsisProcesses.FirstOrDefault()??new();
                    features.AdditionalIsisProcesses.Remove(features.Isis);
                }
                else features.AdditionalIsisProcesses.Remove(settings);
                foreach(var iface in boundInterfaces){iface.IsisIpv6Enabled=false;iface.IsisEnabled=false;iface.IsisProcessTag="";iface.IsisCircuitType="";iface.IsisMetric=null;iface.IsisMetricL1=null;iface.IsisMetricL2=null;iface.IsisHelloInterval=null;iface.IsisHelloMultiplier=null;iface.IsisPassive=false;iface.IsisPointToPoint=false;iface.IsisPriorityL1=null;iface.IsisPriorityL2=null;}
                ConfigurationChanged?.Invoke();return "";
            }
            if(_mode==13)
            {
                bool removeLeak=tokens[0]=="no";
                var leakTokens=removeLeak?tokens.Skip(1).ToArray():tokens;
                if(leakTokens.Length>=3&&string.Join(" ",leakTokens.Take(3))=="redistribute isis ipv6")
                    return SetIsisIpv6Interlevel(leakTokens,!removeLeak);
                if(!IsNxos&&leakTokens.Length is 6 or 8&&string.Join(" ",leakTokens.Take(6))=="redistribute isis ip level-2 into level-1")
                    return SetIsisLeak(!removeLeak,leakTokens.Length==8?leakTokens[7]:"");
                if(!IsNxos&&leakTokens.Length is 6 or 8&&string.Join(" ",leakTokens.Take(6))=="redistribute isis ip level-1 into level-2")
                    return SetIsisUpPolicy(!removeLeak,leakTokens.Length==8?leakTokens[7]:"");
                if(c=="metric-style wide" || c=="no metric-style wide")
                {if(c=="no metric-style wide" && _state.Running.Values.Any(i=>i.IsisProcessTag.Equals(SelectedIsisProcess.Tag,StringComparison.OrdinalIgnoreCase)&&(i.IsisMetric>63||i.IsisMetricL1>63||i.IsisMetricL2>63)))return "% Reduce interface IS-IS metrics to 63 or less before selecting narrow metrics.";
                 SelectedIsisProcess.WideMetrics=c=="metric-style wide";ConfigurationChanged?.Invoke();return "";}
                if(c=="log-adjacency-changes" || c=="no log-adjacency-changes")
                {SelectedIsisProcess.LogAdjacency=c=="log-adjacency-changes";ConfigurationChanged?.Invoke();return "";}
                var settings=SelectedIsisProcess;
                if(tokens.Length==2&&tokens[0]=="vrf"||c=="no vrf")
                {
                    string vrf=c=="no vrf"?"":tokens[1];
                    if(IsNxos||vrf.Length>64||vrf.Any(ch=>!char.IsLetterOrDigit(ch)&&ch!='-'&&ch!='_'))
                        return "% Invalid IOS IS-IS VRF.";
                    if(_state.Running.Values.Any(i=>i.IsisEnabled&&
                        _state.RoutingFeatures.BoundIsisTag(i.IsisProcessTag).Equals(settings.Tag,StringComparison.OrdinalIgnoreCase)&&
                        !i.Vrf.Equals(vrf,StringComparison.OrdinalIgnoreCase)))
                        return "% Remove the IS-IS interface bindings before changing the process VRF.";
                    settings.Vrf=vrf;ConfigurationChanged?.Invoke();return "";
                }
                if(tokens.Length==2 && tokens[0]=="net")
                {
                    if(!TopologyIsisRouting.ValidNet(tokens[1],out _,out _))return "% NET must contain a valid area, six-byte system ID, and NSEL 00.";
                    settings.Net=string.Join(".",tokens[1].Split('.',StringSplitOptions.RemoveEmptyEntries).Select(x=>x.ToUpperInvariant()));
                    ConfigurationChanged?.Invoke();return "";
                }
                if(tokens.Length==3 && tokens[0]=="no" && tokens[1]=="net" && settings.Net.Equals(tokens[2],StringComparison.OrdinalIgnoreCase))
                {settings.Net="";ConfigurationChanged?.Invoke();return "";}
                if(tokens.Length==2 && tokens[0]=="is-type" && tokens[1] is "level-1" or "level-1-2" or "level-2-only")
                {settings.Level=tokens[1];ConfigurationChanged?.Invoke();return "";}
            }
            if(_mode==2 && c=="router rip")
            {
                if(_device.Kind!="Router" && _device.Kind!="Layer3Switch")return "% RIP requires a router or Layer 3 switch.";
                _state.RipEnabled=true;_mode=5;ConfigurationChanged?.Invoke();return "";
            }
            if(_mode==2 && c=="no router rip")
            { _state.RipEnabled=false;_state.RipNetworks.Clear();_state.RoutingFeatures.Rip=new(){Interfaces=_state.RoutingFeatures.Rip.Interfaces};if(_topology!=null)TopologyRipRouting.Reset(_topology,_device);ConfigurationChanged?.Invoke();return ""; }
            if(_mode==5)
            {
                if(c=="version 2") { _state.RipVersion=2;ConfigurationChanged?.Invoke();return ""; }
                if(c=="no auto-summary" || c=="auto-summary")
                { _state.RipAutoSummary=c=="auto-summary";ConfigurationChanged?.Invoke();return ""; }
                if(tokens.Length==2 && (tokens[0]=="network" || tokens[0]=="no network"))
                {
                    if(!TopologyStaticRouting.ParseIp(tokens[1],out _))return "% Invalid RIP network.";
                    _state.RipNetworks.RemoveAll(x=>string.Equals(x,tokens[1],StringComparison.OrdinalIgnoreCase));
                    if(tokens[0]=="network")_state.RipNetworks.Add(tokens[1]);
                    ConfigurationChanged?.Invoke();return "";
                }
                if(tokens.Length==3 && tokens[0]=="no" && tokens[1]=="network")
                {
                    _state.RipNetworks.RemoveAll(x=>string.Equals(x,tokens[2],StringComparison.OrdinalIgnoreCase));
                    ConfigurationChanged?.Invoke();return "";
                }
            }
            bool removeStaticRoute = tokens[0] == "no";
            int routeOffset = removeStaticRoute ? 3 : 2;
            if (_mode == 2 && tokens.Length >= routeOffset + 3 &&
                tokens[routeOffset - 2] == "ip" && tokens[routeOffset - 1] == "route")
            {
                bool remove = removeStaticRoute;
                int offset = routeOffset;
                string vrf = "", nextHopVrf = "";
                if (tokens[offset] == "vrf")
                {
                    vrf = tokens[offset + 1];
                    offset += 2;
                    if (IsNxos || _device.Kind != "Router" || !KnownIpv4Vrf(vrf))
                        return "% Unknown IOS IPv4 VRF. Assign it to an interface first.";
                    if (tokens.Length == offset + 5 && tokens[offset + 3] == "nexthop-vrf")
                    {
                        nextHopVrf = tokens[offset + 4];
                        if (vrf.Equals(nextHopVrf, StringComparison.OrdinalIgnoreCase) ||
                            (!remove && !_state.Running.Values.Any(port =>
                                port.Vrf.Equals(nextHopVrf, StringComparison.OrdinalIgnoreCase))))
                            return "% Select a different IPv4 next-hop VRF assigned to an interface.";
                    }
                    if ((tokens.Length != offset + 3 && nextHopVrf.Length == 0) ||
                        !TopologyStaticRouting.ParseIp(tokens[offset + 2], out _))
                        return "% Expected VRF, network, mask, and IPv4 next hop.";
                }
                else if (tokens.Length > offset + 4) return "% Invalid static route.";
                if(_device.Kind!="Router" && _device.Kind!="Layer3Switch") return "% IP routing requires a router or Layer 3 switch.";
                if(!TopologyStaticRouting.ParseIp(tokens[offset],out var net) ||
                   !TopologyStaticRouting.ParseMask(tokens[offset+1],out var mask))
                    return "% Invalid static route network or mask.";
                if((net & mask)!=net) return "% Network address must match subnet mask.";
                if (nextHopVrf.Length > 0 && mask == 0) return "% A leaked route requires an explicit non-default prefix.";
                string nextHop="", exitInterface="";
                var target=tokens[offset+2];
                if(TopologyStaticRouting.ParseIp(target,out var next))
                    nextHop=TopologyStaticRouting.Format(next);
                else if(target.Equals("Null0",StringComparison.OrdinalIgnoreCase))exitInterface="Null0";
                else
                {
                    var names=InterfaceOptions(target);
                    if(names.Length!=1) return names.Length==0 ? "% Invalid exit interface." : "% Ambiguous exit interface.";
                    exitInterface=names[0];
                }
                if(tokens.Length>offset+3 && nextHopVrf.Length == 0)
                {
                    if(exitInterface.Length==0 || !TopologyStaticRouting.ParseIp(tokens[offset+3],out next))
                        return "% Expected exit interface followed by IPv4 next hop.";
                    nextHop=TopologyStaticRouting.Format(next);
                }
                var routes=_state.StaticRoutes;
                routes.RemoveAll(r=>r.Vrf.Equals(vrf,StringComparison.OrdinalIgnoreCase) && r.Network==tokens[offset] && r.Mask==tokens[offset+1] &&
                    r.NextHop==nextHop && r.NextHopVrf.Equals(nextHopVrf, StringComparison.OrdinalIgnoreCase) && r.ExitInterface==exitInterface && r.Distance==1 && r.TrackId==0 && !r.Bfd);
                if(!remove) routes.Add(new TopologyStaticRoute { Vrf=vrf, Network=tokens[offset],Mask=tokens[offset+1],
                    NextHop=nextHop, NextHopVrf=nextHopVrf, ExitInterface=exitInterface });
                ConfigurationChanged?.Invoke();return "";
            }
            if (_mode==2 && c=="no ip domain-lookup") { _state.DomainLookupEnabled=false; ConfigurationChanged?.Invoke(); return ""; }
            if (_mode==2 && c=="ip domain-lookup") { _state.DomainLookupEnabled=true; ConfigurationChanged?.Invoke(); return ""; }
            if(_mode==2 && IsSwitch)
            {
                if(c is "spanning-tree mode pvst" or "spanning-tree mode rapid-pvst")
                {
                    _state.RoutingFeatures.Mst.Enabled = false;
                    _state.SpanningTreeRapid=tokens[2]=="rapid-pvst";
                    _state.RoutingFeatures.ExplicitPvstMode = !IsNxos && !_state.SpanningTreeRapid;
                    ConfigurationChanged?.Invoke(); return "";
                }
                if (c is "spanning-tree portfast default" or "no spanning-tree portfast default" or
                    "spanning-tree portfast bpduguard default" or "no spanning-tree portfast bpduguard default")
                {
                    bool enabled = tokens[0] != "no";
                    if (c.Contains("bpduguard")) _state.SpanningTreeBpduGuardDefault = enabled;
                    else _state.SpanningTreePortFastDefault = enabled;
                    if (_topology != null) TopologySpanningTree.ObserveGuards(_topology);
                    ConfigurationChanged?.Invoke();
                    return "";
                }
                int offset = tokens[0] == "no" ? 1 : 0;
                if (tokens.Skip(offset).Take(2).SequenceEqual(new[] { "spanning-tree", "vlan" }))
                {
                    if (tokens.Length < offset + 3 || !VlanList(tokens[offset + 2], out var vlans) || vlans.Count == 0)
                        return "% Invalid VLAN list.";
                    if (tokens.Length == offset + 3)
                    {
                        foreach (int vlan in vlans)
                        {
                            if (vlan == 1) _state.SpanningTreeDisabled = offset == 1;
                            else if (offset == 1) _state.SpanningTreeDisabledVlans.Add(vlan);
                            else _state.SpanningTreeDisabledVlans.Remove(vlan);
                        }
                    }
                    else if (offset == 1 && tokens.Length == 5 && tokens[4] == "priority")
                    {
                        foreach (int vlan in vlans)
                            if (vlan == 1) _state.SpanningTreePriority = null;
                            else _state.SpanningTreeVlanPriorities.Remove(vlan);
                    }
                    else if (offset == 0 && tokens.Length == 5 && tokens[3] == "priority" &&
                        int.TryParse(tokens[4], out int priority) && priority is >= 0 and <= 61440 && priority % 4096 == 0)
                    {
                        foreach (int vlan in vlans)
                            if (vlan == 1) _state.SpanningTreePriority = priority;
                            else _state.SpanningTreeVlanPriorities[vlan] = priority;
                    }
                    else return "% Use spanning-tree vlan <list> priority <0-61440 in increments of 4096>.";
                    ConfigurationChanged?.Invoke();
                    return "";
                }
                if(tokens[0]=="vlan" && ValidVlan(tokens[1],out var vid))
                {
                    if (_state.Vlans.TryAdd(vid, vid == 1 ? "default" : "vlan" + vid)) SaveFlashVlanDatabase();
                    _vlan = vid;
                    _mode = 4;
                    ConfigurationChanged?.Invoke();
                    return "";
                }
                if(tokens[0]=="vlan")return "% VLAN ID must be between 1 and 4094.";
                if(c.StartsWith("ip default-gateway ",StringComparison.OrdinalIgnoreCase))
                { if(!IPv4(tokens[2]))return "% Invalid IPv4 address"; _state.DefaultGateway=tokens[2];ConfigurationChanged?.Invoke();return ""; }
                if(c=="ip routing" && IsLayer3Switch){_state.IpRouting=true;ProtocolEventJournal.Record(_topology,_device,"VLAN","ip routing enabled");ConfigurationChanged?.Invoke();return "";}
                if(c=="no ip routing" && IsLayer3Switch){_state.IpRouting=false;ProtocolEventJournal.Record(_topology,_device,"VLAN","ip routing disabled");ConfigurationChanged?.Invoke();return "";}
            }
            if(_mode==4 && tokens[0]=="name")
            {
                _state.Vlans[_vlan] = raw.Substring(raw.IndexOf(' ') + 1).Trim();
                SaveFlashVlanDatabase();
                ConfigurationChanged?.Invoke();
                return "";
            }
            if(tokens[0]=="hostname"&&_mode==2)
            {
                var name=tokens[1];
                if(name.Length is < 1 or > 63 || !TopologyDeviceConfigCommands.ValidHostname(name))return "% Invalid hostname";
                _state.Hostname=name;_r84eConfigDirty=true;return "";
            }
            if(_mode==3 && (tokens[0]=="ip" || tokens[0]=="no") &&
                ((tokens.Length==5 && tokens[0]=="ip" && tokens[1]=="ospf" && tokens[3]=="area") ||
                 (tokens.Length==6 && tokens[0]=="no" && tokens[1]=="ip" && tokens[2]=="ospf" && tokens[4]=="area")))
            {
                bool remove=tokens[0]=="no";
                int offset=remove?3:2;
                if(_device.Kind!="Router" && _device.Kind!="Layer3Switch")
                    return "% OSPF requires a router or Layer 3 switch.";
                if(!int.TryParse(tokens[offset],out int process) || process<1 || process>65535 ||
                   !int.TryParse(tokens[offset+2],out int area) || area<0 || area>65535)
                    return "% Invalid OSPF process or area.";
                if(!_state.Running.TryGetValue(_iface,out var currentInterface))
                    return "% Interface not configured.";
                if(remove)
                {
                    if(currentInterface.OspfProcess==process && currentInterface.OspfArea==area)
                    { currentInterface.OspfProcess=null;currentInterface.OspfArea=null; }
                }
                else
                {
                    if (currentInterface.Vrf.Length > 0)
                        return "% Use network statements under router ospf <process> vrf <name>.";
                    if (_state.RoutingFeatures.OspfVrfProcesses.Any(item => item.Id == process))
                        return "% OSPF process ID is assigned to a VRF.";
                    if(_state.OspfEnabled && _state.OspfProcessId!=process)
                        return "% Simulated OSPF supports one process per router.";
                    _state.OspfEnabled=true;
                    _state.OspfProcessId=process;
                    currentInterface.OspfProcess=process;
                    currentInterface.OspfArea=area;
                }
                ConfigurationChanged?.Invoke();return "";
            }
            if(tokens[0]=="interface"&&_mode==2)
            {
                var found=InterfaceOptions(tokens[1]);
                if(found.Length==0)return "% Invalid interface name";
                if(found.Length>1)return "% Ambiguous interface: "+tokens[1];
                _iface=found[0];
                if (IsSwitch && TopologyEtherChannel.GroupNumber(_iface, out _) && !_state.Running.ContainsKey(_iface))
                    _state.Running[_iface] = new TopologyCliInterface { AdminUp = true };
                if (TopologyGre.IsTunnel(_iface) && !_state.Running.ContainsKey(_iface))
                {
                    _state.Running[_iface] = new TopologyCliInterface { AdminUp = true };
                    ConfigurationChanged?.Invoke();
                }
                if(TopologyVlans.Subinterface(_iface)&&!_state.Running.ContainsKey(_iface))
                    _state.Running[_iface]=new TopologyCliInterface{AdminUp=true};
                if(_iface.StartsWith("Vlan",StringComparison.OrdinalIgnoreCase) && !_state.Running.ContainsKey(_iface))
                {
                    var id=int.Parse(_iface.Substring(4));
                    if (_state.Vlans.TryAdd(id, id == 1 ? "default" : "vlan" + id)) SaveFlashVlanDatabase();
                    _state.Running[_iface]=new TopologyCliInterface { AdminUp=true };
                }
                if(_iface.StartsWith("Loopback",StringComparison.OrdinalIgnoreCase) && !_state.Running.ContainsKey(_iface))
                {
                    // IOS XE brings newly created Loopback interfaces operationally up.
                    // Emit the transition once at creation, not when revisiting the interface.
                    _state.Running[_iface]=new TopologyCliInterface { AdminUp=true };
                    string stamp=TopologyTimeSync.SyslogTimestamp(_topology, _device);
                    // R70: do not synthesize line-protocol UP on address configuration;
                    // link-state observer is authoritative for physical transitions.
                    ConfigurationChanged?.Invoke();
                }
                // The topology may gain physical interfaces after the CLI object was initialized.
                // InterfaceOptions may list such ports before Running has a corresponding entry.
                if (!_state.Running.ContainsKey(_iface))
                {
                    if (!(_device.Interfaces ?? new List<string>()).Any(p =>
                        string.Equals(p, _iface, StringComparison.OrdinalIgnoreCase)))
                        return "% Interface is unavailable on this device.";
                    _state.Running[_iface] = new TopologyCliInterface {
                        AdminUp = TopologyLinkRuntime.AdministrativeUp(_device, _iface)
                    };
                }
                _mode=3;return "";
            }
            if(_mode==3)
            {
                if (!_state.Running.TryGetValue(_iface, out var iface))
                    return "% Interface configuration state unavailable; select the interface again.";
                if (tokens.SequenceEqual(new[] {"no", "ip", "mtu"}) || tokens.Take(2).SequenceEqual(new[] {"ip", "mtu"}))
                {
                    if (IsNxos || (_device.Kind != "Router" && !iface.RoutedPort &&
                        !(_device.Kind == "Layer3Switch" && _iface.StartsWith("Vlan", StringComparison.OrdinalIgnoreCase))))
                        return "% IPv4 MTU requires a simulated IOS routed interface.";
                    if (tokens[0] == "no") iface.Ipv4Mtu = null;
                    else
                    {
                        if (tokens.Length != 3 || !int.TryParse(tokens[2], out int mtu) || mtu is < 68 or > 1500)
                            return "% IPv4 MTU must be between 68 and 1500 bytes.";
                        iface.Ipv4Mtu = mtu;
                    }
                    ConfigurationChanged?.Invoke();
                    return "";
                }
                if (c.StartsWith("bfd interval ", StringComparison.Ordinal) || c == "no bfd interval")
                {
                    if (_device.Kind != "Router" || IsNxos) return "% BFD requires the simulated IOS router.";
                    if (c == "no bfd interval")
                        iface.BfdInterval = iface.BfdMinReceive = iface.BfdMultiplier = 0;
                    else
                    {
                        if (tokens.Length != 7 || tokens[3] != "min_rx" || tokens[5] != "multiplier" ||
                            !int.TryParse(tokens[2], out int transmit) || transmit is < 50 or > 30000 ||
                            !int.TryParse(tokens[4], out int receive) || receive is < 50 or > 30000 ||
                            !int.TryParse(tokens[6], out int multiplier) || multiplier is < 2 or > 50)
                            return "% Use bfd interval <50-30000> min_rx <50-30000> multiplier <2-50>.";
                        iface.BfdInterval = transmit;
                        iface.BfdMinReceive = receive;
                        iface.BfdMultiplier = multiplier;
                    }
                    ConfigurationChanged?.Invoke();
                    return "";
                }
                if (tokens.Last() == "bfd" && tokens.Skip(tokens[0] == "no" ? 1 : 0).Take(2).SequenceEqual(new[] {"ip", "eigrp"}))
                {
                    if (_device.Kind != "Router" || IsNxos || iface.Vrf.Length != 0 ||
                        !int.TryParse(tokens[^2], out int asn) || asn is < 1 or > 65535)
                        return "% EIGRP BFD requires a global IPv4 IOS router interface and valid AS.";
                    if (tokens[0] != "no") iface.EigrpBfdAs = asn;
                    else if (iface.EigrpBfdAs == asn) iface.EigrpBfdAs = 0;
                    ConfigurationChanged?.Invoke();
                    return "";
                }
                if (c == "no bfd echo")
                {
                    if (_device.Kind != "Router" || IsNxos) return "% BFD requires the simulated IOS router.";
                    iface.BfdEchoDisabled = true;
                    ConfigurationChanged?.Invoke();
                    return "";
                }
                if (c is "ip ospf bfd" or "no ip ospf bfd" or "ip ospf bfd disable" or "no ip ospf bfd disable")
                {
                    if (_device.Kind != "Router" || IsNxos || iface.Vrf.Length != 0)
                        return "% OSPF BFD requires a global IPv4 IOS router interface.";
                    iface.OspfBfd = c == "ip ospf bfd";
                    iface.OspfBfdDisabled = c == "ip ospf bfd disable";
                    ConfigurationChanged?.Invoke();
                    return "";
                }
                if(tokens.Length==3&&tokens[0]=="vrf"&&tokens[1]=="forwarding"||c=="no vrf forwarding")
                {
                    string vrf=c=="no vrf forwarding"?"":tokens[2];
                    if(IsNxos||_device.Kind!="Router"||vrf.Length>64||vrf.Any(ch=>!char.IsLetterOrDigit(ch)&&ch!='-'&&ch!='_'))
                        return "% Invalid IOS interface VRF.";
                    if (vrf.Length > 0 && TopologyGre.IsTunnel(_iface) && !TopologyGre.VrfAware(iface))
                        return "% Tunnel VRFs require unprotected GRE over IPv4.";
                    if(iface.Vrf.Equals(vrf,StringComparison.OrdinalIgnoreCase))return "";
                    if(iface.IsisEnabled||iface.OspfProcess.HasValue||iface.DhcpEnabled||iface.Ipv6Address.Length>0)
                        return "% Remove routing bindings and DHCP or IPv6 configuration before changing the interface VRF.";
                    iface.Vrf=vrf;iface.Address="unassigned";iface.Mask="";
                    ConfigurationChanged?.Invoke();return "";
                }
                if(tokens.Length is 3 or 4 && tokens[0]=="ip" && tokens[1]=="router" && tokens[2]=="isis")
                {
                    string tag=tokens.Length==4?tokens[3]:"";
                    var process=_state.RoutingFeatures.FindIsisProcess(tag);
                    if(process==null || !TopologyIsisRouting.ValidNet(process.Net,out _,out _))return "% Configure router isis and a valid NET before enabling an interface.";
                    if(!process.Vrf.Equals(iface.Vrf,StringComparison.OrdinalIgnoreCase))return "% IS-IS process and interface VRFs must match.";
                    if(iface.IsisEnabled&&!_state.RoutingFeatures.BoundIsisTag(iface.IsisProcessTag).Equals(tag,StringComparison.OrdinalIgnoreCase))return "% Remove the existing IS-IS interface binding first.";
                    iface.IsisEnabled=true;iface.IsisProcessTag=tag;ConfigurationChanged?.Invoke();return "";
                }
                if(tokens.Length is 4 or 5 && tokens[0]=="no" && tokens[1]=="ip" && tokens[2]=="router" && tokens[3]=="isis")
                {
                    string tag=tokens.Length==5?tokens[4]:iface.IsisProcessTag;
                    if(iface.IsisEnabled && iface.IsisProcessTag.Equals(tag,StringComparison.OrdinalIgnoreCase))
                    {iface.IsisIpv6Enabled=false;iface.IsisEnabled=false;iface.IsisProcessTag="";}
                    ConfigurationChanged?.Invoke();return "";
                }
                if(tokens.Length==3 && tokens[0]=="isis" && tokens[1]=="circuit-type" && tokens[2] is "level-1" or "level-1-2" or "level-2-only")
                {iface.IsisCircuitType=tokens[2];ConfigurationChanged?.Invoke();return "";}
                if(c=="no isis circuit-type") {iface.IsisCircuitType="";ConfigurationChanged?.Invoke();return "";}
                if(tokens.Length==3 && tokens[0]=="isis" && tokens[1]=="metric")
                {
                    if(!int.TryParse(tokens[2],out int metric)||metric<1||metric>((_state.RoutingFeatures.FindIsisProcess(iface.IsisProcessTag)??_state.RoutingFeatures.Isis).WideMetrics?16777215:63))return "% IS-IS metric is outside the configured metric-style range.";
                    iface.IsisMetric=metric;ConfigurationChanged?.Invoke();return "";
                }
                if(c=="isis network point-to-point" || c=="no isis network point-to-point")
                {iface.IsisPointToPoint=c=="isis network point-to-point";ConfigurationChanged?.Invoke();return "";}
                if(c=="no isis metric") {iface.IsisMetric=null;ConfigurationChanged?.Invoke();return "";}
                if(tokens.Length==2 && tokens[0]=="bandwidth")
                {
                    if(!int.TryParse(tokens[1],out int value) || value<1 || value>10000000)
                        return "% Bandwidth must be between 1 and 10000000 Kbit/sec.";
                    iface.EigrpBandwidthKbps=value;ConfigurationChanged?.Invoke();return "";
                }
                if(tokens.Length==2 && tokens[0]=="delay")
                {
                    if(!int.TryParse(tokens[1],out int value) || value<1 || value>16777215)
                        return "% Delay must be between 1 and 16777215 tens of microseconds.";
                    iface.EigrpDelayTensUsec=value;ConfigurationChanged?.Invoke();return "";
                }
                if(c=="no bandwidth") {iface.EigrpBandwidthKbps=null;ConfigurationChanged?.Invoke();return "";}
                if(c=="no delay") {iface.EigrpDelayTensUsec=null;ConfigurationChanged?.Invoke();return "";}
                if(tokens.Length==4 && tokens[0]=="ip" && tokens[1]=="ospf" && tokens[2]=="cost")
                {
                    if(!int.TryParse(tokens[3],out int cost) || cost<1 || cost>65535)
                        return "% Invalid OSPF cost (1-65535).";
                    iface.OspfCost=cost;ConfigurationChanged?.Invoke();return "";
                }
                if(tokens.Length==4 && tokens[0]=="ip" && tokens[1]=="ospf" &&
                   (tokens[2]=="hello-interval" || tokens[2]=="dead-interval"))
                {
                    if(!int.TryParse(tokens[3],out int seconds) || seconds<1 || seconds>65535)
                        return "% OSPF interval must be between 1 and 65535 seconds.";
                    if(tokens[2]=="hello-interval")iface.OspfHelloInterval=seconds;
                    else iface.OspfDeadInterval=seconds;
                    ConfigurationChanged?.Invoke();return "";
                }
                if(c=="no ip ospf hello-interval")
                {iface.OspfHelloInterval=null;ConfigurationChanged?.Invoke();return "";}
                if(c=="no ip ospf dead-interval")
                {iface.OspfDeadInterval=null;ConfigurationChanged?.Invoke();return "";}
                if(c=="no ip ospf cost")
                {iface.OspfCost=null;ConfigurationChanged?.Invoke();return "";}
                if (IsSwitch && !iface.RoutedPort &&
                    _iface.Contains("Ethernet",StringComparison.OrdinalIgnoreCase) &&
                    !TopologyVlans.Subinterface(_iface) && ConfigureSpanningTreePort(c, iface))
                {
                    if (_topology != null) TopologySpanningTree.ObserveGuards(_topology);
                    ConfigurationChanged?.Invoke();
                    return "";
                }
                if(c=="shutdown")
                {
                    bool changed = iface.AdminUp;
                    iface.SpanningTreeBpduGuardTripped = false;
                    iface.AdminUp=false;
                    TopologySwitchSecurity.Reset(_device, _iface);
                    TopologyIpv6Neighbors.ClearPort(_device, _iface);
                    if(changed) RecordInterfaceChange(_iface, false);
                    ConfigurationChanged?.Invoke();return "";
                }
                if(IsSwitch&&c=="no channel-group")
                {
                    iface.ChannelGroup=0;iface.ChannelMode="";
                    ConfigurationChanged?.Invoke();return "";
                }
                if(IsSwitch&&tokens[0]=="channel-group")
                {
                    if(tokens.Length!=4||!int.TryParse(tokens[1],out int group)||group is <1 or >48||
                        !_device.Interfaces.Contains(_iface) || !TopologyDiscovery.Ethernet(_iface))
                        return "% EtherChannel requires a physical Ethernet interface and group 1-48.";
                    if (iface.RoutedPort && (!IsLayer3Switch || iface.Address != "unassigned" ||
                        iface.Ipv6Address.Length != 0 || iface.DhcpEnabled || iface.Vrf.Length != 0 ||
                        iface.IsisEnabled || iface.OspfProcess.HasValue || iface.Ospfv3Process.Length != 0))
                        return "% Clear Layer 3 settings on the member and configure them on the port channel.";
                    if(IsNxos&&tokens[3] is "desirable" or "auto")return "% PAgP is unavailable on this switch profile.";
                    string name = "Port-channel" + group;
                    if (!_state.Running.TryGetValue(name, out var aggregate))
                        _state.Running[name] = aggregate = new() { AdminUp = true, RoutedPort = iface.RoutedPort };
                    if (aggregate.RoutedPort != iface.RoutedPort) return "% Member and port channel must be in the same Layer 2/Layer 3 mode.";
                    if (aggregate.ChannelSwitchportConfigured) CopyChannelSwitchport(aggregate, iface);
                    iface.ChannelGroup=group;iface.ChannelMode=tokens[3];
                    ConfigurationChanged?.Invoke();return "";
                }
                if(c=="no shutdown")
                {
                    bool changed = !iface.AdminUp;
                    iface.AdminUp=true;
                    if (_topology != null) TopologySpanningTree.ObserveGuards(_topology);
                    if(changed) RecordInterfaceChange(_iface,
                        IsOperationalPort(_iface,iface));
                    ConfigurationChanged?.Invoke();return DuplicateAddressWarning();
                }
                if(c is "ip address dhcp" or "no ip address dhcp")
                {
                    if(_topology==null)return "% Open this device in a topology to use DHCP.";
                    if(!TopologyDhcpServer.ClientPort(_device,_iface))return "% DHCP clients require a router Ethernet interface or switch VLAN management interface.";
                    TopologyDhcpServer.ConfigureClient(_topology,_device,_iface,c=="ip address dhcp");
                    ConfigurationChanged?.Invoke();TopologyDhcpServer.Tick(_topology);return "";
                }
                // R46: IOS-compatible removal of primary IPv4 address.
                // Bare form removes the currently configured primary address.
                // Addressed form is accepted only when the exact address and mask match.
                if(c=="no ip address" ||
                   (tokens.Length==5 && tokens[0]=="no" && tokens[1]=="ip" && tokens[2]=="address"))
                {
                    if(tokens.Length==5)
                    {
                        if(!IPv4(tokens[3]) || !IPv4(tokens[4]) || !ValidMask(tokens[4]))
                            return "% Invalid IPv4 address or subnet mask (use canonical dotted decimal without leading zeros)";
                        if(!string.Equals(iface.Address,tokens[3],StringComparison.OrdinalIgnoreCase) ||
                           !string.Equals(iface.Mask,tokens[4],StringComparison.OrdinalIgnoreCase))
                            return "% Specified IP address and mask are not configured on this interface.";
                    }
                    if(iface.DhcpEnabled&&_topology!=null)TopologyDhcpServer.ConfigureClient(_topology,_device,_iface,false);
                    if(iface.Address!="unassigned" || !string.IsNullOrEmpty(iface.Mask))
                    {
                        iface.Address="unassigned";
                        iface.Mask="";
                        ConfigurationChanged?.Invoke();
                    }
                    return "";
                }
                if(tokens[0]=="description"){iface.Description=raw.Substring(raw.IndexOf(' ')+1).Trim();ConfigurationChanged?.Invoke();return "";}
                if(IsSwitch && !_iface.StartsWith("Vlan",StringComparison.OrdinalIgnoreCase) &&
                    tokens.Length==4 && tokens[0]=="switchport" && tokens[1]=="access" && tokens[2]=="vlan")
                {
                    if(!ValidVlan(tokens[3],out var vlan))return "% VLAN ID must be between 1 and 4094.";
                    if (_state.Vlans.TryAdd(vlan, "vlan" + vlan)) SaveFlashVlanDatabase();
                    iface.AccessVlan=vlan;ApplyChannelSwitchport(iface);ProtocolEventJournal.Record(_topology,_device,"VLAN",_iface+" access VLAN "+vlan);ConfigurationChanged?.Invoke();return "";
                }
                if(tokens.Length==4&&tokens[0]=="ip"&&tokens[1]=="address")
                {
                    if (IsSwitch && (iface.ChannelGroup != 0 ||
                        TopologyEtherChannel.GroupNumber(_iface, out _) && !iface.RoutedPort))
                        return "% Configure IP addresses on a routed port channel.";
                    if(!IPv4(tokens[2])||!IPv4(tokens[3])||!ValidMask(tokens[3]))return "% Invalid IPv4 address or subnet mask (use canonical dotted decimal without leading zeros)";
                    if(iface.DhcpEnabled&&_topology!=null)TopologyDhcpServer.ConfigureClient(_topology,_device,_iface,false);
                    iface.DhcpEnabled=false;iface.Address=tokens[2];iface.Mask=tokens[3];ConfigurationChanged?.Invoke();
                    return DuplicateAddressWarning();
                }
            }
            return "% Command unavailable in this mode.";
        }
        private string DuplicateAddressWarning()
        {
            string message=TopologyDuplicateIpDetector.Conflict(_topology,_device,_iface)??"";
            if(message.Length>0)
            {
                // The CLI returns this warning directly, so keep only the history and remote copy.
                RecordSystemMessage(message);
                _pendingSyslog.RemoveAt(_pendingSyslog.Count-1);
            }
            return message;
        }
        private static bool ValidVlan(string s,out int id) => int.TryParse(s,out id) && id>=1 && id<=4094;
        private bool SviUp(int id)
        {
            if(!_state.Vlans.ContainsKey(id) || !_state.Running.TryGetValue("Vlan"+id,out var svi) || !svi.AdminUp) return false;
            return _topology!=null ? TopologyVlans.SviUp(_topology,_device,"Vlan"+id) :
                (_device.Interfaces??new List<string>()).Any(p=>_state.Running.TryGetValue(p,out var c)&&c.AdminUp&&TopologyVlans.Member(_device,p,id));
        }
        private string ShowVlans()
        {
            var sb=new StringBuilder("VLAN  Name                             Status    Ports");
            var vlans=new Dictionary<int,string>(_state.Vlans);
            bool legacy=TopologySpanningTree.Legacy2960(_device);
            if(legacy)
            {
                vlans.TryAdd(1002,"fddi-default");
                vlans.TryAdd(1003,"token-ring-default");
                vlans.TryAdd(1004,"fddinet-default");
                vlans.TryAdd(1005,"trnet-default");
            }
            foreach(var v in vlans.OrderBy(x=>x.Key))
            {
                var ports=_device.Interfaces.Where(p=>!p.StartsWith("Vlan",StringComparison.OrdinalIgnoreCase)&&
                    !TopologyVlans.Subinterface(p)&&_state.Running.GetValueOrDefault(p)?.Trunk!=true&&
                    TopologyVlans.Member(_device,p,v.Key)).Select(p=>legacy?TopologySpanningTree.PortLabel(p):Alias(p)).Chunk(4).ToArray();
                sb.AppendLine().Append($"{v.Key,-5} {v.Value,-32} active    {string.Join(", ",ports.FirstOrDefault()??Array.Empty<string>())}");
                foreach(var row in ports.Skip(1))sb.AppendLine().Append(' ',49).Append(string.Join(", ",row));
            }
            return sb.ToString();
        }
        private string ShowSvi(string idText)
        {
            if(!ValidVlan(idText,out var id) || !_state.Running.TryGetValue("Vlan"+id,out var svi))return "% Interface not found.";
            bool active=SviUp(id);
            return $"Vlan{id} is {(svi.AdminUp ? (active?"up":"down") : "administratively down")}, line protocol is {(active?"up":"down")}\n  Internet address is {svi.Address} {svi.Mask}";
        }
        private static bool IPv4(string s)
        {
            var parts = s.Split('.');
            if (parts.Length != 4 || parts.Any(p => p.Length < 1 || p.Length > 3 ||
                (p.Length > 1 && p[0] == '0') || p.Any(ch => ch < '0' || ch > '9') ||
                !byte.TryParse(p, out _))) return false;
            return IPAddress.TryParse(s, out var ip) && ip.AddressFamily == AddressFamily.InterNetwork;
        }
        private static bool ValidMask(string value)
        {
            var parts=value.Split('.');if(parts.Length!=4)return false;
            uint n=0;foreach(var p in parts){if(!byte.TryParse(p,out var b))return false;n=(n<<8)|b;}
            uint inverse=~n;return (inverse&(inverse+1))==0;
        }
        private List<(string Name,string Address,string Port)> EigrpNeighbors()
        {
            var list=new List<(string Name,string Address,string Port)>();
            if(_topology==null || !_state.EigrpEnabled)return list;
            foreach(var link in _topology.Links)
            {
                string? id=null,local=null,remote=null;
                if(link.FromId==_device.Id){id=link.ToId;local=link.FromInterface;remote=link.ToInterface;}
                else if(link.ToId==_device.Id){id=link.FromId;local=link.ToInterface;remote=link.FromInterface;}
                if(id==null || local==null || remote==null)continue;
                var peer=_topology.Devices.FirstOrDefault(d=>d.Id==id);
                if(peer?.Cli?.EigrpEnabled!=true || peer.Cli.EigrpAs!=_state.EigrpAs ||
                   !_state.Running.TryGetValue(local,out var lc) ||
                   !peer.Cli.Running.TryGetValue(remote,out var rc) ||
                   !TopologyLinkRuntime.IsCableOperational(link,_device,local,peer,remote) ||
                   !TopologyEigrpRouting.Match(_device,local,lc.Address) || !TopologyEigrpRouting.Match(peer,remote,rc.Address) ||
                   !TopologyStaticRouting.ParseIp(lc.Address,out uint lip) ||
                   !TopologyStaticRouting.ParseIp(rc.Address,out uint rip) ||
                   !TopologyStaticRouting.ParseMask(lc.Mask,out uint lm) ||
                   !TopologyStaticRouting.ParseMask(rc.Mask,out uint rm) ||
                   lm!=rm || (lip & lm)!=(rip & rm))continue;
                if(!TopologyEigrpRouting.Neighbors(_device,_topology).Any(n=>n.NextHop==rip))continue;
                list.Add((peer.DisplayHostname,rc.Address,local));
            }
            return list.OrderBy(x=>x.Name,StringComparer.OrdinalIgnoreCase).ToList();
        }
        // R85c11c: avoid custom TimeSpan format-string exceptions in the CLI.
        private static string FormatEigrpUptime(TimeSpan duration)
        {
            if(duration<TimeSpan.Zero)duration=TimeSpan.Zero;
            return duration.Days.ToString(System.Globalization.CultureInfo.InvariantCulture)+
                "."+duration.Hours.ToString("D2",System.Globalization.CultureInfo.InvariantCulture)+
                ":"+duration.Minutes.ToString("D2",System.Globalization.CultureInfo.InvariantCulture)+
                ":"+duration.Seconds.ToString("D2",System.Globalization.CultureInfo.InvariantCulture);
        }
        private string ShowEigrpNeighbors()
        {
            if(!_state.EigrpEnabled)return "EIGRP is not configured.";
            var peers=EigrpNeighbors();
            var physical=_topology==null?Array.Empty<string>():TopologyEigrpWire.Neighbors(_topology,_device);
            string discovery=physical.Length==0?"":"\n"+(_topology!=null&&TopologyEigrpWire.HasRoutes(_topology,_device)?"Physical EIGRP peers (internal leaf route preview)":_topology!=null&&TopologyEigrpWire.HasReliable(_topology,_device)?"Physical EIGRP peers (transport preview; route exchange pending)":"Physical EIGRP Hello peers (discovery only; adjacency and route exchange pending)")+"\n"+string.Join("\n",physical);
            if(peers.Count==0)return physical.Length==0?"No EIGRP neighbors.":"EIGRP AS "+_state.EigrpAs+discovery;
            return "EIGRP neighbors for AS "+_state.EigrpAs+" (simulated)\n"+
                "Neighbor       Address          Interface                  Hold  Uptime\n"+
                string.Join("\n",peers.Select(x=>{
                    TopologyStaticRouting.ParseIp(x.Address,out uint hop);
                    var timing=TopologyEigrpRouting.NeighborTiming(_topology!,_device,hop);
                    string hold=timing.HasValue?timing.Value.HoldSeconds.ToString():"--";
                    string uptime=timing.HasValue?
                        FormatEigrpUptime(timing.Value.Uptime):"--";
                    return $"{x.Name,-14} {x.Address,-16} {x.Port,-26} {hold,4}  {uptime}";
                }))+discovery;
        }
        // Default classic metric: 256 * ((10^7 / min bandwidth in Kbit/s) +
        // cumulative delay in 10-microsecond units), with K1=K3=1, others=0.
        // R57 shows local interface contribution only; DUAL/path computation is later.
        private static int EigrpBandwidth(TopologyCliInterface cfg) => cfg.EigrpBandwidthKbps ?? 1000000;
        private static int EigrpDelay(TopologyCliInterface cfg) => cfg.EigrpDelayTensUsec ?? 10;
        private static long EigrpLocalMetric(TopologyCliInterface cfg) =>
            256L * (10000000L / EigrpBandwidth(cfg) + EigrpDelay(cfg));
        private string ShowEigrpInterfaces()
        {
            if(!_state.EigrpEnabled)return "EIGRP is not configured.";
            var ports=_state.Running.Where(p=>TopologyEigrpRouting.Match(_device,p.Key,p.Value.Address))
                .OrderBy(p=>p.Key,StringComparer.OrdinalIgnoreCase).ToArray();
            if(ports.Length==0)return "No EIGRP interfaces.";
            var lines=new List<string> {"EIGRP AS "+_state.EigrpAs+" interfaces (simulated)",
                "Interface                 BW (Kbit/sec)  Delay (10us)  Local metric"};
            foreach(var port in ports)
                lines.Add(string.Format("{0,-25} {1,13}  {2,12}  {3,12}",port.Key,
                    EigrpBandwidth(port.Value),EigrpDelay(port.Value),EigrpLocalMetric(port.Value)));
            return string.Join("\n",lines);
        }
        private string ShowInterfaces()
        {
            var sb=new StringBuilder("Interface                  IP-Address       Status               Protocol");
            foreach(var p in (_device.Interfaces??new List<string>()).Concat(_state.Running.Keys.Where(k=>TopologyVlans.Subinterface(k) || k.StartsWith("Vlan",StringComparison.OrdinalIgnoreCase) || k.StartsWith("Loopback",StringComparison.OrdinalIgnoreCase) || TopologyGre.IsTunnel(k) || TopologyEtherChannel.GroupNumber(k, out _))).Distinct(StringComparer.OrdinalIgnoreCase))
            {
                if(!_state.Running.TryGetValue(p,out var s))continue;
                bool operational = p.StartsWith("Loopback",StringComparison.OrdinalIgnoreCase) ? s.AdminUp
                    : p.StartsWith("Vlan",StringComparison.OrdinalIgnoreCase)
                    ? int.TryParse(p.Substring(4),out var sviId) && SviUp(sviId)
                    : (_topology != null ? TopologyLinkRuntime.IsOperational(_topology, _device, p) : s.AdminUp);
                bool carrier = TopologyConnectionRules.IsSerial(p) && _topology != null
                    ? TopologySerial.Carrier(_topology, _device, p) : operational;
                string status = s.AdminUp ? (carrier ? "up" : "down") : "administratively down";
                sb.AppendLine().Append($"{p,-26} {s.Address,-16} {status,-20} {(operational ? "up" : "down")}");
            }
            return sb.ToString();
        }
        private string ShowVersion()
        {
            var up=DateTime.UtcNow-_lastBootUtc;
            var hostname=string.IsNullOrWhiteSpace(_state.Hostname)?_device.DisplayHostname:_state.Hostname;
            var platform=_device.Kind=="Layer3Switch" || _device.Kind=="Switch"
                ?"simulated switching platform":"simulated routing platform";
            return "CertExam Studio Network Operating System (educational simulation)\n"+
                "Software version: CertExam Studio V2.0 simulated CLI\n"+
                "This is NOT Cisco IOS or a real hardware/software image.\n"+
                hostname+" uptime is "+(int)up.TotalDays+" days, "+up.Hours+" hours, "+
                    up.Minutes+" minutes, "+up.Seconds+" seconds\n"+
                "System returned to ROM by simulated reload\n"+
                "System image file is \"simulator:cert-exam-studio\"\n"+
                "Platform: "+platform+"\n"+
                (TopologyConnectionRules.ModularRouter(_device.ComponentModel) ?
                    $"Hardware profile: {TopologyConnectionRules.RouterLabel(_device.ComponentModel)}\n"+
                    $"Installed serial ports: {_device.Interfaces.Count(TopologyConnectionRules.IsSerial)}\n" :
                    _device.ComponentModel == "Cisco3650" ? "Hardware profile: Cisco Catalyst 3650-24PS\n" : "")+
                "Configuration register is simulated; startup-config stored in simulated NVRAM.";
        }
        private static bool ConfigureSpanningTreePort(string command, TopologyCliInterface port)
        {
            switch (command)
            {
                case "spanning-tree portfast": port.SpanningTreePortFast = "enable"; break;
                case "spanning-tree portfast trunk": port.SpanningTreePortFast = "trunk"; break;
                case "spanning-tree portfast disable": port.SpanningTreePortFast = "disable"; break;
                case "no spanning-tree portfast": port.SpanningTreePortFast = ""; break;
                case "spanning-tree bpduguard enable": port.SpanningTreeBpduGuard = true; break;
                case "spanning-tree bpduguard disable": port.SpanningTreeBpduGuard = false; break;
                case "no spanning-tree bpduguard": port.SpanningTreeBpduGuard = null; break;
                case "spanning-tree guard root": port.SpanningTreeRootGuard = true; break;
                case "no spanning-tree guard":
                case "no spanning-tree guard root": port.SpanningTreeRootGuard = false; break;
                default: return false;
            }
            return true;
        }

        private string SimulatedReload()
        {
            if(IsAsa){TopologyAsaPolicy.Clear(_device);TopologyAsaNat.Clear(_device);TopologyAsaDiagnostics.Clear(_device);}
            _lastBootUtc=DateTime.UtcNow;
            TopologySnmp.ResetClock(_device);
            TopologyFlowMonitor.Reset(_device);
            TopologyControlPlane.Reset(_device);
            TopologyQos.Reset(_device);
            // Rehydrate the running configuration without changing the physical topology.
            var hasStartup = _state.Startup.Count > 0 || _state.StartupLines.Count > 0 ||
                _state.StartupSpanningTreeRapid || _state.StartupSpanningTreeDisabled || _state.StartupSpanningTreePriority.HasValue || _state.StartupSpanningTreeVlanPriorities.Count > 0 ||
                _state.StartupSpanningTreeDisabledVlans.Count > 0 || _state.StartupSpanningTreePortFastDefault ||
                _state.StartupSpanningTreeBpduGuardDefault || _state.StartupVlans.Count > 0 || !string.IsNullOrWhiteSpace(_state.StartupHostname) ||
                _state.StartupStaticRoutes.Count > 0 ||
                _state.StartupVlans.Count > 0 || !string.IsNullOrEmpty(_state.StartupDefaultGateway) ||
                _state.StartupSyslog.Hosts.Count > 0 || _state.StartupHosts.Count > 0 || _state.StartupDhcp.Pools.Count > 0 || _state.StartupDhcp.Exclusions.Count > 0 || !_state.StartupDhcp.Enabled ||
                _state.StartupDot1xEnabled || _state.StartupIpRouting || _state.StartupIpv6UnicastRouting || _state.StartupRipEnabled || _state.StartupOspfEnabled || _state.StartupEigrpEnabled || _state.StartupBgpEnabled || (_state.StartupRoutingFeatures.Isis.Enabled || _state.StartupRoutingFeatures.Multicast.Configured || _state.StartupRoutingFeatures.Discovery.Configured || _state.StartupRoutingFeatures.TimeSync.Configured || _state.StartupRoutingFeatures.ControlPlane.Configured || _state.StartupRoutingFeatures.FlowMonitors.Monitors.Count > 0 || _state.StartupRoutingFeatures.YangManagement.Configured || _state.StartupRoutingFeatures.Snmp.Configured || _state.StartupRoutingFeatures.HasIosSwitchSettings) || _state.StartupRoutingFeatures.OspfVrfProcesses.Count > 0 || _state.StartupRoutingFeatures.EigrpVrfAddressFamilies.Count > 0 || _state.StartupRoutingFeatures.NxosFeatures.Count>0 || _state.StartupRoutingFeatures.Ipv6StaticRoutes.Count>0 || _state.StartupRoutingFeatures.Ospfv3.Process.Length>0 || _state.StartupRoutingFeatures.RipngProcesses.Count>0 || _state.StartupRoutingFeatures.EigrpIpv6.Asn>0;
            LastReloadHadStartup = hasStartup;
            if (!hasStartup && _topology != null)
            {
                // Observe teardown while the old VRF processes still exist and
                // the router is marked as booting, even between scheduler ticks.
                if (_state.RoutingFeatures.OspfVrfProcesses.Count > 0) TopologyOspfVrf.Poll(_topology);
                if (_state.RoutingFeatures.EigrpVrfAddressFamilies.Count > 0) TopologyEigrpVrf.Poll(_topology);
            }
            _state.Dot1xEnabled = hasStartup && _state.StartupDot1xEnabled;
            _state.Management = hasStartup ? _state.StartupManagement.Clone() : new();
            _state.Dhcp = hasStartup ? _state.StartupDhcp.Clone() : new();
            _state.Hosts = hasStartup ? TopologyHostResolver.Clone(_state.StartupHosts) : new(StringComparer.OrdinalIgnoreCase);
            _state.DhcpBindings.Clear(); _state.HostDhcpLeases.Clear(); _state.DhcpStatistics = new();
            AwaitingPassword = false;
            AwaitingMotdBanner=false;_motdBuffer.Clear();
            _state.BannerMotd=hasStartup?_state.StartupBannerMotd:"";
            var saved = _state.Startup;
            _state.Lines=JsonSerializer.Deserialize<Dictionary<string,TopologyLineSettings>>(
                JsonSerializer.Serialize(_state.StartupLines)) ?? new();
            _state.Running = hasStartup
                ? JsonSerializer.Deserialize<Dictionary<string, TopologyCliInterface>>(JsonSerializer.Serialize(saved))!
                : new Dictionary<string, TopologyCliInterface>(StringComparer.OrdinalIgnoreCase);
            foreach(var nic in _state.Running.Values.Where(n=>n.DhcpEnabled)){nic.Address="unassigned";nic.Mask="";}
            if (!hasStartup)
                foreach (var port in _device.Interfaces ?? new List<string>())
                    _state.Running[port] = new TopologyCliInterface {
                        AdminUp = _device.Kind == "Switch" || _device.Kind == "Layer3Switch"
                    };
            _state.SpanningTreeRapid=hasStartup&&_state.StartupSpanningTreeRapid;
            _state.SpanningTreeDisabled=hasStartup&&_state.StartupSpanningTreeDisabled;
            _state.SpanningTreePriority=hasStartup?_state.StartupSpanningTreePriority:null;
            _state.SpanningTreeVlanPriorities = hasStartup ? new(_state.StartupSpanningTreeVlanPriorities) : new();
            _state.SpanningTreeDisabledVlans = hasStartup ? new(_state.StartupSpanningTreeDisabledVlans) : new();
            _state.SpanningTreePortFastDefault = hasStartup && _state.StartupSpanningTreePortFastDefault;
            _state.SpanningTreeBpduGuardDefault = hasStartup && _state.StartupSpanningTreeBpduGuardDefault;
            _awaitingVlanDatabaseDelete = false;
            if (HasIosFlash)
            {
                _state.FlashVlans ??= new(FlashVlanDatabase());
                _state.Vlans = new(_state.FlashVlans);
            }
            else
                _state.Vlans = hasStartup ? new(_state.StartupVlans) : new();
            if (IsSwitch && !_state.Vlans.ContainsKey(1)) _state.Vlans[1] = "default";
            _state.StaticRoutes = hasStartup
                ? JsonSerializer.Deserialize<List<TopologyStaticRoute>>(JsonSerializer.Serialize(_state.StartupStaticRoutes))!
                : new List<TopologyStaticRoute>();
            _state.DefaultGateway = hasStartup ? _state.StartupDefaultGateway : "";
            _state.Syslog=hasStartup?_state.StartupSyslog.Clone():new();
            _state.IpRouting = hasStartup && _state.StartupIpRouting;
            _state.Ipv6UnicastRouting = hasStartup && _state.StartupIpv6UnicastRouting;
            _state.BgpEnabled=hasStartup && _state.StartupBgpEnabled;
            _state.BgpAs=_state.StartupBgpAs;
            _state.BgpRouterId=hasStartup?_state.StartupBgpRouterId:"";
            _state.BgpPeers=hasStartup?new Dictionary<string,int>(_state.StartupBgpPeers,StringComparer.OrdinalIgnoreCase):new Dictionary<string,int>(StringComparer.OrdinalIgnoreCase);
            _state.BgpNetworks=hasStartup?new List<string>(_state.StartupBgpNetworks):new List<string>();
            _state.BgpLogNeighborChanges=hasStartup && _state.StartupBgpLogNeighborChanges;
            _state.BgpRedistributeConnected=hasStartup && _state.StartupBgpRedistributeConnected;
            _state.BgpRedistributeStatic=hasStartup && _state.StartupBgpRedistributeStatic;
            _state.BgpOspfPolicy=hasStartup?_state.StartupBgpOspfPolicy.Clone():new();
            _state.BgpRedistributeOspfProcess=hasStartup?_state.StartupBgpRedistributeOspfProcess:0;
            _state.BgpRedistributeEigrpAs=hasStartup?_state.StartupBgpRedistributeEigrpAs:0;
            _state.EigrpEnabled=hasStartup && _state.StartupEigrpEnabled;
            _state.EigrpAs=_state.StartupEigrpAs;
            _state.EigrpNetworks=hasStartup?new List<string>(_state.StartupEigrpNetworks):new List<string>();
            _state.EigrpPassiveInterfaces=hasStartup?new List<string>(_state.StartupEigrpPassiveInterfaces):new List<string>();
            _state.OspfPassiveInterfaces=hasStartup?new List<string>(_state.StartupOspfPassiveInterfaces):new List<string>();
            _state.EigrpRedistributeBgp=hasStartup && _state.StartupEigrpRedistributeBgp;
            _state.EigrpRedistributeBgpAs=hasStartup?_state.StartupEigrpRedistributeBgpAs:0;
            _state.EigrpBgpBandwidth=hasStartup?_state.StartupEigrpBgpBandwidth:100000;
            _state.EigrpBgpDelay=hasStartup?_state.StartupEigrpBgpDelay:100;
            _state.EigrpBgpReliability=hasStartup?_state.StartupEigrpBgpReliability:255;
            _state.EigrpBgpLoad=hasStartup?_state.StartupEigrpBgpLoad:1;
            _state.EigrpBgpMtu=hasStartup?_state.StartupEigrpBgpMtu:1500;
            _state.RipEnabled = hasStartup && _state.StartupRipEnabled;
            _state.RipVersion = _state.StartupRipVersion;
            _state.RipAutoSummary = _state.StartupRipAutoSummary;
            _state.RipNetworks = hasStartup ? new List<string>(_state.StartupRipNetworks) : new List<string>();
            _state.LocalPolicyRouteMap=hasStartup?_state.StartupLocalPolicyRouteMap:"";
            _state.RouteMaps=hasStartup
                ? JsonSerializer.Deserialize<List<TopologyRouteMapEntry>>(JsonSerializer.Serialize(_state.StartupRouteMaps))!
                : new List<TopologyRouteMapEntry>();
            _state.PrefixLists=hasStartup
                ? JsonSerializer.Deserialize<List<TopologyPrefixListEntry>>(JsonSerializer.Serialize(_state.StartupPrefixLists))!
                : new List<TopologyPrefixListEntry>();
            _state.OspfBgpRouteMap=hasStartup?_state.StartupOspfBgpRouteMap:"";
            _state.OspfRedistributeBgp=hasStartup && _state.StartupOspfRedistributeBgp;
            _state.OspfRedistributeBgpAs=hasStartup?_state.StartupOspfRedistributeBgpAs:0;
            _state.OspfExternalMetric=hasStartup?_state.StartupOspfExternalMetric:20;
            _state.OspfExternalType=hasStartup?_state.StartupOspfExternalType:2;
            _state.OspfEnabled=hasStartup && _state.StartupOspfEnabled;
            _state.OspfProcessId=_state.StartupOspfProcessId;
            _state.OspfReferenceBandwidthMbps=hasStartup?_state.StartupOspfReferenceBandwidthMbps:100;
            _state.Asa=hasStartup?_state.StartupAsa.Clone():new();
            _state.RoutingFeatures=hasStartup?_state.StartupRoutingFeatures.Clone():new();
            if(_topology!=null)TopologyEigrpReliable.Reset(_topology,_device);
            _state.OspfRouterId=hasStartup?_state.StartupOspfRouterId:"";
            _state.OspfLogAdjacency=hasStartup?_state.StartupOspfLogAdjacency:true;
            _state.OspfLogDetail=hasStartup && _state.StartupOspfLogDetail;
            //_ospfSnapshotInitialized=false;_ospfNeighborsSeen.Clear();
            _state.OspfNetworks=hasStartup
                ? JsonSerializer.Deserialize<List<TopologyOspfNetwork>>(JsonSerializer.Serialize(_state.StartupOspfNetworks))!
                : new List<TopologyOspfNetwork>();
            _state.HostDnsServer=hasStartup?_state.StartupHostDnsServer:"";
            _state.DomainLookupEnabled = hasStartup ? _state.StartupDomainLookupEnabled : true;
            _state.Hostname = hasStartup ?
                (string.IsNullOrWhiteSpace(_state.StartupHostname) ? _device.Name : _state.StartupHostname) :
                (IsAsa ? "ciscoasa" : _device.Kind == "Router" ? "Router" :
                 (_device.Kind == "Switch" || _device.Kind == "Layer3Switch") ? "Switch" : _device.Name);
            _mode = 0;
            _iface = "";
            _vlan = 0;
            _terminalMonitor = true;
            _pendingSyslog.Clear();
            _lastOperational.Clear();_linkSnapshotInitialized=false;
            // Reload restarts protocol state; closing a console never does.
            _state.OspfRuntime = new TopologyOspfRuntime { FormAfterReload=true };
            _state.EigrpNeighborsSeen.Clear();
            _state.EigrpSnapshotInitialized = false;
            if(_topology!=null)
            {
                TopologyIsisRouting.ClearConsoleLogs(_topology,_device);
                _isisLogCursor=TopologyIsisRouting.SyslogCursor(_topology);
                if (hasStartup)
                    QueueVrfOspfSyslog(_topology);
                else
                {
                    // The blank console starts at the boot boundary. Keep the
                    // topology journals and peer consoles available for diagnosis.
                    SkipBufferedConsoleEvents(_topology);
                    TopologyEigrpRouting.DrainProtocolSyslog(_topology, _device);
                }
            }
            _r83BgpEstablished.Clear(); // A new boot observes new BGP sessions.
            _state.IsBooting = false;
            RecordSystemMessage("%SYS-5-RESTART: System restarted (simulated)");
            ConfigurationChanged?.Invoke();
            return "Reloading simulated device...Device restarted. Startup configuration " +
                (hasStartup ? "restored." : "not found; using defaults.");
        }
        // Share the console's canonical running-config formatter with instructor PDF export.
        internal static string ExportRunningConfiguration(TopologyDevice device)
        {
            if(TopologyCloud.Supported(device))return TopologyCloud.Configuration(device);
            var engine = new TopologyCliEngine(device);
            return engine.FormatConfig(engine._state.Running);
        }
        private string FormatConfig(Dictionary<string,TopologyCliInterface> items)
        {
            if(IsAsa)return AsaConfig(ReferenceEquals(items,_state.Startup));
            string configHostname=ReferenceEquals(items,_state.Startup)
                ? (string.IsNullOrWhiteSpace(_state.StartupHostname) ? _device.Name : _state.StartupHostname)
                : _state.Hostname;
            var sb=new StringBuilder("! CertExam Studio simulated configuration\nhostname "+configHostname);
            if(IsNxos)foreach(var feature in (ReferenceEquals(items,_state.Startup)?_state.StartupRoutingFeatures:_state.RoutingFeatures).NxosFeatures.OrderBy(x=>x))sb.Append("\nfeature ").Append(feature);
            AppendMulticast(sb, (ReferenceEquals(items, _state.Startup) ? _state.StartupRoutingFeatures : _state.RoutingFeatures).Multicast);
            var configFeatures = ReferenceEquals(items, _state.Startup) ? _state.StartupRoutingFeatures : _state.RoutingFeatures;
            if ((IsSwitch || _device.Kind == "Router") && !IsNxos)
                foreach (var command in configFeatures.IosPlatformCommands.Where(command => IsIosPlatformCommand(command) ||
                    (_device.Kind == "Router" && command == "spanning-tree mode pvst")).Distinct(StringComparer.OrdinalIgnoreCase))
                    sb.Append('\n').Append(command);
            configFeatures.TimeSync.AppendGlobals(sb);
            if ((ReferenceEquals(items, _state.Startup) ? _state.StartupDot1xEnabled : _state.Dot1xEnabled)) sb.Append("\ndot1x system-auth-control");
            configFeatures.Snmp.Append(sb);
            configFeatures.Mst.Append(sb);
            configFeatures.YangManagement.Append(sb);
            TopologyLocalSpan.Append(sb, configFeatures.SpanSessions);
            configFeatures.FlowMonitors.Append(sb);
            configFeatures.ControlPlane.Append(sb, configFeatures.Qos);
            configFeatures.Discovery.AppendConfig(sb, IsNxos);
            AppendIsisSettings(sb,ReferenceEquals(items,_state.Startup)?_state.StartupRoutingFeatures:_state.RoutingFeatures);
            sb.Append(TopologySyslog.ConfigLines(ReferenceEquals(items,_state.Startup)?_state.StartupSyslog:_state.Syslog));
            AppendManagementConfig(sb, ReferenceEquals(items,_state.Startup) ? _state.StartupManagement : _state.Management);
            AppendHostsConfig(sb, ReferenceEquals(items,_state.Startup) ? _state.StartupHosts : _state.Hosts);
            AppendDhcpConfig(sb, ReferenceEquals(items,_state.Startup) ? _state.StartupDhcp : _state.Dhcp);
            var dnsServer=ReferenceEquals(items,_state.Startup)?_state.StartupHostDnsServer:_state.HostDnsServer;
            if(dnsServer.Length>0)sb.Append("\nip name-server ").Append(dnsServer);
            if(!(ReferenceEquals(items,_state.Startup)?_state.StartupDomainLookupEnabled:_state.DomainLookupEnabled)) sb.Append("\nno ip domain-lookup");
            if(IsSwitch)
            {
                if(ReferenceEquals(items,_state.Startup)?_state.StartupSpanningTreeRapid:_state.SpanningTreeRapid)
                    sb.Append("\nspanning-tree mode rapid-pvst");
                else if (configFeatures.ExplicitPvstMode)
                    sb.Append("\nspanning-tree mode pvst");
                int? priority=ReferenceEquals(items,_state.Startup)?_state.StartupSpanningTreePriority:_state.SpanningTreePriority;
                if(ReferenceEquals(items,_state.Startup)?_state.StartupSpanningTreeDisabled:_state.SpanningTreeDisabled)
                    sb.Append("\nno spanning-tree vlan 1");
                if(priority.HasValue)sb.Append("\nspanning-tree vlan 1 priority ").Append(priority.Value);
                bool startup = ReferenceEquals(items, _state.Startup);
                foreach (var vlan in (startup ? _state.StartupSpanningTreeDisabledVlans : _state.SpanningTreeDisabledVlans).Order())
                    sb.Append("\nno spanning-tree vlan ").Append(vlan);
                foreach (var entry in (startup ? _state.StartupSpanningTreeVlanPriorities : _state.SpanningTreeVlanPriorities).OrderBy(entry => entry.Key))
                    sb.Append("\nspanning-tree vlan ").Append(entry.Key).Append(" priority ").Append(entry.Value);
                if (startup ? _state.StartupSpanningTreePortFastDefault : _state.SpanningTreePortFastDefault)
                    sb.Append("\nspanning-tree portfast default");
                if (startup ? _state.StartupSpanningTreeBpduGuardDefault : _state.SpanningTreeBpduGuardDefault)
                    sb.Append("\nspanning-tree portfast bpduguard default");
                var vlans=ReferenceEquals(items,_state.Startup) ? _state.StartupVlans : _state.Vlans;
                foreach(var v in vlans.OrderBy(v=>v.Key).Where(v=>v.Key!=1))sb.Append("\nvlan ").Append(v.Key).Append("\n name ").Append(v.Value).Append("\n!");
                string gw=ReferenceEquals(items,_state.Startup)?_state.StartupDefaultGateway:_state.DefaultGateway;
                if(!string.IsNullOrWhiteSpace(gw))sb.Append("\nip default-gateway ").Append(gw);
                if((ReferenceEquals(items,_state.Startup)?_state.StartupIpRouting:_state.IpRouting)&&IsLayer3Switch)sb.Append("\nip routing");
            }
            if(!IsNxos&&(ReferenceEquals(items,_state.Startup)?_state.StartupIpv6UnicastRouting:_state.Ipv6UnicastRouting))sb.Append("\nipv6 unicast-routing");
            var ripngFeatures = ReferenceEquals(items, _state.Startup) ? _state.StartupRoutingFeatures : _state.RoutingFeatures;
            foreach (var tag in ripngFeatures.RipngProcesses)
            {
                sb.Append("\nipv6 router rip ").Append(tag);
                if (ripngFeatures.RipngStaticImports.TryGetValue(tag, out var staticImport))
                    sb.Append($"\n redistribute static metric {staticImport.Metric} route-map {staticImport.RouteMap}");
                if (ripngFeatures.RipngBgpImports.TryGetValue(tag, out var bgpImport))
                    sb.Append($"\n redistribute bgp {bgpImport.Asn} metric {bgpImport.Metric} route-map {bgpImport.RouteMap}");
                if (ripngFeatures.RipngOspfv3Imports.TryGetValue(tag, out var ospfImport))
                    sb.Append($"\n redistribute ospf {ospfImport.Process} metric {ospfImport.Metric} route-map {ospfImport.RouteMap}");
                if (ripngFeatures.RipngEigrpImports.TryGetValue(tag, out var eigrpImport))
                    sb.Append($"\n redistribute eigrp {eigrpImport.Asn} metric {eigrpImport.Metric} route-map {eigrpImport.RouteMap}");
                if (ripngFeatures.RipngIsisImports.TryGetValue(tag, out var import))
                    sb.Append($"\n redistribute isis {import.IsisTag} metric {import.Metric} route-map {import.RouteMap}");
                foreach (var filter in ripngFeatures.RipngFilters.Where(f => f.Process == tag))
                {
                    sb.Append($"\n distribute-list prefix-list {filter.Name} {filter.Direction}");
                    if (filter.Port.Length > 0) sb.Append(' ').Append(filter.Port);
                }
            }
            var ospfv3 = (ReferenceEquals(items, _state.Startup) ? _state.StartupRoutingFeatures : _state.RoutingFeatures).Ospfv3;
            TopologyOspfv3.AppendProcess(sb, ospfv3, IsNxos);
            var ipv6Eigrp = (ReferenceEquals(items, _state.Startup) ? _state.StartupRoutingFeatures : _state.RoutingFeatures).EigrpIpv6;
            if (IsNxos) AppendNxosEigrpIpv6(sb, ipv6Eigrp);
            var banner=ReferenceEquals(items,_state.Startup)?_state.StartupBannerMotd:_state.BannerMotd;
            if(!string.IsNullOrEmpty(banner))sb.Append("\nbanner motd #\n").Append(banner).Append("\n#");
            bool startupBgp=ReferenceEquals(items,_state.Startup);
            if(startupBgp?_state.StartupBgpEnabled:_state.BgpEnabled)
            {
                sb.Append("\nrouter bgp ").Append(startupBgp?_state.StartupBgpAs:_state.BgpAs);
                var bgpId=startupBgp?_state.StartupBgpRouterId:_state.BgpRouterId;
                if(!string.IsNullOrWhiteSpace(bgpId))sb.Append("\n bgp router-id ").Append(bgpId);
                var peers=startupBgp?_state.StartupBgpPeers:_state.BgpPeers;
                foreach(var peer in peers.OrderBy(p=>p.Key))sb.Append("\n neighbor ").Append(peer.Key).Append(" remote-as ").Append(peer.Value);
                foreach(var net in startupBgp?_state.StartupBgpNetworks:_state.BgpNetworks)sb.Append("\n network ").Append(net.Replace(" "," mask "));
                if(startupBgp?_state.StartupBgpLogNeighborChanges:_state.BgpLogNeighborChanges)sb.Append("\n bgp log-neighbor-changes");
                if(startupBgp?_state.StartupBgpRedistributeConnected:_state.BgpRedistributeConnected)sb.Append("\n redistribute connected");
                if(startupBgp?_state.StartupBgpRedistributeStatic:_state.BgpRedistributeStatic)sb.Append("\n redistribute static");
                var ripImport = (startupBgp ? _state.StartupRoutingFeatures : _state.RoutingFeatures).BgpRipImport;
                if (ripImport != null)
                    sb.Append($"\n redistribute rip route-map {ripImport.RouteMap}");
                var isisImport = (startupBgp ? _state.StartupRoutingFeatures : _state.RoutingFeatures).BgpIsisImport;
                if (isisImport != null)
                    sb.Append($"\n redistribute isis {isisImport.IsisTag} route-map {isisImport.RouteMap}");
                int redistOspf=startupBgp?_state.StartupBgpRedistributeOspfProcess:_state.BgpRedistributeOspfProcess;
                if(redistOspf>0)sb.Append("\n redistribute ospf ").Append(redistOspf).Append(TopologyRedistribution.OspfExportText(startupBgp?_state.StartupBgpOspfPolicy:_state.BgpOspfPolicy));
                int redistEigrp=startupBgp?_state.StartupBgpRedistributeEigrpAs:_state.BgpRedistributeEigrpAs;
                if(redistEigrp>0)sb.Append("\n redistribute eigrp ").Append(redistEigrp);
                TopologyBgpIpv6.Append(sb, (startupBgp ? _state.StartupRoutingFeatures : _state.RoutingFeatures).BgpIpv6);
                TopologyBgpVrf.AppendConfiguration(sb, startupBgp ? _state.StartupRoutingFeatures : _state.RoutingFeatures);
                sb.Append("\n!");
            }
            bool startupEigrp=ReferenceEquals(items,_state.Startup);
            if(startupEigrp ? _state.StartupEigrpEnabled : _state.EigrpEnabled)
            {
                sb.Append("\nrouter eigrp ").Append(startupEigrp?_state.StartupEigrpAs:_state.EigrpAs);
                var eigrpRouterId = configFeatures.ClassicEigrpRouterId;
                if (configFeatures.EigrpNoAutoSummaryConfigured) sb.Append("\n no auto-summary");
                if (configFeatures.EigrpStaticSeed is { } staticSeed)
                    sb.Append("\n redistribute static metric ").Append(string.Join(" ", staticSeed));
                else if (configFeatures.EigrpRedistributeStatic)
                    sb.Append("\n redistribute static");
                if (eigrpRouterId.Length != 0) sb.Append("\n eigrp router-id ").Append(eigrpRouterId);
                var eigrpBfd = startupEigrp ? _state.StartupRoutingFeatures : _state.RoutingFeatures;
                if (eigrpBfd.EigrpBfdAllInterfaces) sb.Append("\n bfd all-interfaces");
                foreach (var port in eigrpBfd.EigrpBfdInterfaces) sb.Append("\n bfd interface ").Append(port);
                foreach(var net in startupEigrp?_state.StartupEigrpNetworks:_state.EigrpNetworks)
                    sb.Append("\n network ").Append(net);
                foreach(var iface in startupEigrp?_state.StartupEigrpPassiveInterfaces:_state.EigrpPassiveInterfaces)
                    sb.Append("\n passive-interface ").Append(iface);
                if(startupEigrp?_state.StartupEigrpRedistributeBgp:_state.EigrpRedistributeBgp)
                    sb.Append("\n redistribute bgp ").Append(startupEigrp?_state.StartupEigrpRedistributeBgpAs:_state.EigrpRedistributeBgpAs)
                      .Append(" metric ").Append(startupEigrp?_state.StartupEigrpBgpBandwidth:_state.EigrpBgpBandwidth)
                      .Append(" ").Append(startupEigrp?_state.StartupEigrpBgpDelay:_state.EigrpBgpDelay)
                      .Append(" ").Append(startupEigrp?_state.StartupEigrpBgpReliability:_state.EigrpBgpReliability)
                      .Append(" ").Append(startupEigrp?_state.StartupEigrpBgpLoad:_state.EigrpBgpLoad)
                      .Append(" ").Append(startupEigrp?_state.StartupEigrpBgpMtu:_state.EigrpBgpMtu);
                sb.Append("\n!");
            }
            bool startupRip=ReferenceEquals(items,_state.Startup);
            if(startupRip ? _state.StartupRipEnabled : _state.RipEnabled)
            {
                sb.Append("\nrouter rip\n version 2");
                foreach(var net in startupRip?_state.StartupRipNetworks:_state.RipNetworks)
                    sb.Append("\n network ").Append(net);
                sb.Append((startupRip?_state.StartupRipAutoSummary:_state.RipAutoSummary)?"\n auto-summary":"\n no auto-summary");
                var rip = (startupRip ? _state.StartupRoutingFeatures : _state.RoutingFeatures).Rip;
                if (rip.BfdAllInterfaces) sb.Append("\n bfd all-interfaces");
                if (rip.MaximumPaths != 1) sb.Append("\n maximum-paths ").Append(rip.MaximumPaths);
                foreach (var family in rip.VrfFamilies.OrderBy(item => item.Vrf, StringComparer.OrdinalIgnoreCase))
                {
                    sb.Append("\n address-family ipv4 vrf ").Append(family.Vrf);
                    foreach (var network in family.Networks) sb.Append("\n  network ").Append(network);
                    sb.Append(family.AutoSummary ? "\n  auto-summary" : "\n  no auto-summary");
                    sb.Append("\n exit-address-family");
                }
                sb.Append("\n!");
            }
            foreach(var entry in (ReferenceEquals(items,_state.Startup)?_state.StartupPrefixLists:_state.PrefixLists)
                .OrderBy(e=>e.Name,StringComparer.OrdinalIgnoreCase).ThenBy(e=>e.Sequence))
                sb.Append("\n").Append(entry.Network.Contains(':')?"ipv6 prefix-list ":"ip prefix-list ").Append(entry.Name).Append(" seq ").Append(entry.Sequence)
                    .Append(entry.Permit?" permit ":" deny ").Append(entry.Network).Append("/").Append(entry.Length)
                    .Append(entry.Ge.HasValue?$" ge {entry.Ge.Value}":"")
                    .Append(entry.Le.HasValue?$" le {entry.Le.Value}":"");
            foreach(var map in (ReferenceEquals(items,_state.Startup)?_state.StartupRouteMaps:_state.RouteMaps)
                .OrderBy(e=>e.Name,StringComparer.OrdinalIgnoreCase).ThenBy(e=>e.Sequence))
            {
                sb.Append("\n").Append(TopologyRedistribution.RouteMapText(map));
            }
            string localPolicy=ReferenceEquals(items,_state.Startup)?_state.StartupLocalPolicyRouteMap:_state.LocalPolicyRouteMap;
            if(localPolicy.Length>0)sb.Append("\nip local policy route-map ").Append(localPolicy);
            bool ospfEnabled=ReferenceEquals(items,_state.Startup)?_state.StartupOspfEnabled:_state.OspfEnabled;
            if(ospfEnabled)
            {
                int process=ReferenceEquals(items,_state.Startup)?_state.StartupOspfProcessId:_state.OspfProcessId;
                var networks=ReferenceEquals(items,_state.Startup)?_state.StartupOspfNetworks:_state.OspfNetworks;
                sb.Append("\nrouter ospf ").Append(process);
                bool redistBgp=ReferenceEquals(items,_state.Startup)?_state.StartupOspfRedistributeBgp:_state.OspfRedistributeBgp;
                if(redistBgp)
                {
                    int sourceAs=ReferenceEquals(items,_state.Startup)?_state.StartupOspfRedistributeBgpAs:_state.OspfRedistributeBgpAs;
                    int extMetric=ReferenceEquals(items,_state.Startup)?_state.StartupOspfExternalMetric:_state.OspfExternalMetric;
                    int extType=ReferenceEquals(items,_state.Startup)?_state.StartupOspfExternalType:_state.OspfExternalType;
                    sb.Append("\n redistribute bgp ").Append(sourceAs).Append(" subnets");
                    if(extMetric!=20)sb.Append(" metric ").Append(extMetric);
                    if(extType!=2)sb.Append(" metric-type ").Append(extType);
                    var policy=ReferenceEquals(items,_state.Startup)?_state.StartupOspfBgpRouteMap:_state.OspfBgpRouteMap;
                    if(!string.IsNullOrWhiteSpace(policy))sb.Append(" route-map ").Append(policy);
                }
                foreach(var iface in ReferenceEquals(items,_state.Startup)?_state.StartupOspfPassiveInterfaces:_state.OspfPassiveInterfaces)
                    sb.Append("\n passive-interface ").Append(iface);
                int reference=ReferenceEquals(items,_state.Startup)?_state.StartupOspfReferenceBandwidthMbps:_state.OspfReferenceBandwidthMbps;
                if(reference!=100)sb.Append("\n auto-cost reference-bandwidth ").Append(reference);
                string routerId=ReferenceEquals(items,_state.Startup)?_state.StartupOspfRouterId:_state.OspfRouterId;
                bool adjacencyLogging=ReferenceEquals(items,_state.Startup)?_state.StartupOspfLogAdjacency:_state.OspfLogAdjacency;
                bool detail=ReferenceEquals(items,_state.Startup)?_state.StartupOspfLogDetail:_state.OspfLogDetail;
                if(!string.IsNullOrWhiteSpace(routerId))sb.Append("\n router-id ").Append(routerId);
                if(!adjacencyLogging)sb.Append("\n no log-adjacency-changes");
                else if(detail)sb.Append("\n log-adjacency-changes detail");
                if ((ReferenceEquals(items,_state.Startup) ? _state.StartupRoutingFeatures : _state.RoutingFeatures).OspfBfdAllInterfaces)
                    sb.Append("\n bfd all-interfaces");
                foreach(var n in networks) sb.Append("\n network ").Append(n.Network).Append(' ')
                    .Append(n.Wildcard).Append(" area ").Append(n.Area);
                sb.Append("\n!");
            }
            var staticRoutes = ReferenceEquals(items,_state.Startup)?_state.StartupStaticRoutes:_state.StaticRoutes;
            foreach(var r in staticRoutes.Where(route => route.Vrf.Length == 0))
                sb.Append("\nip route ").Append(r.Network).Append(' ').Append(r.Mask).Append(' ')
                  .Append(string.IsNullOrEmpty(r.ExitInterface) ? r.NextHop : r.ExitInterface)
                  .Append(string.IsNullOrEmpty(r.ExitInterface) || string.IsNullOrEmpty(r.NextHop) ? "" : " " + r.NextHop)
                  .Append(r.Distance==1?"":" "+r.Distance).Append(r.TrackId==0?"":" track "+r.TrackId).Append(r.Bfd ? " bfd" : "");
            TopologyIpsec.Append(sb, (ReferenceEquals(items, _state.Startup) ? _state.StartupRoutingFeatures : _state.RoutingFeatures).Ipsec);
            foreach(var item in items)
            {
                sb.Append("\ninterface ").Append(item.Key);
                configFeatures.FlowMonitors.AppendInterface(sb, item.Key);
                if (configFeatures.Qos.OutputPolicies.TryGetValue(item.Key, out var qosPolicy)) sb.Append("\n service-policy output ").Append(qosPolicy);
                var s=item.Value;
                if(s.Vrf.Length>0)sb.Append("\n vrf forwarding ").Append(s.Vrf);
                if(s.IpPolicyRouteMap.Length>0)sb.Append("\n ip policy route-map ").Append(s.IpPolicyRouteMap);
                if(IsSwitch && s.RoutedPort)sb.Append("\n no switchport");
                if(s.Dot1qVlan.HasValue)sb.Append("\n encapsulation dot1Q ").Append(s.Dot1qVlan.Value).Append(s.Dot1qNative?" native":"");
                if(s.ChannelGroup>0)sb.Append("\n channel-group ").Append(s.ChannelGroup).Append(" mode ").Append(s.ChannelMode);
                if(s.ExplicitAutoSpeed)sb.Append("\n speed auto");
                if(s.ExplicitAutoDuplex)sb.Append("\n duplex auto");
                if(IsSwitch && s.ExplicitDot1qTrunkEncapsulation && !s.RoutedPort)sb.Append("\n switchport trunk encapsulation dot1q");
                if(s.LogSpanningTreeStatus)sb.Append("\n logging event spanning-tree status");
                if (s.SpanningTreePortFast.Length > 0)
                {
                    sb.Append("\n spanning-tree portfast");
                    if (s.SpanningTreePortFast != "enable") sb.Append(' ').Append(s.SpanningTreePortFast);
                }
                if (s.SpanningTreeBpduGuard is bool bpduGuard)
                    sb.Append("\n spanning-tree bpduguard ").Append(bpduGuard ? "enable" : "disable");
                if (s.SpanningTreeRootGuard) sb.Append("\n spanning-tree guard root");
                if(s.Trunk)sb.Append("\n switchport mode trunk");
                else if (s.ChannelSwitchportConfigured) sb.Append("\n switchport mode access");
                if(s.SwitchportNonegotiate) sb.Append("\n switchport nonegotiate");
                if(s.TrunkNativeVlan!=1)sb.Append("\n switchport trunk native vlan ").Append(s.TrunkNativeVlan);
                if(s.TrunkAllowedVlans!=null)sb.Append("\n switchport trunk allowed vlan ").Append(s.TrunkAllowedVlans.Count==0?"none":string.Join(",",s.TrunkAllowedVlans.OrderBy(v=>v)));
                if(!string.IsNullOrWhiteSpace(s.Description))sb.Append("\n description ").Append(s.Description);
                if(s.DhcpEnabled)sb.Append("\n ip address dhcp");
                else if(s.Address!="unassigned")sb.Append("\n ip address ").Append(s.Address).Append(' ').Append(s.Mask);
                if(TopologyConnectionRules.IsSerial(item.Key) && s.SerialClockRate is int clock)sb.Append("\n clock rate ").Append(clock);
                if(s.Ipv4Mtu is int mtu)sb.Append("\n ip mtu ").Append(mtu);
                foreach(var helper in s.HelperAddresses)sb.Append("\n ip helper-address ").Append(helper);
                if(s.EigrpBandwidthKbps.HasValue)sb.Append("\n bandwidth ").Append(s.EigrpBandwidthKbps.Value);
                if(s.EigrpDelayTensUsec.HasValue)sb.Append("\n delay ").Append(s.EigrpDelayTensUsec.Value);
                AppendMulticastInterface(sb, s);
                var gatewayFeatures = ReferenceEquals(items, _state.Startup) ? _state.StartupRoutingFeatures : _state.RoutingFeatures;
                TopologyFirstHopRedundancy.Append(sb, gatewayFeatures.GatewayGroups.Where(group => group.Interface == item.Key));
                if(s.BfdInterval > 0)
                    sb.Append($"\n bfd interval {s.BfdInterval} min_rx {s.BfdMinReceive} multiplier {s.BfdMultiplier}");
                if(s.EigrpBfdAs > 0)sb.Append($"\n ip eigrp {s.EigrpBfdAs} bfd");
                if(s.BfdEchoDisabled)sb.Append("\n no bfd echo");
                if(s.OspfBfdDisabled)sb.Append("\n ip ospf bfd disable");
                else if(s.OspfBfd)sb.Append("\n ip ospf bfd");
                if(s.OspfCost.HasValue)sb.Append("\n ip ospf cost ").Append(s.OspfCost.Value);
                if(s.OspfHelloInterval.HasValue)sb.Append("\n ip ospf hello-interval ").Append(s.OspfHelloInterval.Value);
                if(s.OspfDeadInterval.HasValue)sb.Append("\n ip ospf dead-interval ").Append(s.OspfDeadInterval.Value);
                if(s.OspfProcess.HasValue && s.OspfArea.HasValue)
                    sb.Append("\n ip ospf ").Append(s.OspfProcess.Value).Append(" area ").Append(s.OspfArea.Value);
                if(s.IsisEnabled)sb.Append("\n ip router isis").Append(s.IsisProcessTag.Length==0?"":" "+s.IsisProcessTag);
                if(s.Ipv6LinkLocalEnabled)sb.Append("\n ipv6 enable");
                if (s.Ipv6LinkLocalAddress.Length > 0)
                    sb.Append("\n ipv6 address ").Append(s.Ipv6LinkLocalAddress).Append(" link-local");
                if(s.Ipv6Address.Length>0)sb.Append("\n ipv6 address ").Append(s.Ipv6Address);
                if (TopologyGre.IsTunnel(item.Key)) TopologyGre.Append(sb, s);
                if (s.RipngProcess.Length > 0) sb.Append("\n ipv6 rip ").Append(s.RipngProcess).Append(" enable");
                foreach (var (process, advertisement) in s.RipngDefaults)
                {
                    sb.Append("\n ipv6 rip ").Append(process).Append(" default-information ").Append(advertisement.Mode);
                    if (advertisement.Metric.HasValue) sb.Append(" metric ").Append(advertisement.Metric.Value);
                }
                TopologyOspfv3.AppendPort(sb, s, ospfv3, IsNxos);
                if (IsNxos) AppendNxosEigrpIpv6Port(sb, item.Key, s, ipv6Eigrp);
                if (!s.CdpEnabled) sb.Append("\n no cdp enable");
                if (!s.LldpTransmit) sb.Append("\n no lldp transmit");
                if (!s.LldpReceive) sb.Append("\n no lldp receive");
                TopologyDiscovery.AppendMedConfig(sb, s);
                if (configFeatures.TimeSync.PtpPorts.Contains(item.Key)) sb.Append("\n ptp enable");
                var switchPolicy = ReferenceEquals(items, _state.Startup) ? _state.StartupRoutingFeatures.SwitchAcl : _state.RoutingFeatures.SwitchAcl;
                TopologySwitchSecurity.AppendPort(sb, switchPolicy, item.Key);
                if (s.MplsIp) sb.Append("\n mpls ip");
                if (s.Dot1xAuto) sb.Append("\n authentication port-control auto");
                if (s.VoiceVlan > 0) sb.Append("\n switchport voice vlan ").Append(s.VoiceVlan);
                if (s.PoeDisabled) sb.Append("\n power inline never");
                if (switchPolicy.MacPorts.TryGetValue(item.Key, out var macAcl)) sb.Append($"\n mac access-group {macAcl} in");
                if(s.Nat64Enabled) sb.Append("\n nat64 enable");
                if(s.Ipv6PolicyRouteMap.Length > 0) sb.Append($"\n ipv6 policy route-map {s.Ipv6PolicyRouteMap}");
                if(s.Ipv6InboundAcl.Length > 0) sb.Append($"\n ipv6 traffic-filter {s.Ipv6InboundAcl} in");
                if(s.Ipv6OutboundAcl.Length > 0) sb.Append($"\n ipv6 traffic-filter {s.Ipv6OutboundAcl} out");
                if(s.Ipv6SuppressRa)sb.Append("\n ipv6 nd ra suppress all");
                if(s.Ipv6OtherConfig)sb.Append("\n ipv6 nd other-config-flag");
                if(s.Ipv6ManagedConfig)sb.Append("\n ipv6 nd managed-config-flag");
                if(s.Ipv6DhcpRangeStart.Length != 0 && s.Ipv6DhcpRangeEnd.Length != 0)
                    sb.Append("\n ipv6 dhcp address-range ").Append(s.Ipv6DhcpRangeStart).Append(' ').Append(s.Ipv6DhcpRangeEnd);
                if(s.Ipv6DhcpDnsServer.Length != 0)sb.Append("\n ipv6 dhcp dns-server ").Append(s.Ipv6DhcpDnsServer);
                if(s.Ipv6DhcpDomain.Length != 0)sb.Append("\n ipv6 dhcp domain-name ").Append(s.Ipv6DhcpDomain);
                if(s.IsisEnabled&&s.IsisIpv6Enabled)sb.Append("\n ipv6 router isis").Append(s.IsisProcessTag.Length==0?"":" "+s.IsisProcessTag);
                if(s.IsisCircuitType.Length>0)sb.Append("\n isis circuit-type ").Append(s.IsisCircuitType);
                if(s.IsisPointToPoint)sb.Append("\n isis network point-to-point");
                if(s.IsisMetricL1.HasValue)sb.Append("\n isis metric ").Append(s.IsisMetricL1.Value).Append(" level-1");
                if(s.IsisMetricL2.HasValue)sb.Append("\n isis metric ").Append(s.IsisMetricL2.Value).Append(" level-2");
                if(s.IsisHelloInterval.HasValue)sb.Append("\n isis hello-interval ").Append(s.IsisHelloInterval.Value);
                if(s.IsisHelloMultiplier.HasValue)sb.Append("\n isis hello-multiplier ").Append(s.IsisHelloMultiplier.Value);
                if(s.IsisPassive)sb.Append("\n isis passive");
                if(s.IsisMetric.HasValue)sb.Append("\n isis metric ").Append(s.IsisMetric.Value);
                if(s.IsisPriorityL1.HasValue)sb.Append("\n isis priority ").Append(s.IsisPriorityL1.Value).Append(" level-1");
                if(s.IsisPriorityL2.HasValue)sb.Append("\n isis priority ").Append(s.IsisPriorityL2.Value).Append(" level-2");
                if(IsSwitch && !item.Key.StartsWith("Vlan",StringComparison.OrdinalIgnoreCase) && s.AccessVlan>1)
                    sb.Append("\n switchport access vlan ").Append(s.AccessVlan);
                sb.Append(s.AdminUp?"\n no shutdown":"\n shutdown").Append("\n!");
            }
            TopologyOspfVrf.AppendConfiguration(sb,
                ReferenceEquals(items,_state.Startup) ? _state.StartupRoutingFeatures : _state.RoutingFeatures);
            foreach (var route in staticRoutes.Where(route => route.Vrf.Length > 0))
                sb.Append("\nip route vrf ").Append(route.Vrf).Append(' ').Append(route.Network)
                    .Append(' ').Append(route.Mask).Append(' ').Append(route.NextHop)
                    .Append(route.NextHopVrf.Length == 0 ? "" : " nexthop-vrf " + route.NextHopVrf);
            var lines=ReferenceEquals(items,_state.Startup)?_state.StartupLines:_state.Lines;
            lines ??= new Dictionary<string,TopologyLineSettings>(StringComparer.OrdinalIgnoreCase);
            // R69: preserve device defaults in show running/startup-config without modifying saved state.
            var displayLines=new Dictionary<string,TopologyLineSettings>(StringComparer.OrdinalIgnoreCase);
            if(!IsSwitch)
            {
                displayLines["console 0"]=new TopologyLineSettings();
                displayLines["aux 0"]=new TopologyLineSettings();
                displayLines["vty 0 4"]=new TopologyLineSettings { LoginRequired=true };
            }
            else
            {
                displayLines["console 0"]=new TopologyLineSettings();
                displayLines["vty 0 15"]=new TopologyLineSettings { LoginRequired=true };
            }
            foreach(var entry in lines)displayLines[entry.Key]=entry.Value;
            var management = ReferenceEquals(items,_state.Startup) ? _state.StartupManagement : _state.Management;
            if (management.VtyLines.Count > 0)
            {
                foreach (var key in displayLines.Keys.Where(k => k.StartsWith("vty ")).ToArray()) displayLines.Remove(key);
                int max = Math.Max(IsSwitch ? 15 : 4, management.VtyLines.Keys.Max());
                int first = 0;
                while (first <= max)
                {
                    var value = management.VtyLines.GetValueOrDefault(first) ?? new TopologyLineSettings { LoginRequired = true };
                    int last = first;
                    while (last < max && JsonSerializer.Serialize(value) == JsonSerializer.Serialize(management.VtyLines.GetValueOrDefault(last + 1) ?? new TopologyLineSettings { LoginRequired = true })) last++;
                    displayLines["vty " + first + " " + last] = value; first = last + 1;
                }
            }
            foreach(var line in displayLines.OrderBy(x=>x.Key.StartsWith("console")?0:x.Key.StartsWith("aux")?1:2).ThenBy(x=>x.Key,StringComparer.OrdinalIgnoreCase))
            {
                var opt=line.Value;
                sb.Append("\nline ").Append(line.Key);
                if(opt.LoggingSynchronous)sb.Append("\n logging synchronous");
                if(opt.PasswordSecret.Length > 0) sb.Append("\n password ").Append(opt.PasswordSecret);
                if(opt.AaaLogin.Length > 0)sb.Append("\n login authentication ").Append(opt.AaaLogin);
                else if(opt.LoginLocal)sb.Append("\n login local");
                else if(opt.LoginRequired)sb.Append("\n login");
                if(opt.TransportInput!="all")sb.Append("\n transport input ").Append(opt.TransportInput);
                if(opt.ExecTimeoutMinutes!=10 || opt.ExecTimeoutSeconds!=0)
                    sb.Append("\n exec-timeout ").Append(opt.ExecTimeoutMinutes).Append(' ').Append(opt.ExecTimeoutSeconds);
                sb.Append("\n!");
            }
            TopologyNat64.Append(sb, (ReferenceEquals(items, _state.Startup) ? _state.StartupRoutingFeatures : _state.RoutingFeatures).Nat64);
            AppendRoutingFeatures(sb,ReferenceEquals(items,_state.Startup)?_state.StartupRoutingFeatures:_state.RoutingFeatures,
                ReferenceEquals(items,_state.Startup)?(_state.StartupOspfEnabled?_state.StartupOspfProcessId:0):(_state.OspfEnabled?_state.OspfProcessId:0),
                ReferenceEquals(items,_state.Startup)?(_state.StartupEigrpEnabled?_state.StartupEigrpAs:0):(_state.EigrpEnabled?_state.EigrpAs:0),
                ReferenceEquals(items,_state.Startup)?_state.StartupBgpAs:_state.BgpAs);
            AppendRip(sb,ReferenceEquals(items,_state.Startup)?_state.StartupRoutingFeatures:_state.RoutingFeatures,ReferenceEquals(items,_state.Startup)?_state.StartupRipEnabled:_state.RipEnabled);
            TopologyAccessLists.Append(sb,ReferenceEquals(items,_state.Startup)?_state.StartupRoutingFeatures:_state.RoutingFeatures);
            TopologyNat.Append(sb,(ReferenceEquals(items,_state.Startup)?_state.StartupRoutingFeatures:_state.RoutingFeatures).Nat);
            var features=ReferenceEquals(items,_state.Startup)?_state.StartupRoutingFeatures:_state.RoutingFeatures;
            TopologyIpv6AccessLists.Append(sb, features.Ipv6AccessLists);
            TopologySwitchAcl.Append(sb, features.SwitchAcl);
            foreach (var route in features.Ipv6StaticRoutes)
                sb.Append("\nipv6 route ").Append(route.Vrf.Length == 0 ? "" : $"vrf {route.Vrf} ").Append(route.Prefix).Append(' ').Append(route.CommandTarget);
            TopologyIsisAuthentication.Append(sb,features.Isis,IsNxos);
            if (ipv6Eigrp.Classic)
            {
                sb.Append("\nipv6 router eigrp ").Append(ipv6Eigrp.Asn);
                if (ipv6Eigrp.RouterId.Length != 0) sb.Append("\n eigrp router-id ").Append(ipv6Eigrp.RouterId);
                sb.Append(ipv6Eigrp.Shutdown ? "\n shutdown" : "\n no shutdown");
                if (ipv6Eigrp.ImportsStatic)
                {
                    sb.Append("\n redistribute static");
                    if (ipv6Eigrp.StaticImportMap.Length > 0)
                        sb.Append(" route-map ").Append(ipv6Eigrp.StaticImportMap);
                }
            }
            foreach (var binding in ipv6Eigrp.ClassicBindings.Where(binding => items.ContainsKey(binding.Key)))
            {
                sb.Append("\ninterface ").Append(binding.Key).Append("\n ipv6 eigrp ").Append(binding.Value);
                if (ipv6Eigrp.Classic && binding.Value == ipv6Eigrp.Asn &&
                    ipv6Eigrp.Summaries.TryGetValue(binding.Key, out var summaries))
                    foreach (string prefix in summaries)
                        sb.Append("\n ipv6 summary-address eigrp ").Append(binding.Value).Append(' ').Append(prefix);
            }
            string config=TopologyEigrpControls.NamedConfiguration(ConsolidateConfigurationBlocks(sb.ToString()),features.EigrpControls,startupEigrp?_state.StartupEigrpAs:_state.EigrpAs,startupEigrp?_state.StartupEigrpEnabled:_state.EigrpEnabled,features.Authentication,features.EigrpVrfAddressFamilies,features.EigrpIpv6);
            return IsNxos?NxosConfiguration(config,features.NxosOspfTag):config;
        }
    }
}





