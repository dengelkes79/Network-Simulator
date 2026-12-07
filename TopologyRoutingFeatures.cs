using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.Runtime.CompilerServices;
using System.Linq;
using System.Net;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;

namespace CertExamStudio_V2._0;

public sealed class TopologyRoutingFeatures
{
    public List<string> IosPlatformCommands { get; set; } = new();
    public bool ExplicitPvstMode { get; set; }
    public TopologyMstSettings Mst { get; set; } = new();
    public Dictionary<int, TopologySpanSession> SpanSessions { get; set; } = new();
    internal bool HasIosSwitchSettings => SpanSessions.Count > 0 || Mst.Enabled || Mst.RegionName.Length > 0 || Mst.Revision > 0 || Mst.Vlans.Count > 0 || Mst.Priorities.Count > 0 || ExplicitPvstMode || IosPlatformCommands.Count > 0;
    public TopologyQosSettings Qos { get; set; } = new();
    public TopologyControlPlaneSettings ControlPlane { get; set; } = new();
    public TopologyFlowMonitorSettings FlowMonitors { get; set; } = new();
    public TopologyYangManagementSettings YangManagement { get; set; } = new();
    public TopologySnmpSettings Snmp { get; set; } = new();
    public TopologyTimeSyncSettings TimeSync { get; set; } = new();
    public TopologyDiscoverySettings Discovery { get; set; } = new();
    public TopologySwitchAclConfig SwitchAcl { get; set; } = new();
    public TopologyNat64Settings Nat64 { get; set; } = new();
    public bool EigrpNoAutoSummaryConfigured { get; set; }
    public List<int>? EigrpStaticSeed { get; set; }
    public bool EigrpRedistributeStatic { get; set; }
    public string ClassicEigrpRouterId { get; set; } = "";
    public TopologyEigrpIpv6Settings EigrpIpv6 { get; set; } = new();
    public TopologyOspfv3Settings Ospfv3 { get; set; } = new();
    public List<RipngFilter> RipngFilters { get; set; } = new();
    public BgpIpv6Family BgpIpv6 { get; set; } = new();
    public TopologyIpsecSettings Ipsec { get; set; } = new();
    public Dictionary<string, RipngStaticImport> RipngStaticImports { get; set; } = new();
    public Dictionary<string, RipngBgpImport> RipngBgpImports { get; set; } = new();
    public Dictionary<string, RipngOspfv3Import> RipngOspfv3Imports { get; set; } = new();
    public Dictionary<string, RipngEigrpImport> RipngEigrpImports { get; set; } = new();
    public Dictionary<string, RipngIsisImport> RipngIsisImports { get; set; } = new();
    public List<string> RipngProcesses { get; set; } = new();
    public Dictionary<string, List<TopologyIpv6AclEntry>> Ipv6AccessLists { get; set; } = new();
    public List<TopologyIpv6StaticRoute> Ipv6StaticRoutes { get; set; } = new();
    public List<TopologyGatewayGroup> GatewayGroups { get; set; } = new();
    public TopologyMulticastSettings Multicast { get; set; } = new();
    public bool OspfBfdAllInterfaces { get; set; }
    public bool EigrpBfdAllInterfaces { get; set; }
    public List<string> EigrpBfdInterfaces { get; set; } = new();
    public HashSet<string> NxosFeatures {get;set;}=new();
    public List<TopologyOspfVrfProcess> OspfVrfProcesses { get; set; } = new();
    public string NxosOspfTag {get;set;}="";
    public Dictionary<string,string> OspfNetworkTypes {get;set;}=new(StringComparer.OrdinalIgnoreCase);
    public Dictionary<string,int> OspfPriorities {get;set;}=new(StringComparer.OrdinalIgnoreCase);
    public Dictionary<int,string> OspfAreaTypes {get;set;}=new();
    public HashSet<int> OspfNssaDefaults {get;set;}=new();
    public List<TopologyAreaRange> OspfRanges {get;set;}=new();
    public TopologyOspfExtensions OspfExtensions {get;set;}=new();
    public bool OspfDefaultOriginate {get;set;}
    public bool OspfDefaultAlways {get;set;}
    public List<TopologyEigrpVrfAddressFamily> EigrpVrfAddressFamilies { get; set; } = new();
    public TopologyEigrpControls EigrpControls {get;set;}=new();
    public int OspfMaximumPaths { get; set; } = 4;
    public int BgpMaximumPaths { get; set; } = 1;
    public bool EigrpMinimumTrafficShare { get; set; }
    public int EigrpVariance {get;set;}=1;
    public int EigrpMaximumPaths {get;set;}=4;
    public bool EigrpStub {get;set;}
    public List<TopologyInterfaceSummary> EigrpSummaries {get;set;}=new();
    public List<TopologyBgpVrfFamily> BgpVrfFamilies { get; set; } = new();
    public Dictionary<string,TopologyBgpPeerOptions> BgpNeighbors {get;set;}=new(StringComparer.OrdinalIgnoreCase);
    public List<TopologyAccessList> AccessLists {get;set;}=new();
    public Dictionary<string,TopologyAccessBinding> AccessBindings {get;set;}=new(StringComparer.OrdinalIgnoreCase);
    public TopologyNatSettings Nat {get;set;}=new();
    public TopologyRipSettings Rip {get;set;}=new();
    public TopologyIsisSettings Isis {get;set;}=new();
    public List<TopologyIsisSettings> AdditionalIsisProcesses {get;set;}=new();

    internal IEnumerable<TopologyIsisSettings> IsisProcesses() =>
        AdditionalIsisProcesses.Prepend(Isis).Where(process => process.Enabled);

    internal TopologyIsisSettings? FindIsisProcess(string tag) =>
        IsisProcesses().FirstOrDefault(process => process.Tag.Equals(tag,StringComparison.OrdinalIgnoreCase));

    // Older topology files can have an enabled interface without a stored process tag.
    internal string BoundIsisTag(string tag) =>
        tag.Length==0&&FindIsisProcess("")==null ? Isis.Tag : tag;
    public TopologyRoutingAuthentication Authentication {get;set;}=new();
    private Dictionary<string,List<TopologyCommunityRule>> _communityLists=new(StringComparer.OrdinalIgnoreCase);
    public Dictionary<string,List<TopologyCommunityRule>> CommunityLists
    {
        get=>_communityLists;
        set=>_communityLists=new(value??new(),StringComparer.OrdinalIgnoreCase);
    }
    public TopologySlaSettings IpSla {get;set;}=new();
    public TopologyBgpTimerSettings? BgpTimers {get;set;}
    public List<TopologyBgpAggregate> BgpAggregates {get;set;}=new();
    public string BgpClusterId {get;set;}="";
    public bool BgpClientToClientReflection {get;set;}=true;
    public TopologyIgpImport? BgpRipImport {get;set;}
    public TopologyIgpImport? BgpIsisImport {get;set;}
    public TopologyIgpImport? EigrpRipImport {get;set;}
    public TopologyIgpImport? OspfRipImport {get;set;}
    public TopologyIgpImport? OspfIsisImport {get;set;}
    public TopologyIgpImport OspfEigrpImport {get;set;}=new();
    public TopologyIgpImport? EigrpIsisImport {get;set;}
    public TopologyIgpImport EigrpOspfImport {get;set;}=new();
    public List<int>? EigrpDefaultMetric {get;set;}
    public int BgpLocalPreference {get;set;}=100;
    public TopologyRoutingFeatures Clone()=>JsonSerializer.Deserialize<TopologyRoutingFeatures>(JsonSerializer.Serialize(this))!;
}
public sealed class TopologyIsisSummary
{
    public string Network {get;set;}="";
    public string Mask {get;set;}="";
    public string Level {get;set;}="level-2";
}
public sealed class TopologyIsisImport
{
    public string Protocol {get;set;}="";
    public string Process {get;set;}="";
    public string RouteMap {get;set;}="";
    public int Metric {get;set;}=0;
    public string Level {get;set;}="L2";
}
public sealed class TopologyIsisSettings
{
    public string StaticIpv6ImportMap { get; set; } = "";
    public int BgpIpv6ImportAsn { get; set; }
    public string BgpIpv6ImportMap { get; set; } = "";
    public string RipngImportProcess { get; set; } = "";
    public string RipngImportMap { get; set; } = "";
    public string Ospfv3ImportProcess { get; set; } = "";
    public string Ospfv3ImportMap { get; set; } = "";
    public int EigrpIpv6ImportAsn { get; set; }
    public string EigrpIpv6ImportMap { get; set; } = "";
    public string Vrf {get;set;}="";
    public bool Overload {get;set;}
    public List<TopologyIsisSummary> Summaries {get;set;}=new();
    public List<TopologyIsisImport> Imports {get;set;}=new();
    public HashSet<string> PassiveInterfaces {get;set;}=new(StringComparer.OrdinalIgnoreCase);
    public bool UpPolicyConfigured {get;set;}
    public string? Ipv6UpPolicy {get;set;}
    public string? Ipv6DownPolicy {get;set;}
    public string UpRouteMap {get;set;}="";
    public int? MaximumPaths {get;set;}
    public Dictionary<string,TopologyIsisAuthLevel> LspAuthentication {get;set;}=new();
    public Dictionary<string,Dictionary<string,TopologyIsisAuthLevel>> HelloAuthentication {get;set;}=new(StringComparer.OrdinalIgnoreCase);
    public bool NxosL1ToL2 {get;set;}
    public bool LeakL2ToL1 {get;set;}
    public string LeakRouteMap {get;set;}="";
    public bool Enabled {get;set;}
    public string Tag {get;set;}="";
    public string Net {get;set;}="";
    public string Level {get;set;}="level-1-2";
    public bool WideMetrics {get;set;}
    public bool LogAdjacency {get;set;}
}
public sealed class TopologyAreaRange
{
    public int Area {get;set;}
    public string Network {get;set;}="";
    public string Mask {get;set;}="";
}
public sealed class TopologyInterfaceSummary
{
    public string Port {get;set;}="";
    public int As {get;set;}
    public string Network {get;set;}="";
    public string Mask {get;set;}="";
}
public sealed class TopologyBgpPeerOptions
{
    public string PrefixListIn {get;set;}="";
    public string PrefixListOut {get;set;}="";
    public string RouteMapIn {get;set;}="";
    public string RouteMapOut {get;set;}="";
    public bool HasFilters => PrefixListIn.Length+PrefixListOut.Length+RouteMapIn.Length+RouteMapOut.Length>0;
    public bool Bfd {get;set;}
    public string UpdateSource {get;set;}="";
    public bool NextHopSelf {get;set;}
    public int Multihop {get;set;}=1;
    public int Weight {get;set;}
    public TopologyBgpTimerSettings? Timers {get;set;}
    public bool RouteReflectorClient {get;set;}
    public bool SendCommunity {get;set;}
}

public sealed partial class TopologyCliEngine
{
    private IEnumerable<string[]> RoutingFeatureGrammar(int mode)
    {
        string[] rules=mode switch {
            1=>new[]{"clear ip ospf process","show ip ospf","show ip protocols"},
            6=>new[]{"maximum-paths <value>","no maximum-paths","area <area> nssa","area <area> nssa no-summary","area <area> nssa default-information-originate","no area <area> nssa","no area <area> nssa no-summary","no area <area> nssa default-information-originate","area <area> stub","area <area> stub no-summary","no area <area> stub","area <area> range <ip> <mask>","no area <area> range <ip> <mask>","default-information originate","default-information originate always","no default-information originate"},
            7=>new[]{"traffic-share balanced","traffic-share min across-interfaces","no traffic-share","variance <value>","no variance","maximum-paths <value>","no maximum-paths","eigrp stub","eigrp stub connected summary","no eigrp stub"},
            9=>new[]{"maximum-paths <value>","no maximum-paths","neighbor <ip> prefix-list <name> in","neighbor <ip> prefix-list <name> out","no neighbor <ip> prefix-list <name> in","no neighbor <ip> prefix-list <name> out","neighbor <ip> route-map <name> in","neighbor <ip> route-map <name> out","no neighbor <ip> route-map <name> in","no neighbor <ip> route-map <name> out","neighbor <ip> update-source <interface>","no neighbor <ip> update-source","neighbor <ip> next-hop-self","no neighbor <ip> next-hop-self","neighbor <ip> ebgp-multihop <hops>","no neighbor <ip> ebgp-multihop","neighbor <ip> weight <weight>","no neighbor <ip> weight","bgp default local-preference <value>","no bgp default local-preference"},
            3=>new[]{"ip ospf network broadcast","ip ospf network point-to-point","ip ospf network non-broadcast","no ip ospf network","ip ospf priority <priority>","no ip ospf priority","ip summary-address eigrp <as> <ip> <mask>","ip summary-address eigrp <as> <ip> <mask> 5","no ip summary-address eigrp <as> <ip> <mask>"},
            _=>Array.Empty<string>()};
        return rules.Select(x=>x.Split(' ')).Concat(BgpTimerGrammar(mode)).Concat(SlaGrammar(mode)).Concat(BgpPolicyGrammar(mode)).Concat(BgpVrfGrammar(mode)).Concat(BgpAggregateGrammar(mode)).Concat(BgpReflectorGrammar(mode)).Concat(IgpRedistributionGrammar(mode)).Concat(RipGrammar(mode)).Concat(OspfExtensionGrammar(mode));
    }
    private bool ExecuteRoutingFeature(string[] tokens,string command,out string response)
    {
        if(ExecuteOspfExtension(tokens,out response))return true;
        if(ExecuteRip(tokens,out response))return true;
        if(ExecuteBgpVrf(tokens,out response))return true;
        if(ExecuteIgpRedistribution(tokens,out response))return true;
        if(ExecuteBgpReflector(tokens,out response))return true;
        if(ExecuteBgpAggregate(tokens,out response))return true;
        if(ExecuteBgpPolicy(tokens,out response))return true;
        if(ExecuteSla(tokens,out response))return true;
        if(ExecuteBgpTimer(tokens,out response))return true;
        response="";var f=_state.RoutingFeatures;bool no=tokens[0]=="no";var t=no?tokens.Skip(1).ToArray():tokens;
        bool Number(string value,int min,int max,out int n)=>int.TryParse(value,out n)&&n>=min&&n<=max;
        bool Prefix(string ip,string mask)=>TopologyStaticRouting.ParseIp(ip,out uint a)&&TopologyStaticRouting.ParseMask(mask,out uint m)&&(a&m)==a;
        if(command=="clear ip ospf process")
        {
            if(_topology!=null){TopologyOspfBroadcast.Reset(_device,_topology);TopologyOspfLsdb.Reset(_topology,_device);}
            _state.OspfRuntime=new TopologyOspfRuntime{FormAfterReload=true};response="OSPF process restarted (simulated).";return true;
        }
        if(command=="show ip ospf"){response=$"OSPF process {_state.OspfProcessId}, Router ID {TopologyOspfRouting.RouterId(_device)}\n"+(_topology==null?"":TopologyOspfRouting.ShowInterfaces(_device,_topology));return true;}
        if(command=="show ip protocols")
        {response=$"OSPF enabled: {_state.OspfEnabled}; EIGRP enabled: {_state.EigrpEnabled}; BGP enabled: {_state.BgpEnabled}; RIP enabled: {_state.RipEnabled}; IS-IS enabled: {f.Isis.Enabled}\nRIP timers: update {f.Rip.Update}, invalid {f.Rip.Invalid}, holddown {f.Rip.Holddown}, flush {f.Rip.Flush} seconds\nEIGRP variance {f.EigrpVariance}, maximum paths {f.EigrpMaximumPaths}, stub {f.EigrpStub}\nIS-IS NET {f.Isis.Net}, type {f.Isis.Level}\nBGP default local preference {f.BgpLocalPreference}";return true;}
        if(_mode==3 && t.Length>=3 && t[0]=="ip" && t[1]=="ospf" && t[2] is "network" or "priority")
        {
            if(t[2]=="network") {if(no)f.OspfNetworkTypes.Remove(_iface);else f.OspfNetworkTypes[_iface]=t[3];}
            else {if(no)f.OspfPriorities.Remove(_iface);else if(Number(t[3],0,255,out int priority))f.OspfPriorities[_iface]=priority;else response="% OSPF priority must be 0–255.";}
        }
        else if (_mode is 6 or 9 && t[0] == "maximum-paths")
        {
            int limit = _mode == 6 ? 4 : 16;
            int paths = _mode == 6 ? 4 : 1;
            if (!no && !Number(t[1], 1, limit, out paths))
            { response = $"% Maximum paths must be 1–{limit}."; return true; }
            if (_mode == 6) f.OspfMaximumPaths = paths;
            else f.BgpMaximumPaths = paths;
        }
        else if (_mode == 7 && t[0] == "traffic-share")
            f.EigrpMinimumTrafficShare = !no && t[1] == "min";
        else if(_mode==6 && t[0]=="area")
        {
            if(!Number(t[1],0,int.MaxValue,out int area)){response="% Invalid area.";return true;}
            if(t[2]=="stub") {if(area==0)response="% Backbone area cannot be stub.";else if(no)f.OspfAreaTypes.Remove(area);else {f.OspfAreaTypes[area]=t.Length==4?"totally-stub":"stub";f.OspfNssaDefaults.Remove(area);}}
            else if(t[2]=="nssa")
            {
                if(area==0){response="% Backbone area cannot be NSSA.";return true;}
                string option=t.Length==4?t[3]:"";
                if(no && option==""){if(f.OspfAreaTypes.GetValueOrDefault(area)?.Contains("nssa")==true)f.OspfAreaTypes.Remove(area);f.OspfNssaDefaults.Remove(area);f.OspfExtensions.NssaAlways.Remove(area);f.OspfExtensions.NssaSuppressFa.Remove(area);}
                else if(option=="default-information-originate")
                {if(no)f.OspfNssaDefaults.Remove(area);else {f.OspfNssaDefaults.Add(area);if(!TopologyOspfAreaPolicy.IsNssa(_device,area))f.OspfAreaTypes[area]="nssa";}}
                else if(no){if(f.OspfAreaTypes.GetValueOrDefault(area)=="totally-nssa")f.OspfAreaTypes[area]="nssa";}
                else f.OspfAreaTypes[area]=option=="no-summary"?"totally-nssa":"nssa";
            }
            else if(t[2]=="range")
            {
                if(!Prefix(t[3],t[4]))response="% Specify an aligned network and contiguous mask.";
                else {f.OspfRanges.RemoveAll(r=>r.Area==area&&r.Network==t[3]&&r.Mask==t[4]);if(!no)f.OspfRanges.Add(new(){Area=area,Network=t[3],Mask=t[4]});}
            }
            else return false;
        }
        else if(_mode==6 && t[0]=="default-information") {f.OspfDefaultOriginate=!no;f.OspfDefaultAlways=!no&&t.Length==3;}
        else if(_mode==7 && t[0] is "variance" or "maximum-paths")
        {
            int max=t[0]=="variance"?128:4;
            if(no){if(t[0]=="variance")f.EigrpVariance=1;else f.EigrpMaximumPaths=4;}
            else if(!Number(t[1],1,max,out int n))response=$"% Value must be 1–{max}.";
            else if(t[0]=="variance")f.EigrpVariance=n;else f.EigrpMaximumPaths=n;
        }
        else if(_mode==7 && t.Length>=2 && t[0]=="eigrp"&&t[1]=="stub")f.EigrpStub=!no;
        else if(_mode==3 && (t.Length==6 || !no && t.Length==7 && t[6]=="5") && t[0]=="ip"&&t[1]=="summary-address"&&t[2]=="eigrp")
        {
            if(!Number(t[3],1,int.MaxValue,out int asn)||!Prefix(t[4],t[5]))response="% Invalid AS or summary prefix.";
            else {f.EigrpSummaries.RemoveAll(r=>r.Port==_iface&&r.As==asn&&r.Network==t[4]&&r.Mask==t[5]);if(!no)f.EigrpSummaries.Add(new(){Port=_iface,As=asn,Network=t[4],Mask=t[5]});}
        }
        else if(_mode==9 && t.Length>=3 && t[0]=="neighbor" && t[2] is "prefix-list" or "route-map")
        {
            if(t.Length!=5 || !TopologyStaticRouting.ParseIp(t[1],out _) || t[4] is not ("in" or "out"))
            {response="% Use neighbor <ip> prefix-list|route-map <name> in|out.";return true;}
            var option=f.BgpNeighbors.GetValueOrDefault(t[1],new());
            string old=t[2]=="prefix-list"?(t[4]=="in"?option.PrefixListIn:option.PrefixListOut):(t[4]=="in"?option.RouteMapIn:option.RouteMapOut);
            if(no && !old.Equals(t[3],StringComparison.OrdinalIgnoreCase))return true;
            string value=no?"":t[3];
            if(t[2]=="prefix-list"){if(t[4]=="in")option.PrefixListIn=value;else option.PrefixListOut=value;}
            else {if(t[4]=="in")option.RouteMapIn=value;else option.RouteMapOut=value;}
            f.BgpNeighbors[t[1]]=option;
        }
        else if(_mode==9 && t.Length>=3 && t[0]=="neighbor" && t[2] is "update-source" or "next-hop-self" or "ebgp-multihop" or "weight")
        {
            if(!TopologyStaticRouting.ParseIp(t[1],out _)){response="% Invalid neighbor address.";return true;}
            var option=f.BgpNeighbors.GetValueOrDefault(t[1],new());
            if(t[2]=="update-source")
            {
                if(no)option.UpdateSource="";
                else {var ports=InterfaceOptions(t[3]);if(ports.Length!=1){response="% Specify an unambiguous interface.";return true;}var port=ports[0];if(!port.StartsWith("Loopback",StringComparison.OrdinalIgnoreCase)&&!_device.Interfaces.Contains(port,StringComparer.OrdinalIgnoreCase)){response="% Interface is not available.";return true;}option.UpdateSource=port;}
            }
            else if(t[2]=="next-hop-self")option.NextHopSelf=!no;
            else if(t[2]=="ebgp-multihop") {if(no)option.Multihop=1;else if(Number(t[3],1,255,out int n))option.Multihop=n;else {response="% Hop limit must be 1–255.";return true;}}
            else {if(no)option.Weight=0;else if(Number(t[3],0,65535,out int n))option.Weight=n;else {response="% Weight must be 0–65535.";return true;}}
            if(!option.Bfd&&option.UpdateSource==""&&!option.NextHopSelf&&option.Multihop==1&&option.Weight==0&&!option.HasFilters&&option.Timers==null&&!option.SendCommunity&&!option.RouteReflectorClient)f.BgpNeighbors.Remove(t[1]);
            else f.BgpNeighbors[t[1]]=option;
        }
        else if(_mode==9 && t.Length>=3 && t[0]=="bgp"&&t[1]=="default"&&t[2]=="local-preference")
        {if(no)f.BgpLocalPreference=100;else if(Number(t[3],0,int.MaxValue,out int n))f.BgpLocalPreference=n;else response="% Invalid local preference.";}
        else return false;
        if(response.Length==0)ConfigurationChanged?.Invoke();return true;
    }
    private static void AppendIsisSettings(StringBuilder sb,TopologyRoutingFeatures f)
    {
        foreach(var process in f.IsisProcesses())
        {
            sb.Append("\nrouter isis").Append(process.Tag.Length==0?"":" "+process.Tag);
            if(process.Vrf.Length>0)sb.Append("\n vrf ").Append(process.Vrf);
            if(process.WideMetrics)sb.Append("\n metric-style wide");
            if(process.Overload)sb.Append(f.NxosFeatures.Contains("isis")?"\n set-overload-bit always":"\n set-overload-bit");
            if(process.LogAdjacency)sb.Append("\n log-adjacency-changes");
            if(process.Net.Length>0)sb.Append("\n net ").Append(process.Net);
            if(process.Level!="level-1-2")sb.Append("\n is-type ").Append(process.Level);
            bool nxos=f.NxosFeatures.Contains("isis");
            if (process.StaticIpv6ImportMap.Length > 0)
                sb.Append($"\n redistribute static ipv6 route-map {process.StaticIpv6ImportMap}");
            if (process.BgpIpv6ImportAsn > 0)
                sb.Append($"\n redistribute bgp {process.BgpIpv6ImportAsn} ipv6 route-map {process.BgpIpv6ImportMap}");
            if (process.RipngImportProcess.Length > 0)
                sb.Append($"\n redistribute rip {process.RipngImportProcess} ipv6 route-map {process.RipngImportMap}");
            if (process.Ospfv3ImportProcess.Length > 0)
                sb.Append($"\n redistribute ospf {process.Ospfv3ImportProcess} ipv6 route-map {process.Ospfv3ImportMap}");
            if(process.EigrpIpv6ImportAsn > 0)
                sb.Append($"\n redistribute eigrp {process.EigrpIpv6ImportAsn} ipv6 route-map {process.EigrpIpv6ImportMap}");
            if(process.Ipv6UpPolicy is string up6)sb.Append("\n redistribute isis ipv6 level-1 into level-2").Append(up6.Length==0?"":" route-map "+up6);
            if(process.Ipv6DownPolicy is string down6)sb.Append("\n redistribute isis ipv6 level-2 into level-1").Append(down6.Length==0?"":" route-map "+down6);
            if(!nxos&&process.UpPolicyConfigured)sb.Append("\n redistribute isis ip level-1 into level-2").Append(process.UpRouteMap.Length==0?"":" route-map "+process.UpRouteMap);
            if(!nxos&&process.MaximumPaths.HasValue)sb.Append("\n maximum-paths ").Append(process.MaximumPaths.Value);
            if(!nxos)AppendIsisAdvanced(sb,process,false);
            if(nxos&&(process.NxosL1ToL2||process.LeakL2ToL1||process.MaximumPaths.HasValue||process.Summaries.Count>0||process.Imports.Count>0))
            {
                sb.Append("\n address-family ipv4 unicast");
                AppendIsisAdvanced(sb,process,true);
                if(process.MaximumPaths.HasValue)sb.Append("\n  maximum-paths ").Append(process.MaximumPaths.Value);
                if(process.NxosL1ToL2)sb.Append("\n  distribute level-1 into level-2 ").Append(process.UpRouteMap.Length==0?"all":"route-map "+process.UpRouteMap);
                if(process.LeakL2ToL1)sb.Append("\n  distribute level-2 into level-1 ").Append(process.LeakRouteMap.Length==0?"all":"route-map "+process.LeakRouteMap);
                sb.Append("\n exit");
            }
            else if(process.LeakL2ToL1)sb.Append("\n redistribute isis ip level-2 into level-1").Append(process.LeakRouteMap.Length==0?"":" route-map "+process.LeakRouteMap);
            sb.Append("\n!");
        }
    }
    private static void AppendRoutingFeatures(StringBuilder sb,TopologyRoutingFeatures f,int ospf,int eigrp,int bgp)
    {
        if(ospf>0&&(f.OspfAreaTypes.Count>0||f.OspfRanges.Count>0||f.OspfDefaultOriginate||f.OspfMaximumPaths!=4))
        {sb.Append($"\nrouter ospf {ospf}");if(f.OspfMaximumPaths!=4)sb.Append($"\n maximum-paths {f.OspfMaximumPaths}");foreach(var a in f.OspfAreaTypes.OrderBy(x=>x.Key))sb.Append($"\n area {a.Key} "+(a.Value.Contains("nssa")?"nssa":"stub")+(a.Value.StartsWith("totally-")?" no-summary":""));foreach(int a in f.OspfNssaDefaults.OrderBy(x=>x))sb.Append($"\n area {a} nssa default-information-originate");foreach(var r in f.OspfRanges)sb.Append($"\n area {r.Area} range {r.Network} {r.Mask}");if(f.OspfDefaultOriginate)sb.Append("\n default-information originate"+(f.OspfDefaultAlways?" always":""));}
        if(eigrp>0&&(f.EigrpVariance!=1||f.EigrpMaximumPaths!=4||f.EigrpStub||f.EigrpMinimumTrafficShare)){sb.Append($"\nrouter eigrp {eigrp}");if(f.EigrpVariance!=1)sb.Append($"\n variance {f.EigrpVariance}");if(f.EigrpMaximumPaths!=4)sb.Append($"\n maximum-paths {f.EigrpMaximumPaths}");if(f.EigrpMinimumTrafficShare)sb.Append("\n traffic-share min across-interfaces");if(f.EigrpStub)sb.Append("\n eigrp stub connected summary");}
        if(bgp>0&&(f.BgpNeighbors.Count>0||f.BgpLocalPreference!=100||f.BgpMaximumPaths!=1)){sb.Append($"\nrouter bgp {bgp}");if(f.BgpMaximumPaths!=1)sb.Append($"\n maximum-paths {f.BgpMaximumPaths}");if(f.BgpLocalPreference!=100)sb.Append($"\n bgp default local-preference {f.BgpLocalPreference}");foreach(var p in f.BgpNeighbors){
            if(p.Value.Bfd)sb.Append($"\n neighbor {p.Key} fall-over bfd");
            if(p.Value.PrefixListIn!="")sb.Append($"\n neighbor {p.Key} prefix-list {p.Value.PrefixListIn} in");
            if(p.Value.PrefixListOut!="")sb.Append($"\n neighbor {p.Key} prefix-list {p.Value.PrefixListOut} out");
            if(p.Value.RouteMapIn!="")sb.Append($"\n neighbor {p.Key} route-map {p.Value.RouteMapIn} in");
            if(p.Value.RouteMapOut!="")sb.Append($"\n neighbor {p.Key} route-map {p.Value.RouteMapOut} out");if(p.Value.UpdateSource!="")sb.Append($"\n neighbor {p.Key} update-source {p.Value.UpdateSource}");if(p.Value.NextHopSelf)sb.Append($"\n neighbor {p.Key} next-hop-self");if(p.Value.Multihop!=1)sb.Append($"\n neighbor {p.Key} ebgp-multihop {p.Value.Multihop}");if(p.Value.Weight!=0)sb.Append($"\n neighbor {p.Key} weight {p.Value.Weight}");}}
        AppendOspfExtensions(sb,f,ospf);
        TopologyBgpPolicy.Append(sb,f,bgp);
        TopologyBgpAggregation.Append(sb,f,bgp);
        TopologyBgpReflector.Append(sb,f,bgp);
        TopologyIgpRedistribution.Append(sb,f,ospf,eigrp);
        TopologyEigrpControls.Append(sb,f.EigrpControls,eigrp);
        TopologyIpSla.Append(sb,f.IpSla);
        AppendBgpTimers(sb,f,bgp);
        TopologyRoutingAuthentication.Append(sb,f.Authentication,ospf);
        foreach(var port in f.OspfNetworkTypes.Keys.Concat(f.OspfPriorities.Keys).Concat(f.EigrpSummaries.Select(x=>x.Port)).Distinct())
        {sb.Append("\ninterface "+port);if(f.OspfNetworkTypes.TryGetValue(port,out var kind))sb.Append("\n ip ospf network "+kind);if(f.OspfPriorities.TryGetValue(port,out int priority))sb.Append("\n ip ospf priority "+priority);foreach(var r in f.EigrpSummaries.Where(x=>x.Port==port))sb.Append($"\n ip summary-address eigrp {r.As} {r.Network} {r.Mask}");}
    }
}


public sealed record TopologyIpv6StaticRoute(string Prefix, string NextHop, string ExitInterface = "", int Distance = 1, string Vrf = "")
{
    internal string CommandTarget =>
        (ExitInterface.Length == 0 ? NextHop : $"{ExitInterface} {NextHop}") +
        (Distance == 1 ? "" : $" {Distance}");
}

internal static class TopologyIpv6StaticForwarding
{
    internal sealed record Interface(TopologyDevice Device, string Port, IPAddress Address, int Length, string Gateway);
    private sealed record Hop(string SourcePort, List<TopologyVlans.Edge> Request, List<TopologyVlans.Edge> Reply,
        IPAddress Source, IPAddress NextHop, TopologyDevice? TunnelSource = null, TopologyGre.Peer? Tunnel = null,
        TopologyIpsec.PayloadPeer? Ipsec = null);
    private sealed record Route(Interface? Egress, IPAddress NextHop, int Length, int Preference, IPAddress Network);

    internal static bool Unicast(string text, out IPAddress address) =>
        TopologyIsisRouting.ParseIpv6Address(text + "/128", out address, out _);

    internal static bool StaticNextHop(string text, out IPAddress address) =>
        Unicast(text, out address) || (IPAddress.TryParse(text, out address!) && address.IsIPv6LinkLocal && address.ScopeId == 0);

    internal static bool Prefix(string text, out string prefix)
    {
        prefix = "";
        var parts = text.Split('/');
        if (parts.Length != 2 || !int.TryParse(parts[1], out int length) || length is < 0 or > 128 ||
            !IPAddress.TryParse(parts[0], out var address) ||
            !(address.Equals(IPAddress.IPv6Any) || Unicast(parts[0], out _))) return false;
        prefix = $"{IsisLeafCodec.Ipv6Network(address.GetAddressBytes(), length)}/{length}";
        return true;
    }

    internal static bool OnLink(IPAddress address, IPAddress network, int length) =>
        IsisLeafCodec.Ipv6Network(address.GetAddressBytes(), length)
            .Equals(IsisLeafCodec.Ipv6Network(network.GetAddressBytes(), length));

    private static bool Operational(NetworkTopologyData topology, TopologyDevice device, string port) =>
        device.PoweredOn && TopologyLinkRuntime.AdministrativeUp(device, port) &&
        (port.StartsWith("Loopback", StringComparison.OrdinalIgnoreCase) ||
         TopologyLinkRuntime.IsOperational(topology, device, port));

    internal sealed record SlaacState(IPAddress? LinkLocal, IPAddress? Address, IPAddress? Gateway,
        string DnsServer = "", string Domain = "", bool Managed = false, string DhcpError = "");

    private sealed record DhcpBinding(IPAddress Address, DateTimeOffset Expires, bool Announced);
    private static readonly ConditionalWeakTable<NetworkTopologyData,
        Dictionary<(string Router, string RouterPort, string Client, string ClientPort), DhcpBinding>> DhcpBindings = new();

    private static ulong HostNumber(IPAddress address) =>
        BinaryPrimitives.ReadUInt64BigEndian(address.GetAddressBytes().AsSpan(8));

    internal static bool ValidDhcpRange(string interfaceAddress, string start, string end,
        out IPAddress first, out IPAddress last)
    {
        last = IPAddress.IPv6None;
        return Unicast(start, out first) && Unicast(end, out last) &&
            TopologyIsisRouting.ParseIpv6Address(interfaceAddress, out var routerIp, out int prefix) &&
            prefix == 64 && !routerIp.IsIPv6LinkLocal &&
            OnLink(first, routerIp, 64) && OnLink(last, routerIp, 64) &&
            HostNumber(first) > 0 && HostNumber(first) <= HostNumber(last) &&
            HostNumber(last) - HostNumber(first) < 4096;
    }

    private static IPAddress? Lease(NetworkTopologyData topology, TopologyDevice host, string port,
        TopologyDevice router, string routerPort, TopologyCliInterface config, bool observe, bool allocateLease, out bool announce, out string error)
    {
        announce = false;
        error = "";
        if (!ValidDhcpRange(config.Ipv6Address, config.Ipv6DhcpRangeStart, config.Ipv6DhcpRangeEnd,
            out var first, out var last))
        {
            error = "DHCPv6: No valid address pool is configured.";
            return null;
        }
        if (!allocateLease && !DhcpBindings.TryGetValue(topology, out _)) return null;
        var bindings = DhcpBindings.GetOrCreateValue(topology);
        var key = (router.Id, routerPort, host.Id, port);
        var now = DateTimeOffset.UtcNow;
        lock (bindings)
        {
            var devices = topology.Devices.ToDictionary(device => device.Id);
            foreach (var (bindingKey, binding) in bindings.ToArray())
            {
                var serverNic = devices.GetValueOrDefault(bindingKey.Router)?.Cli.Running.GetValueOrDefault(bindingKey.RouterPort);
                var clientNic = devices.GetValueOrDefault(bindingKey.Client)?.Cli.Running.GetValueOrDefault(bindingKey.ClientPort);
                if (binding.Expires <= now || clientNic?.Ipv6Autoconfig != true || serverNic?.Ipv6ManagedConfig != true ||
                    !ValidDhcpRange(serverNic.Ipv6Address, serverNic.Ipv6DhcpRangeStart, serverNic.Ipv6DhcpRangeEnd,
                        out var poolFirst, out var poolLast) ||
                    !OnLink(binding.Address, poolFirst, 64) || HostNumber(binding.Address) < HostNumber(poolFirst) ||
                    HostNumber(binding.Address) > HostNumber(poolLast))
                    bindings.Remove(bindingKey);
            }

            var reserved = new HashSet<IPAddress>();
            foreach (var device in topology.Devices)
            foreach (var nic in device.Cli.Running.Values)
                if (TopologyIsisRouting.ParseIpv6Address(nic.Ipv6Address, out var address, out _) &&
                    OnLink(address, first, 64))
                    reserved.Add(address);

            if (bindings.TryGetValue(key, out var current) && !reserved.Contains(current.Address))
            {
                announce = observe && !current.Announced;
                if (announce) bindings[key] = current with { Announced = true };
                return current.Address;
            }
            if (!allocateLease) return null;

            bindings.Remove(key);
            reserved.UnionWith(bindings.Values.Select(binding => binding.Address));

            var bytes = first.GetAddressBytes();
            ulong start = HostNumber(first);
            for (ulong offset = 0; offset <= HostNumber(last) - start; offset++)
            {
                BinaryPrimitives.WriteUInt64BigEndian(bytes.AsSpan(8), start + offset);
                var candidate = new IPAddress(bytes);
                if (reserved.Contains(candidate)) continue;
                bindings[key] = new(candidate, now.AddHours(1), observe);
                announce = observe;
                return candidate;
            }
            error = DhcpPoolExhausted;
            return null;
        }
    }

    private const string DhcpPoolExhausted = "DHCPv6: No addresses available (NoAddrsAvail).";

    private static IPAddress FormAddress(IPAddress prefix, TopologyDevice device, string port)
    {
        var bytes = prefix.GetAddressBytes();
        var mac = Convert.FromHexString(device.MacAddressFor(port).Replace(":", ""));
        bytes[8] = (byte)(mac[0] ^ 2);
        bytes[9] = mac[1];
        bytes[10] = mac[2];
        bytes[11] = 0xff;
        bytes[12] = 0xfe;
        Array.Copy(mac, 3, bytes, 13, 3);
        return new IPAddress(bytes);
    }

    internal static IPAddress LinkLocal(TopologyDevice device, string port) =>
        IPAddress.TryParse(device.Cli.Running.GetValueOrDefault(port)?.Ipv6LinkLocalAddress, out var address) &&
        address.IsIPv6LinkLocal ? address : FormAddress(IPAddress.Parse("fe80::"), device, port);

    internal static string IpMapAddress(NetworkTopologyData topology, TopologyDevice device, string port)
    {
        var config = device.Cli.Running.GetValueOrDefault(port);
        if (config?.Ipv6Autoconfig != true || !TopologyEndDevice.Supported(device))
            return config?.Ipv6Address ?? "";
        var learned = Discover(topology, device, port, allocateLease: false);
        return learned.Address is { } address ? $"{address}/64" : "";
    }

    internal static SlaacState Discover(NetworkTopologyData topology, TopologyDevice host, string port,
        bool observe = false, bool allocateLease = true)
    {
        if (!host.PoweredOn || !TopologyLinkRuntime.AdministrativeUp(host, port))
            return new(null, null, null);
        var local = LinkLocal(host, port);
        foreach (var router in topology.Devices.Where(device => device.Kind == "Router" && device.Cli.Ipv6UnicastRouting))
        foreach (var (routerPort, config) in router.Cli.Running)
        {
            if (config.Vrf.Length != 0 || routerPort.StartsWith("Loopback", StringComparison.OrdinalIgnoreCase) ||
                !Operational(topology, router, routerPort) ||
                !TopologyIsisRouting.ParseIpv6Address(config.Ipv6Address, out var routerAddress, out int length) || length != 64)
                continue;

            var outbound = TopologyVlans.Path(topology, host, port, router, routerPort);
            if (outbound == null) continue;
            if (observe)
                TopologyVlans.Observe(topology, outbound, "ICMPv6", local.ToString(), "ff02::2", "Router Solicitation");
            if (config.Ipv6SuppressRa) continue;

            var inbound = TopologyVlans.Path(topology, router, routerPort, host, port);
            if (inbound == null) continue;
            var prefix = IsisLeafCodec.Ipv6Network(routerAddress.GetAddressBytes(), 64);
            var gateway = LinkLocal(router, routerPort);
            bool announce = false;
            string dhcpError = "";
            var address = config.Ipv6ManagedConfig
                ? Lease(topology, host, port, router, routerPort, config, observe, allocateLease, out announce, out dhcpError)
                : FormAddress(prefix, host, port);
            bool hasOptions = config.Ipv6ManagedConfig ? address != null : config.Ipv6OtherConfig;
            string dnsServer = hasOptions ? config.Ipv6DhcpDnsServer : "";
            string domain = hasOptions ? config.Ipv6DhcpDomain : "";
            if (observe)
            {
                TopologyIpv6Neighbors.Learn(router, routerPort, local, host, port);
                TopologyIpv6Neighbors.Learn(host, port, gateway, router, routerPort);
                TopologyVlans.Observe(topology, inbound, "ICMPv6", gateway.ToString(), local.ToString(),
                    $"Router Advertisement for {prefix}/64" + (config.Ipv6ManagedConfig ? " (M flag, A flag clear)" :
                        config.Ipv6OtherConfig ? " (O flag)" : ""));
                if (config.Ipv6ManagedConfig)
                {
                    if (announce || address == null)
                    {
                        string client = local.ToString(), server = gateway.ToString();
                        TopologyVlans.Observe(topology, outbound, "DHCPv6", client, "ff02::1:2", "Solicit (IA_NA)");
                        if (address != null)
                        {
                            TopologyVlans.Observe(topology, inbound, "DHCPv6", server, client, $"Advertise (IA_NA {address})");
                            TopologyVlans.Observe(topology, outbound, "DHCPv6", client, "ff02::1:2", "Request (IA_NA)");
                            TopologyVlans.Observe(topology, inbound, "DHCPv6", server, client, $"Reply (IA_NA {address})");
                        }
                        else if (dhcpError == DhcpPoolExhausted)
                            TopologyVlans.Observe(topology, inbound, "DHCPv6", server, client, "Advertise (NoAddrsAvail)");
                    }
                }
                else if (config.Ipv6OtherConfig)
                {
                    TopologyVlans.Observe(topology, outbound, "DHCPv6", local.ToString(), "ff02::1:2", "Information-request");
                    if (dnsServer.Length != 0 || domain.Length != 0)
                        TopologyVlans.Observe(topology, inbound, "DHCPv6", gateway.ToString(), local.ToString(), "Reply");
                }
            }
            return new(local, address, gateway, dnsServer, domain, config.Ipv6ManagedConfig, dhcpError);
        }
        return new(local, null, null);
    }

    internal static IEnumerable<Interface> Interfaces(NetworkTopologyData topology, TopologyDevice device, string? vrf = "")
    {
        foreach (var (port, config) in device.Cli.Running)
        {
            if ((vrf != null && !config.Vrf.Equals(vrf, StringComparison.OrdinalIgnoreCase)) || !Operational(topology, device, port)) continue;
            if (config.Ipv6Autoconfig && TopologyEndDevice.Supported(device))
            {
                var learned = Discover(topology, device, port);
                if (learned.Address is { } address)
                    yield return new(device, port, address, 64, learned.Gateway!.ToString());
            }
            else if (TopologyIsisRouting.ParseIpv6Address(config.Ipv6Address, out var ip, out int length))
                yield return new(device, port, ip, length, config.Ipv6HostGateway);
            else if ((config.Ipv6LinkLocalEnabled || config.Ipv6LinkLocalAddress.Length > 0 || config.RipngProcess.Length > 0) && TopologyDevicePower.Ready(device) && TopologyOspfv3.ForwardsIpv6(device))
                yield return new(device, port, LinkLocal(device, port), 128, "");
        }
    }

    private static IEnumerable<Route> Routes(NetworkTopologyData topology, TopologyDevice device, Interface[] interfaces, IPAddress? destination, bool includeBgp = true, bool includeIsis = true, bool includeBgpImports = true, string vrf = "")
    {
        foreach (var nic in interfaces)
        {
            if (destination == null || OnLink(destination, nic.Address, nic.Length))
                yield return new(nic, destination ?? nic.Address, nic.Length, 0, nic.Address);

            if (TopologyEndDevice.Supported(device) && IPAddress.TryParse(nic.Gateway, out var gateway) &&
                (gateway.IsIPv6LinkLocal || Unicast(nic.Gateway, out _) && OnLink(gateway, nic.Address, nic.Length)))
                yield return new(nic, gateway, 0, 1, IPAddress.IPv6Any);

        }
        foreach (var route in device.Cli.RoutingFeatures.Ipv6StaticRoutes)
        {
            if (!route.Vrf.Equals(vrf, StringComparison.OrdinalIgnoreCase) || !IPNetwork.TryParse(route.Prefix, out var prefix)) continue;
            if (destination != null && !prefix.Contains(destination)) continue;
            if (ResolveStatic(topology, route, interfaces, destination ?? prefix.BaseAddress) is { } resolved)
                yield return new(resolved.Port, resolved.NextHop, prefix.PrefixLength, route.Distance, prefix.BaseAddress);
        }
        if (includeIsis)
        foreach (var route in TopologyIsisRouting.Ipv6ForwardingRoutes(topology, device, vrf))
            if ((destination == null || OnLink(destination, route.Prefix.Network, route.Prefix.Length)) &&
                interfaces.FirstOrDefault(nic => nic.Port == route.Port) is { } isisPort)
                yield return new(isisPort, route.NextHop, route.Prefix.Length, 115, route.Prefix.Network);
        if (vrf.Length > 0) yield break;
        foreach (var route in TopologyEigrpIpv6.Learn(topology, device, includeBgpImports))
        {
            if (destination != null && !OnLink(destination, route.Network, route.Length)) continue;
            if (route.Port == "Null0") yield return new(null, IPAddress.IPv6Any, route.Length, 5, route.Network);
            else if (interfaces.FirstOrDefault(nic => nic.Port == route.Port) is { } egress)
                yield return new(egress, route.NextHop, route.Length, route.AdministrativeDistance, route.Network);
        }
        if (includeBgp)
            foreach (var route in TopologyBgpIpv6.Routes(topology, device))
            {
                if (IPNetwork.TryParse(route.Path.Prefix, out var prefix) && (destination == null || prefix.Contains(destination)))
                    yield return new(route.Egress, route.Gateway, prefix.PrefixLength, route.Path.Distance, prefix.BaseAddress);
            }
        foreach (var route in TopologyRipng.Routes(topology, device, includeBgpImports))
            if ((destination == null || OnLink(destination, route.Network, route.Length)) &&
                interfaces.FirstOrDefault(nic => nic.Port == route.Port) is { } ripPort)
                yield return new(ripPort, route.NextHop, route.Length, TopologyRipng.Distance, route.Network);
        foreach (var route in TopologyOspfv3.Learn(topology, device, includeBgpImports))
            if ((destination == null || OnLink(destination, route.Network, route.Length)) &&
                interfaces.FirstOrDefault(nic => nic.Port == route.Port) is { } egress)
                yield return new(egress, route.NextHop, route.Length, 110, route.Network);
    }

    internal static string ShowCef(NetworkTopologyData topology, TopologyDevice device, string selector, string? interfaceFilter = null, string vrf = "")
    {
        if (TopologyIsisRouting.PacketEnabled(topology)) TopologyIsisRouting.PacketTick(topology);
        IPAddress? destination = null;
        int limit = 128;
        bool summary = selector == "summary";
        if (!summary && selector.Length > 0)
        {
            var parts = selector.Split('/');
            if (!IPAddress.TryParse(parts[0], out destination) || destination.AddressFamily != System.Net.Sockets.AddressFamily.InterNetworkV6 ||
                parts.Length > 2 || (parts.Length == 2 && (!int.TryParse(parts[1], out limit) || limit is < 0 or > 128)))
                return "% Expected an IPv6 address or prefix.";
        }
        var ports = Interfaces(topology, device, vrf).ToArray();
        var local = ports.Where(p => destination == null || destination.Equals(p.Address))
            .Select(p => new Route(p, p.Address, 128, -1, p.Address));
        var candidates = Routes(topology, device, ports, destination, vrf: vrf).Concat(local).Where(r => r.Length <= limit).ToArray();
        if (destination != null && candidates.Length > 0)
        {
            int longest = candidates.Max(r => r.Length);
            candidates = candidates.Where(r => r.Length == longest).ToArray();
        }
        var groups = candidates.GroupBy(r => $"{IsisLeafCodec.Ipv6Network(r.Network.GetAddressBytes(), r.Length)}/{r.Length}")
            .OrderBy(g => g.Key).ToArray();
        if (summary) return $"IPv6 forwarding table: {groups.Length} prefixes";
        var rows = new List<string>();
        foreach (var group in groups)
        {
            int best = group.Min(r => r.Preference);
            foreach (var r in group.Where(r => r.Preference == best).Distinct())
            {
                if (interfaceFilter != null && r.Egress?.Port != interfaceFilter) continue;
                string action = r.Preference == -1 ? "receive" : r.Preference == 0 ? "attached" :
                    r.Egress == null ? "discard" : "via " + r.NextHop;
                rows.Add($"{group.Key}  {action}, {r.Egress?.Port ?? "Null0"}");
            }
        }
        return rows.Count == 0 ? "No matching IPv6 forwarding entry." : string.Join("\n", rows);
    }

    internal static (Interface Egress, IPAddress Gateway)? ResolveBgpHop(NetworkTopologyData topology,
        TopologyDevice device, IPAddress nextHop, bool includeBgp = false, bool includeIsis = true, bool includeBgpImports = true)
    {
        var ports = Interfaces(topology, device).ToArray();
        var best = Routes(topology, device, ports, nextHop, includeBgp, includeIsis: includeIsis, includeBgpImports: includeBgpImports)
            .OrderByDescending(r => r.Length).ThenBy(r => r.Preference).FirstOrDefault();
        return best?.Egress is { } port ? (port, best.NextHop) : null;
    }

    private static bool AutomaticRoute(TopologyDevice device, TopologyIpv6StaticRoute route, Interface nic) =>
        !nic.Address.IsIPv6LinkLocal && route.NextHop.Equals(nic.Port, StringComparison.OrdinalIgnoreCase) &&
        device.Cli.Running.GetValueOrDefault(nic.Port)?.NativeTunnel == NativeTunnelMode.SixToFour;

    private static IPAddress? SerialRoutePeer(NetworkTopologyData topology, Interface local, TopologyIpv6StaticRoute route)
    {
        if (!TopologyConnectionRules.IsSerial(local.Port) || !local.Port.Equals(route.NextHop, StringComparison.OrdinalIgnoreCase))
            return null;
        foreach (var link in topology.Links)
        {
            bool from = link.FromId == local.Device.Id && link.FromInterface.Equals(local.Port, StringComparison.OrdinalIgnoreCase);
            if (!from && (link.ToId != local.Device.Id || !link.ToInterface.Equals(local.Port, StringComparison.OrdinalIgnoreCase)))
                continue;
            var peer = topology.Devices.FirstOrDefault(device => device.Id == (from ? link.ToId : link.FromId));
            string port = from ? link.ToInterface : link.FromInterface;
            if (peer != null && TopologyOspfv3.ForwardsIpv6(peer) && Interfaces(topology, peer).Any(nic => nic.Port == port))
                return LinkLocal(peer, port);
        }
        return null;
    }

    internal static (Interface Port, IPAddress NextHop)? ResolveStatic(NetworkTopologyData topology,
        TopologyIpv6StaticRoute route, Interface[] interfaces, IPAddress destination)
    {
        bool hasNextHop = StaticNextHop(route.NextHop, out var nextHop);
        foreach (var nic in interfaces)
        {
            if (route.ExitInterface.Length > 0 && !nic.Port.Equals(route.ExitInterface, StringComparison.OrdinalIgnoreCase))
                continue;
            if (hasNextHop)
            {
                if (!nextHop.Equals(nic.Address) && (nextHop.IsIPv6LinkLocal
                    ? route.ExitInterface.Length > 0 && !nextHop.Equals(LinkLocal(nic.Device, nic.Port))
                    : OnLink(nextHop, nic.Address, nic.Length)))
                    return (nic, nextHop);
            }
            else if (route.NextHop.Equals(nic.Port, StringComparison.OrdinalIgnoreCase))
            {
                if (SerialRoutePeer(topology, nic, route) is { } peer) return (nic, peer);
                if (AutomaticRoute(nic.Device, route, nic) || nic.Port.Contains("Ethernet", StringComparison.OrdinalIgnoreCase))
                    return (nic, destination);
            }
        }
        return null;
    }

    internal static IEnumerable<(TopologyIpv6StaticRoute Route, string Port)> ActiveStaticRoutes(
        NetworkTopologyData topology, TopologyDevice device, string vrf = "")
    {
        var interfaces = Interfaces(topology, device, vrf).ToArray();
        var resolved = device.Cli.RoutingFeatures.Ipv6StaticRoutes
            .Where(route => route.Vrf.Equals(vrf, StringComparison.OrdinalIgnoreCase))
            .Select(route => (Route: route, Hop: IPNetwork.TryParse(route.Prefix, out var prefix)
                ? ResolveStatic(topology, route, interfaces, prefix.BaseAddress) : null))
            .Where(entry => entry.Hop.HasValue);
        foreach (var group in resolved.GroupBy(entry => entry.Route.Prefix))
        {
            int distance = group.Min(entry => entry.Route.Distance);
            foreach (var entry in group.Where(entry => entry.Route.Distance == distance))
                yield return (entry.Route, entry.Hop!.Value.Port.Port);
        }
    }

    internal static IEnumerable<IsisIpv6Prefix> NativeStaticPrefixes(NetworkTopologyData topology, TopologyDevice device) =>
        ActiveStaticRoutes(topology, device).Select(entry => IPNetwork.Parse(entry.Route.Prefix))
            .Where(prefix => !prefix.BaseAddress.IsIPv6LinkLocal && !prefix.BaseAddress.IsIPv6Multicast)
            .Distinct().Select(prefix => new IsisIpv6Prefix(prefix.BaseAddress, prefix.PrefixLength, 0));

    internal static IEnumerable<string> ShowRoutes(NetworkTopologyData topology, TopologyDevice device, string vrf = "") =>
        ActiveStaticRoutes(topology, device, vrf).Select(entry =>
            $"S  {entry.Route.Prefix} [{entry.Route.Distance}/0] via {entry.Route.NextHop}" +
            (entry.Route.NextHop == entry.Port ? "" : $", {entry.Port}"));

    private static (Interface Peer, Hop Hop)? Resolve(NetworkTopologyData topology, Interface egress, IPAddress nextHop,
        IEnumerable<Interface> interfaces)
    {
        if (TopologyGre.IsTunnel(egress.Port))
        {
            bool Accepts(TopologyCliInterface config) => nextHop.IsIPv6LinkLocal ||
                TopologyIsisRouting.ParseIpv6Address(config.Ipv6Address, out var address, out _) && address.Equals(nextHop);
            if (TopologyIpsec.Protected(egress.Device.Cli.Running.GetValueOrDefault(egress.Port)))
            {
                if (TopologyIpsec.Resolve(topology, egress.Device, egress.Port, ipv6: true, Accepts) is not { } protectedPeer)
                    return null;
                var protectedRemote = interfaces.FirstOrDefault(nic => nic.Device == protectedPeer.Device &&
                    nic.Port == protectedPeer.Port && (nextHop.IsIPv6LinkLocal
                        ? LinkLocal(nic.Device, nic.Port).Equals(nextHop) : nic.Address.Equals(nextHop)));
                return protectedRemote == null ? null : (protectedRemote,
                    new(egress.Port, new(), new(), egress.Address, nextHop, egress.Device, Ipsec: protectedPeer));
            }
            bool automatic = egress.Device.Cli.Running.GetValueOrDefault(egress.Port)?.NativeTunnel == NativeTunnelMode.SixToFour;
            var outerDestination = automatic ? TopologyGre.SixToFourDestination(nextHop) : null;
            if (TopologyGre.Resolve(topology, egress.Device, egress.Port, (_, config) => automatic || Accepts(config),
                ipv6: true, automaticDestination: outerDestination) is not { } tunnel) return null;
            var remote = interfaces.FirstOrDefault(nic => nic.Device == tunnel.Device && nic.Port == tunnel.Port &&
                (automatic ? !nic.Address.IsIPv6LinkLocal : nextHop.IsIPv6LinkLocal
                    ? LinkLocal(nic.Device, nic.Port).Equals(nextHop) : nic.Address.Equals(nextHop)));
            return remote == null ? null : (remote, new(egress.Port, new(), new(), egress.Address, nextHop, egress.Device, tunnel));
        }
        foreach (var peer in interfaces.Where(nic => nic.Device != egress.Device &&
            (nextHop.IsIPv6LinkLocal
                ? TopologyOspfv3.ForwardsIpv6(nic.Device) &&
                    LinkLocal(nic.Device, nic.Port).Equals(nextHop)
                : nic.Address.Equals(nextHop))))
        {
            var request = TopologyVlans.Path(topology, egress.Device, egress.Port, peer.Device, peer.Port);
            if (request == null) continue;
            var reply = TopologyVlans.Path(topology, peer.Device, peer.Port, egress.Device, egress.Port);
            if (reply != null) return (peer, new(egress.Port, request, reply, egress.Address, nextHop));
        }
        return null;
    }

    private static (Interface Peer, Hop Hop)? ResolvePolicy(NetworkTopologyData topology, TopologyDevice device,
        string ingress, string vrf, Interface[] local, Interface[] interfaces, string protocol, IPAddress source,
        IPAddress destination, int? sourcePort, int? destinationPort, int? icmpType)
    {
        string? policy = device.Cli.Running.GetValueOrDefault(ingress)?.Ipv6PolicyRouteMap;
        if (string.IsNullOrEmpty(policy)) return null;
        var clause = device.Cli.RouteMaps.Where(map => map.Name.Equals(policy, StringComparison.OrdinalIgnoreCase) &&
            map.MatchPrefixList.Length == 0 && map.MatchIpv6PrefixList.Length == 0 && map.MatchPacketAcl.Length == 0)
            .OrderBy(map => map.Sequence).FirstOrDefault(map =>
                map.MatchIpv6PacketAcl.Length == 0 || TopologyIpv6AccessLists.MatchesPolicy(device, map.MatchIpv6PacketAcl,
                    protocol, source, destination, sourcePort, destinationPort, icmpType));
        if (clause?.Permit != true || !StaticNextHop(clause.PolicyIpv6NextHop, out var address)) return null;
        foreach (var port in local.Where(port => !port.Address.IsIPv6LinkLocal && port.Length > 0 &&
            !port.Address.Equals(address) && OnLink(address, port.Address, port.Length)))
            if (Resolve(topology, port, address, interfaces) is { } next &&
                PortVrf(next.Peer).Equals(vrf, StringComparison.OrdinalIgnoreCase))
                return next;
        return null;
    }

    private static (TopologyDevice Receiver, IPAddress Source, List<Hop> Hops, bool Expired, string Vrf, bool Translate)? Walk(
        NetworkTopologyData topology, Interface[] interfaces, TopologyDevice origin, IPAddress destination,
        int hopLimit = int.MaxValue, Action<Hop, IPAddress>? onHop = null, bool countTraffic = true,
        Interface? sourceInterface = null, string vrf = "", string protocol = "icmp",
        int? sourcePort = null, int? destinationPort = null, int? icmpType = 128,
        bool allowNat64 = false, IPAddress? translatedSource = null)
    {
        var visited = new HashSet<(TopologyDevice, string)>();
        var hops = new List<Hop>();
        IPAddress? source = translatedSource ?? sourceInterface?.Address;
        var current = origin;
        string ingress = "";
        while (hopLimit != int.MaxValue || visited.Add((current, vrf)))
        {
            var local = interfaces.Where(nic => nic.Device == current && PortVrf(nic).Equals(vrf, StringComparison.OrdinalIgnoreCase)).ToArray();
            if (local.Any(nic => nic.Address.Equals(destination))) return (current, source ?? destination, hops, false, vrf, false);
            if (current != origin && !TopologyOspfv3.ForwardsIpv6(current)) return null;
            if (hops.Count == hopLimit && source is { } probeSource) return (current, probeSource, hops, true, vrf, false);

            if (allowNat64 && source != null && vrf.Length == 0 && TopologyNat64.Embedded(destination) &&
                current.Cli.RoutingFeatures.Nat64.Enabled && current.Cli.Running.GetValueOrDefault(ingress)?.Nat64Enabled == true)
                return (current, source, hops, false, vrf, true);

            var routes = Routes(topology, current, local, destination, vrf: vrf).OrderByDescending(route => route.Length)
                .ThenBy(route => route.Preference).ToArray();
            var best = routes.FirstOrDefault();
            var resolved = source == null ? null : ResolvePolicy(topology, current, ingress, vrf, local, interfaces,
                protocol, source, destination, sourcePort, destinationPort, icmpType);
            if (resolved == null && best?.Egress != null)
                resolved = routes.Where(route => route.Length == best.Length && route.Preference == best.Preference && route.Egress != null)
                    .Select(route => Resolve(topology, route.Egress!, route.NextHop, interfaces))
                    .FirstOrDefault(candidate => candidate.HasValue);
            if (resolved is not { } next) return null;
            source ??= next.Hop.Source.IsIPv6LinkLocal && !destination.IsIPv6LinkLocal
                ? local.FirstOrDefault(nic => !nic.Address.IsIPv6LinkLocal)?.Address
                : next.Hop.Source;
            if (source == null) return null;
            if (next.Hop.Request.Count > 0 && TopologySwitchAcl.Active(topology) &&
                (!TopologySwitchAcl.NeighborDiscovery(topology, next.Hop.Request, next.Hop.Reply, current,
                     next.Hop.SourcePort, next.Hop.Source, next.Peer.Device, next.Peer.Port, next.Hop.NextHop, countTraffic) ||
                 !TopologySwitchAcl.Forward(topology, next.Hop.Request, current, next.Hop.SourcePort, next.Peer.Device,
                     next.Peer.Port, 0x86dd, countTraffic, ipv6: new(protocol, source, destination, sourcePort, destinationPort, icmpType))))
                return null;
            if (countTraffic && ((!TopologySwitchAcl.ReplacesSviAcl(next.Hop.Request, next.Peer.Device, next.Peer.Port, ipv6: true) &&
                !TopologyIpv6AccessLists.Permit(next.Peer.Device, next.Peer.Port, true, protocol, source, destination, sourcePort, destinationPort, icmpType)) ||
                (current != origin || translatedSource != null) && !TopologyIpv6AccessLists.Permit(current, next.Hop.SourcePort, false, protocol, source, destination, sourcePort, destinationPort, icmpType)))
                return null;
            if (countTraffic)
            {
                if (next.Hop.Ipsec is { } ipsec)
                {
                    if (!TopologyIpsec.Transfer(topology, current, next.Hop.SourcePort, ipsec, true, false, ipv6: true))
                        return null;
                    if (TopologyIpsec.ProtectedGre(current.Cli.Running.GetValueOrDefault(next.Hop.SourcePort)))
                        TopologyGre.Record(topology, current, next.Hop.SourcePort, ipsec.Device, ipsec.Port, ipv6: true);
                }
                else if (next.Hop.Tunnel is { } tunnel)
                    TopologyGre.Record(topology, current, next.Hop.SourcePort, tunnel, ipv6: true);
                else
                {
                    TopologyIpv6Neighbors.Learn(current, next.Hop.SourcePort, next.Hop.NextHop, next.Peer.Device, next.Peer.Port);
                    TopologyIpv6Neighbors.Learn(next.Peer.Device, next.Peer.Port, next.Hop.Source, current, next.Hop.SourcePort);
                }
                TopologyIpv6Traffic.Transmit(current, next.Hop.SourcePort, current != origin, best?.Length ?? 128);
                TopologyIpv6Traffic.Receive(next.Peer.Device, next.Peer.Port);
            }
            hops.Add(next.Hop);
            onHop?.Invoke(next.Hop, source);
            ingress = next.Peer.Port;
            current = next.Peer.Device;
            vrf = PortVrf(next.Peer);
        }
        return null;
    }

    private static string PortVrf(Interface port) =>
        port.Device.Cli.Running.GetValueOrDefault(port.Port)?.Vrf ?? "";

    internal static bool ForwardTunnelOuter(NetworkTopologyData topology, TopologyDevice source,
        IPAddress from, IPAddress to, string protocol, string? description, out TopologyDevice? endpoint)
    {
        endpoint = null;
        var ports = topology.Devices.SelectMany(device => Interfaces(topology, device)).ToArray();
        if (Walk(topology, ports, source, to, countTraffic: false) is not { } path) return false;
        endpoint = path.Receiver;
        if (description != null)
            foreach (var hop in path.Hops)
                TopologyVlans.Observe(topology, hop.Request, protocol, from.ToString(), to.ToString(), description);
        return true;
    }

    private static (int Links, TopologyDevice Server)? Translate64(NetworkTopologyData topology, Interface[] interfaces,
        TopologyDevice client, TopologyDevice translator, IPAddress source, IPAddress destination, string protocol,
        int sourcePort, int destinationPort, Func<TopologyDevice, bool>? accepts)
    {
        var bytes = destination.GetAddressBytes();
        uint target = System.Buffers.Binary.BinaryPrimitives.ReadUInt32BigEndian(bytes.AsSpan(12));
        var binding = TopologyNat64.Allocate(translator, source, destination, protocol, sourcePort, destinationPort);
        if (binding == null || !TopologyStaticRouting.Nat64Exchange(topology, translator, binding, target, destinationPort,
            accepts, out var server) || server == null) return null;
        var reverse = Walk(topology, interfaces, translator, source, protocol: protocol, sourcePort: destinationPort,
            destinationPort: sourcePort, icmpType: protocol == "icmp" ? 129 : null, translatedSource: destination);
        if (reverse is not { } path || path.Receiver != client || path.Vrf.Length != 0) return null;
        foreach (var hop in path.Hops)
            ObservePayload(topology, hop, protocol.ToUpperInvariant(), destination, source, "NAT64 translated reply");
        return (path.Hops.Sum(hop => hop.Request.Count), server);
    }

    internal static bool DnsFlow(NetworkTopologyData topology, TopologyDevice client, IPAddress destination,
        bool tcp, out TopologyDevice? server)
    {
        if (TopologyIsisRouting.PacketEnabled(topology)) TopologyIsisRouting.PacketTick(topology);
        server = null;
        var interfaces = topology.Devices.SelectMany(device => Interfaces(topology, device)).ToArray();
        if (Walk(topology, interfaces, client, destination, protocol: tcp ? "tcp" : "udp", sourcePort: 49152, destinationPort: 53, allowNat64: true) is not { } forward) return false;
        string transport = tcp ? "TCP" : "UDP";
        foreach (var hop in forward.Hops)
            ObservePayload(topology, hop, "DNS", forward.Source, destination, $"{transport}/53 query");
        if (forward.Translate)
        {
            server = Translate64(topology, interfaces, client, forward.Receiver, forward.Source, destination,
                tcp ? "tcp" : "udp", 49152, 53,
                device => TopologyDnsServer.Supported(device) && device.Cli.DnsServer.Enabled)?.Server;
            return server != null;
        }
        if (!TopologyDnsServer.Supported(forward.Receiver) || !forward.Receiver.Cli.DnsServer.Enabled ||
            Walk(topology, interfaces, forward.Receiver, forward.Source, protocol: tcp ? "tcp" : "udp", sourcePort: 53, destinationPort: 49152) is not { } reverse || reverse.Receiver != client)
            return false;
        foreach (var hop in reverse.Hops)
            ObservePayload(topology, hop, "DNS", destination, forward.Source, $"{transport}/53 reply");
        server = forward.Receiver;
        return true;
    }

    internal const int EchoPayloadBytes = 32;
    internal readonly record struct EchoReply(TimeSpan RoundTripTime, int HopLimit);

    internal static bool Ping(NetworkTopologyData topology, TopologyDevice source, IPAddress destination, string? captureLabel = null, string vrf = "") =>
        ProbeEcho(topology, source, destination, captureLabel, vrf: vrf).HasValue;

    internal static EchoReply? ProbeEcho(NetworkTopologyData topology, TopologyDevice source,
        IPAddress destination, string? captureLabel = null, int hopLimit = int.MaxValue,
        string sourceSelector = "", int payloadBytes = EchoPayloadBytes, string vrf = "")
    {
        if (TopologyIsisRouting.PacketEnabled(topology)) TopologyIsisRouting.PacketTick(topology);
        var interfaces = topology.Devices.SelectMany(device => Interfaces(topology, device, vrf.Length == 0 ? "" : null)).ToArray();
        Interface? selected = null;
        if (sourceSelector.Length > 0)
        {
            if (IPAddress.TryParse(sourceSelector, out var address))
                selected = interfaces.FirstOrDefault(nic => nic.Device == source && nic.Address.Equals(address));
            else
                selected = interfaces.FirstOrDefault(nic => nic.Device == source &&
                    nic.Address.IsIPv6LinkLocal == destination.IsIPv6LinkLocal &&
                    TopologyCliEngine.InterfaceNameMatches(nic.Port, sourceSelector));
            if (selected == null) return null;
        }
        if (IPAddress.IsLoopback(destination) && selected == null) return new(TimeSpan.Zero, 64);
        var request = Walk(topology, interfaces, source, destination, hopLimit, sourceInterface: selected, vrf: vrf, allowNat64: true);
        if (request is not { } forward) return null;
        string annotation = captureLabel == null ? "" : $" ({captureLabel})";
        if (payloadBytes != EchoPayloadBytes) annotation += $" ({payloadBytes} data bytes)";
        Observe(topology, forward.Hops, forward.Source, destination, "Echo Request" + annotation);
        if (forward.Expired) return null;
        if (forward.Translate)
        {
            var translated = Translate64(topology, interfaces, source, forward.Receiver, forward.Source, destination,
                "icmp", 1, 0, null);
            return translated is { } reply
                ? new EchoReply(TimeSpan.FromMicroseconds(250L * (reply.Links + forward.Hops.Sum(hop => hop.Request.Count))), 64)
                : null;
        }
        var response = Walk(topology, interfaces, forward.Receiver, forward.Source, vrf: forward.Vrf, icmpType: 129);
        if (response is not { } reverse || reverse.Receiver != source ||
            !reverse.Vrf.Equals(vrf, StringComparison.OrdinalIgnoreCase)) return null;

        int initialHopLimit = forward.Receiver.Kind == "Router" || TopologyOspfv3.Nexus(forward.Receiver) ? 255 : 64;
        int replyHopLimit = initialHopLimit - Math.Max(0, reverse.Hops.Count - 1);
        if (replyHopLimit <= 0) return null;

        Observe(topology, reverse.Hops, destination, forward.Source, "Echo Reply" + annotation);
        // Use nominal link delay for the simulation, including switched links
        // and both directions. Console pacing and host processing time are separate.
        const int microsecondsPerLink = 250;
        int linkCrossings = forward.Hops.Sum(hop => hop.Request.Count) + reverse.Hops.Sum(hop => hop.Request.Count);
        return new(TimeSpan.FromMicroseconds((long)linkCrossings * microsecondsPerLink), replyHopLimit);
    }

    internal static string Trace(NetworkTopologyData topology, TopologyDevice origin, string target, WindowsTrace? windows = null) =>
        TraceCore(topology, origin, target, windows, false, null, CancellationToken.None).GetAwaiter().GetResult();

    internal static Task<string> TraceAsync(NetworkTopologyData topology, TopologyDevice origin, string target,
        WindowsTrace windows, Action<string>? write, CancellationToken token) =>
        TraceCore(topology, origin, target, windows, true, write, token);

    private static async Task<string> TraceCore(NetworkTopologyData topology, TopologyDevice origin, string target,
        WindowsTrace? windows, bool paced, Action<string>? write, CancellationToken token)
    {
        if (!Unicast(target, out var destination)) return "Enter a unicast IPv6 destination.";
        if (windows != null && IPAddress.IsLoopback(destination))
            return windows.Header(destination.ToString()) +
                WindowsTrace.Row(1, new[] { "<1 ms", "<1 ms", "<1 ms" }, destination.ToString()) +
                "\n\nTrace complete.";

        TopologyIsisRouting.PacketTick(topology);
        var output = new List<string>();
        void Line(string line)
        {
            if (write == null) output.Add(line);
            else write(line);
        }
        Line(windows?.Header(destination.ToString()).TrimEnd('\n') ??
            $"Tracing the route to {destination} (simulated IPv6)");
        if (windows != null) Line("");
        bool reached = false;
        int maximumHops = windows?.MaximumHops ?? 16;
        for (int limit = 1; limit <= maximumHops && !reached; limit++)
        {
            string[] times = { "*", "*", "*" };
            string? responder = null;
            string? message = null;
            for (int i = 0; i < (windows == null ? 1 : times.Length); i++)
            {
                token.ThrowIfCancellationRequested();
                var probe = TraceProbe(topology, origin, destination, limit);
                bool answered = probe.HasValue && (windows == null || probe.Value.Milliseconds <= windows.Timeout);
                if (paced)
                {
                    int wait = answered ? Math.Max(1, (int)Math.Ceiling(probe!.Value.Milliseconds)) : windows!.Timeout;
                    await Task.Delay(wait, token);
                }
                if (!answered) continue;
                var reply = probe!.Value;
                times[i] = WindowsTrace.Timing(reply.Milliseconds);
                responder = reply.Address.ToString();
                message = reply.Expired ? "Time Exceeded" : "Echo Reply";
                reached |= !reply.Expired;
            }
            Line(windows != null ? WindowsTrace.Row(limit, times, responder) :
                responder == null ? $"{limit,2}  *" : $"{limit,2}  {responder}  {message}");
        }
        if (windows != null) Line("");
        Line(reached || windows != null ? "Trace complete." : $"Destination did not reply within {maximumHops} hops.");
        return string.Join("\n", output);
    }

    private static (IPAddress Address, bool Expired, double Milliseconds)? TraceProbe(NetworkTopologyData topology,
        TopologyDevice origin, IPAddress destination, int limit)
    {
        var interfaces = topology.Devices.SelectMany(device => Interfaces(topology, device)).ToArray();
        var request = Walk(topology, interfaces, origin, destination, limit, (hop, source) =>
            Observe(topology, new[] { hop }, source, destination, $"Traceroute Echo Request (Hop Limit {limit})"));
        if (request is not { } forward) return null;
        string kind = forward.Expired ? "Time Exceeded" : "Echo Reply";
        var response = Walk(topology, interfaces, forward.Receiver, forward.Source, onHop: (hop, source) =>
            Observe(topology, new[] { hop }, forward.Expired ? source : destination, forward.Source,
                $"Traceroute {kind} (Hop Limit {limit})"), icmpType: forward.Expired ? 3 : 129);
        if (response is not { } reverse || reverse.Receiver != origin) return null;
        int links = forward.Hops.Sum(hop => hop.Request.Count) + reverse.Hops.Sum(hop => hop.Request.Count);
        return (forward.Expired ? reverse.Source : destination, forward.Expired, links * 0.25);
    }

    private static void ObservePayload(NetworkTopologyData topology, Hop hop, string protocol, IPAddress source,
        IPAddress destination, string message)
    {
        if (hop.Ipsec is { } ipsec && hop.TunnelSource is { } ipsecRouter)
            TopologyIpsec.ObserveIpv6(topology, ipsecRouter, hop.SourcePort, ipsec);
        else if (hop.Tunnel is { } tunnel && hop.TunnelSource is { } router)
            TopologyGre.Observe(topology, router, tunnel, $"{TopologyGre.Mode(router.Cli.Running[hop.SourcePort])} protocol {tunnel.Protocol}, inner IPv6 {source} -> {destination}, {protocol} {message}");
        else
            TopologyVlans.Observe(topology, hop.Request, protocol, source.ToString(), destination.ToString(), message);
    }

    private static void Observe(NetworkTopologyData topology, IEnumerable<Hop> hops, IPAddress source,
        IPAddress destination, string message)
    {
        foreach (var hop in hops)
        {
            if (hop.Tunnel != null || hop.Ipsec != null)
            {
                ObservePayload(topology, hop, "ICMPv6", source, destination, message);
                continue;
            }
            var solicitedNode = IPAddress.Parse("ff02::1:ff00:0").GetAddressBytes();
            var target = hop.NextHop.GetAddressBytes();
            Array.Copy(target, 13, solicitedNode, 13, 3);
            TopologyVlans.Observe(topology, hop.Request, "ICMPv6", hop.Source.ToString(), new IPAddress(solicitedNode).ToString(),
                $"Neighbor Solicitation for {hop.NextHop}");
            TopologyVlans.Observe(topology, hop.Reply, "ICMPv6", hop.NextHop.ToString(), hop.Source.ToString(), "Neighbor Advertisement");
            TopologyVlans.Observe(topology, hop.Request, "ICMPv6", source.ToString(), destination.ToString(), message);
        }
    }
}
