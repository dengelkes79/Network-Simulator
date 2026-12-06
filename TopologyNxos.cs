using System;
using System.Linq;
using System.Text.RegularExpressions;

namespace CertExamStudio_V2._0;
public sealed partial class TopologyCliEngine
{
    private bool IsNxos => _device.ComponentModel == "CiscoNexus" && _device.Kind == "Layer3Switch";
    private static readonly string[] NxosSupportedFeatures={"bgp","eigrp","ospf","ospfv3","isis","interface-vlan"};
    // Explicitly scoped NX-OS dialect adapter. The underlying forwarding engine remains simulated.
    private static string NxosConfiguration(string config,string tag)
    {
        config=Regex.Replace(config,@"(?m)^ip routing\r?\n","");
        config=Regex.Replace(config,@"(?m)^ metric-style wide\r?\n","");
        config=Regex.Replace(config,@"(?m)^ is-type level-2-only$"," is-type level-2");
        config=Regex.Replace(config,@"(?m)^ isis circuit-type level-2-only$"," isis circuit-type level-2");
        config=Regex.Replace(config,@"(?m)^ isis network point-to-point$"," medium p2p");
        config=Regex.Replace(config,@"(?m)^( ip address )([0-9.]+) ([0-9.]+)$",m=>
        {
            if(!TopologyStaticRouting.ParseIp(m.Groups[3].Value,out uint mask))return m.Value;
            int prefix=System.Numerics.BitOperations.PopCount(mask);
            return m.Groups[1].Value+m.Groups[2].Value+"/"+prefix;
        });
        config=Regex.Replace(config,@"(?m)^(ip route )([0-9.]+) ([0-9.]+) (.+)$",m=>TopologyStaticRouting.ParseMask(m.Groups[3].Value,out uint mask)?m.Groups[1].Value+m.Groups[2].Value+"/"+System.Numerics.BitOperations.PopCount(mask)+" "+m.Groups[4].Value:m.Value);
        if(tag.Length>0)config=Regex.Replace(config,@"(?m)^router ospf \d+$","router ospf "+tag);
        return Regex.Replace(config,@"(?m)^ ip ospf (\d+) area (\d+)$",m=>
            " ip router ospf "+(tag.Length>0?tag:m.Groups[1].Value)+" area "+TopologyStaticRouting.Format(uint.Parse(m.Groups[2].Value)));
    }
    private bool PrepareNxos(ref string input,out string response)
    {
        response="";string command=Regex.Replace(input.Trim(),@"\s+"," ");string lower=command.ToLowerInvariant();
        if (lower is "feature lldp" or "no feature lldp")
            return TryDiscoveryCommand(command, out response);
        var features=_state.RoutingFeatures.NxosFeatures;
        var staticPrefix=Regex.Match(command,@"^(no )?ip route ([0-9.]+)/([0-9]+) (.+)$",RegexOptions.IgnoreCase);
        if(staticPrefix.Success&&int.TryParse(staticPrefix.Groups[3].Value,out int staticLength)&&staticLength>=0&&staticLength<=32)
            input=staticPrefix.Groups[1].Value+"ip route "+staticPrefix.Groups[2].Value+" "+TopologyStaticRouting.Format(staticLength==0?0:uint.MaxValue<<(32-staticLength))+" "+staticPrefix.Groups[4].Value;
        if(ExecuteIsisAdvanced(command.Split(' '),out response))return true;
        if(_mode==13&&lower=="address-family ipv4 unicast")
        {_mode=25;return true;}
        if(_mode==25)
        {
            if(ExecuteIsisLan(lower.Split(' '),out response))return true;
            if(lower.EndsWith('?')){response=Help(command[..^1]);return true;}
            if(lower=="exit"){_mode=13;return true;}
            if(lower=="end"){_mode=1;return true;}
            var upward=Regex.Match(command,@"^(no )?distribute level-1 into level-2 (?:all|route-map (\S+))$",RegexOptions.IgnoreCase);
            if(upward.Success){response=SetIsisUpPolicy(!upward.Groups[1].Success,upward.Groups[2].Value);return true;}
            var leak=Regex.Match(command,@"^(no )?distribute level-2 into level-1 (?:all|route-map (\S+))$",RegexOptions.IgnoreCase);
            if(leak.Success){response=SetIsisLeak(!leak.Groups[1].Success,leak.Groups[2].Value);return true;}
            // Global commands retain the normal CLI inheritance rules. Other
            // address-family features are rejected by the scoped grammar.
        }
        if(lower=="show isis process" && _mode==1)
        {
            var isis=_state.RoutingFeatures.Isis;
            response=isis.Enabled?$"IS-IS process {isis.Tag}\nNET {isis.Net}\nLevel {isis.Level.Replace("level-2-only","level-2")}\nIPv4 unicast, wide metrics\nEducational topology simulation; no wire LSPs.":"IS-IS is not enabled.";
            return true;
        }
        if(_mode==13 && lower=="is-type level-2")input="is-type level-2-only";
        if(_mode==13 && lower=="no metric-style wide")
        {response="% NX-OS IS-IS uses wide metrics in this implementation.";return true;}
        if(_mode==3 && lower=="isis circuit-type level-2")input="isis circuit-type level-2-only";
        if(_mode>=2 && lower=="line console")input="line console 0";
        if(lower=="show version" && _mode==1)
        {response="Cisco Nexus educational simulation\nNX-OS 10.5 command-behavior target (not a Cisco software image)\nSupported foundation: feature controls, routed IPv4 interfaces, named OSPF, IPv6 EIGRP and single-instance IS-IS.\nAdvanced NX-OS features require later stages.";return true;}
        if(lower=="show feature" && _mode==1)
        {response="Feature Name          Instance State\n"+string.Join("\n",NxosSupportedFeatures.Select(x=>$"{x,-22}1        {(features.Contains(x)?"enabled":"disabled")}").Append(
            $"{"lldp",-22}1        {(_state.RoutingFeatures.Discovery.LldpEnabled ? "enabled" : "disabled")}"));return true;}
        var inspect=Regex.Match(command,@"^show ip ospf ([A-Za-z0-9]+)$",RegexOptions.IgnoreCase);
        if(inspect.Success && _mode==1 && inspect.Groups[1].Value is not ("neighbor" or "interface" or "database" or "wire"))
        {
            if(!_state.OspfEnabled||inspect.Groups[1].Value!=_state.RoutingFeatures.NxosOspfTag){response="% OSPF instance not found.";return true;}
            response=ExecuteIosCore("show ip ospf").Replace("ospf "+_state.OspfProcessId,"ospf "+_state.RoutingFeatures.NxosOspfTag).Replace("OSPF process "+_state.OspfProcessId,"OSPF process "+_state.RoutingFeatures.NxosOspfTag);return true;
        }
        bool remove=lower.StartsWith("no feature ",StringComparison.Ordinal);
        if(lower.StartsWith("feature ",StringComparison.Ordinal)||remove)
        {
            if(_mode!=2){response="% Enter global configuration mode before changing features.";return true;}
            string feature=lower[(remove?11:8)..];
            if(!NxosSupportedFeatures.Contains(feature)){response="% This NX-OS feature is not implemented in the simulator.";return true;}
            if(remove)
            {
                if(feature=="interface-vlan" && _state.Running.Keys.Any(x=>x.StartsWith("Vlan",StringComparison.OrdinalIgnoreCase)))
                {response="% Remove VLAN interfaces before disabling interface-vlan in this implementation.";return true;}
                if(feature=="ospfv3") ClearOspfv3();
                if(feature=="eigrp")
                {
                    ClearNxosEigrpIpv6();
                    RemoveEigrp();
                    _state.RoutingFeatures.EigrpVrfAddressFamilies.Clear();
                }
                if(feature=="ospf")
                {
                    _state.OspfEnabled=false;_state.OspfNetworks.Clear();_state.OspfRouterId="";_state.RoutingFeatures.NxosOspfTag="";
                    _state.RoutingFeatures.OspfIsisImport=null;
                    foreach(var binding in _state.Running.Values){binding.OspfProcess=null;binding.OspfArea=null;}
                }
                string cleanup=feature switch {"bgp" when _state.BgpEnabled=>$"no router bgp {_state.BgpAs}","isis" when _state.RoutingFeatures.Isis.Enabled=>"no router isis "+_state.RoutingFeatures.Isis.Tag,_=>""};
                if(cleanup.Length>0){response=ExecuteIosCore(cleanup.Trim());if(response.StartsWith('%'))return true;}
                features.Remove(feature);
            }
            else features.Add(feature);
            ConfigurationChanged?.Invoke();return true;
        }
        if(_mode==3 && _state.Running.TryGetValue(_iface,out var nic))
        {
            bool ethernet=_iface.StartsWith("Ethernet",StringComparison.OrdinalIgnoreCase);
            if(ethernet && (lower=="no switchport" || lower=="switchport"))
            {
                if (nic.ChannelGroup != 0 && nic.RoutedPort != (lower == "no switchport"))
                { response="% Remove the channel group before changing port mode."; return true; }
                bool routed=lower=="no switchport";
                if(nic.RoutedPort!=routed)
                {
                    nic.RoutedPort=routed;nic.Trunk=false;nic.AccessVlan=1;nic.TrunkNativeVlan=1;nic.TrunkAllowedVlans=null;
                    nic.Address="unassigned";nic.Mask="";nic.DhcpEnabled=false;nic.OspfProcess=null;nic.OspfArea=null;nic.IsisEnabled=false;nic.IsisProcessTag="";
                    ClearNxosEigrpPort(_iface, nic);
                    nic.Ospfv3Process="";nic.Ospfv3Area=0;nic.Ospfv3PointToPoint=false;nic.Ospfv3Passive=false;nic.Ospfv3Cost=null;nic.Ospfv3Priority=null;
                    nic.Ospfv3HelloInterval=nic.Ospfv3DeadInterval=nic.Ospfv3RetransmitInterval=null;
                }
                ConfigurationChanged?.Invoke();return true;
            }
            if(ethernet && !nic.RoutedPort && (lower.StartsWith("ip address ")||lower.StartsWith("ip router ospf ")||lower.StartsWith("ip ospf ")||lower.StartsWith("ip router isis ")||lower.StartsWith("isis ")||lower=="medium p2p"))
            {response="% Configure no switchport before assigning Layer 3 settings.";return true;}
            if(nic.RoutedPort && lower.StartsWith("switchport "))
            {response="% Configure switchport before assigning Layer 2 settings.";return true;}
            if(lower is "medium p2p" or "no medium p2p")
            {
                if(!ethernet){response="% Medium applies only to Ethernet interfaces.";return true;}
                input=lower=="medium p2p"?"isis network point-to-point":"no isis network point-to-point";
            }
        }
        if(_mode>=2)
        {
            var process=Regex.Match(lower,@"^router (ospf|bgp|eigrp|isis)(?: |$)");
            var svi=Regex.IsMatch(lower,@"^(?:interface|int) vlan\s*\d+$");
            string feature=process.Success?process.Groups[1].Value:svi?"interface-vlan":lower.StartsWith("ip router ospf ")?"ospf":lower.StartsWith("ip router isis ")?"isis":"";
            if(feature.Length>0&&!features.Contains(feature))
            {response=$"% Enable feature {feature} before configuring it.";return true;}
            if(process.Success && feature=="isis")
            {
                var instance=Regex.Match(command,@"^router isis ([A-Za-z0-9_-]{1,64})$",RegexOptions.IgnoreCase);
                if(!instance.Success){response="% Specify an IS-IS instance tag.";return true;}
                var settings=_state.RoutingFeatures.Isis;
                if(settings.Enabled&&settings.Tag!=instance.Groups[1].Value){response="% One case-sensitive IS-IS instance is supported per device.";return true;}
                response=ExecuteIosCore(input);
                if(!response.StartsWith('%'))settings.WideMetrics=true;
                return true;
            }
            if(_mode==3 && lower.StartsWith("ip router isis ") && _state.Running.TryGetValue(_iface,out var bindingIsis))
            {
                if(command[15..]!=_state.RoutingFeatures.Isis.Tag){response="% Configure the matching case-sensitive IS-IS instance first.";return true;}
                response=ExecuteIosCore(input);
                return true;
            }
            var router=Regex.Match(command,@"^router ospf (\S+)$",RegexOptions.IgnoreCase);
            if(router.Success)
            {
                string tag=router.Groups[1].Value;
                if(!Regex.IsMatch(tag,@"^[A-Za-z0-9]{1,20}$")){response="% OSPF instance tag must be 1–20 alphanumeric characters.";return true;}
                string active=_state.RoutingFeatures.NxosOspfTag;
                if(_state.OspfEnabled&&active.Length>0&&active!=tag){response="% This simulator currently supports one OSPF instance per device.";return true;}
                int processId=1;
                if(tag.All(char.IsDigit)&&(!int.TryParse(tag,out processId)||processId<1||processId>65535)){response="% Numeric instance is outside this simulator's supported range.";return true;}
                _state.RoutingFeatures.NxosOspfTag=tag;input="router ospf "+processId;
            }
            if(lower.StartsWith("ip router ospf "))
            {
                var binding=Regex.Match(command,@"^ip router ospf ([A-Za-z0-9]+) area (\S+)$",RegexOptions.IgnoreCase);
                if(!binding.Success||!_state.OspfEnabled||binding.Groups[1].Value!=_state.RoutingFeatures.NxosOspfTag){response="% Configure the matching case-sensitive OSPF instance first.";return true;}
                command="ip router ospf "+_state.OspfProcessId+" area "+binding.Groups[2].Value;

                input=Regex.Replace(command,@"^ip router ospf ","ip ospf ",RegexOptions.IgnoreCase);
                var area=Regex.Match(input,@" area ([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)$");
                if(area.Success)
                {
                    if(!TopologyStaticRouting.ParseIp(area.Groups[1].Value,out uint id)||id>int.MaxValue){response="% Area is outside this simulator stage's supported range.";return true;}
                    input=input[..area.Groups[1].Index]+id;
                }
            }
            if(lower.StartsWith("ip address ")&&command.Contains('/'))
            {
                var m=Regex.Match(command,@"^ip address ([0-9.]+)/([0-9]+)$",RegexOptions.IgnoreCase);
                if(!m.Success||!int.TryParse(m.Groups[2].Value,out int prefix)||prefix<0||prefix>32||!TopologyStaticRouting.ParseIp(m.Groups[1].Value,out _))
                {response="% Invalid IPv4 address/prefix.";return true;}
                uint mask=prefix==0?0:uint.MaxValue<<(32-prefix);
                input="ip address "+m.Groups[1].Value+" "+TopologyStaticRouting.Format(mask);
            }
        }
        return false;
    }
}
