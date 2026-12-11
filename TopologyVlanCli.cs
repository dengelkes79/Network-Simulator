using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
namespace CertExamStudio_V2._0
{
    public sealed partial class TopologyCliEngine
    {
        private IEnumerable<string[]> VlanGrammar(int mode)
        {
            if(mode!=3)yield break;
            if(IsNxos){yield return new[]{"switchport"};yield return new[]{"no","switchport"};}
            if(IsSwitch&&!_iface.StartsWith("Vlan",StringComparison.OrdinalIgnoreCase))
            {
                yield return new[]{"switchport","mode","access"};yield return new[]{"switchport","mode","trunk"};
                yield return new[]{"no","switchport","mode"};
                yield return new[]{"switchport","nonegotiate"};
                yield return new[]{"no","switchport","nonegotiate"};
                yield return new[]{"no","switchport","access","vlan"};
                yield return new[]{"switchport","trunk","native","vlan","<vlan>"};
                yield return new[]{"no","switchport","trunk","native","vlan"};
                yield return new[]{"switchport","trunk","allowed","vlan","<list>"};
                yield return new[]{"switchport","trunk","allowed","vlan","add","<list>"};
                yield return new[]{"switchport","trunk","allowed","vlan","remove","<list>"};
                yield return new[]{"no","switchport","trunk","allowed","vlan"};
            }
            if(_device.Kind=="Router"&&TopologyVlans.Subinterface(_iface))
            {
                yield return new[]{"encapsulation","dot1Q","<vlan>"};
                yield return new[]{"encapsulation","dot1Q","<vlan>","native"};
                yield return new[]{"no","encapsulation","dot1Q"};
                yield return new[]{"no","encapsulation","dot1Q","<vlan>"};
            }
        }
        private static bool VlanList(string text,out List<int> vlans)
        {
            vlans=new();
            if(text.Equals("all",StringComparison.OrdinalIgnoreCase)) {vlans=Enumerable.Range(1,4094).ToList();return true;}
            if(text.Equals("none",StringComparison.OrdinalIgnoreCase))return true;
            foreach(var part in text.Split(','))
            {
                var range=part.Split('-');
                if(range.Length>2||!ValidVlan(range[0],out int first))return false;
                int last=first;
                if(range.Length==2&&(!ValidVlan(range[1],out last)||last<first))return false;
                vlans.AddRange(Enumerable.Range(first,last-first+1));
            }
            vlans=vlans.Distinct().OrderBy(x=>x).ToList();return vlans.Count>0;
        }
        private IEnumerable<string[]> SwitchDiagnosticsGrammar()
        {
            if (!IsSwitch) yield break;
            yield return ["show", "interfaces", "status"];
            foreach (string[] command in new[] { new[] { "show", "mac", "address-table" }, new[] { "show", "mac-address-table" } })
            {
                yield return command;
                yield return [.. command, "dynamic"];
                yield return [.. command, "count"];
                yield return [.. command, "vlan", "<vlan>"];
                yield return [.. command, "interface", "<interface>"];
            }
        }

        private bool TrySwitchDiagnostics(string[] tokens, out string response)
        {
            response = "";
            if (tokens is ["show", "interfaces", "status"])
            {
                var output = new StringBuilder($"{"Port",-25} {"Name",-24} {"Status",-14} VLAN");
                foreach (var port in _device.Interfaces.Where(TopologyDiscovery.Ethernet))
                {
                    var config = _state.Running.GetValueOrDefault(port);
                    var security = _state.RoutingFeatures.SwitchAcl.SecurePorts.GetValueOrDefault(port);
                    string status = security?.Disabled == true ? "err-disabled" :
                        !TopologyLinkRuntime.AdministrativeUp(_device, port) ? "disabled" :
                        _topology != null && TopologyLinkRuntime.IsOperational(_topology, _device, port) ? "connected" : "notconnect";
                    string network = config?.RoutedPort == true ? "routed" :
                        config?.Trunk == true ? "trunk" : (config?.AccessVlan ?? 1).ToString();
                    output.Append($"\n{port,-25} {config?.Description,-24} {status,-14} {network}");
                }
                response = output.ToString();
                return true;
            }

            string[]? filter = tokens switch
            {
                ["show", "mac", "address-table", .. var tail] => tail,
                ["show", "mac-address-table", .. var tail] => tail,
                _ => null
            };
            if (filter == null) return false;
            int? vlan = null;
            string? interfaceName = null;
            if (filter is ["vlan", var vlanText])
            {
                if (!ValidVlan(vlanText, out int id))
                {
                    response = "% VLAN ID must be between 1 and 4094.";
                    return true;
                }
                vlan = id;
            }
            else if (filter is ["interface", var requested])
            {
                if (InterfaceOptions(requested) is not [var port] || !_device.Interfaces.Contains(port, StringComparer.OrdinalIgnoreCase))
                {
                    response = "% Invalid or ambiguous interface.";
                    return true;
                }
                interfaceName = port;
            }
            else if (filter is not ([] or ["dynamic"] or ["count"])) return false;
            response = TopologyVlans.ShowMacTable(_device, _topology, vlan, interfaceName, filter is ["count"]);
            return true;
        }

        private bool ExecuteVlan(string[] tokens,out string response)
        {
            response="";string c=string.Join(" ",tokens).ToLowerInvariant();
            if (_mode == 1 && IsSwitch && TrySwitchDiagnostics(tokens, out response)) return true;
            if(_mode==1&&c is "show interfaces trunk" or "show interfaces switchport")
            {
                if(!IsSwitch){response="% Switchport inspection requires a switch.";return true;}
                var sb=new StringBuilder(c.EndsWith("trunk")?"Port                      Mode    Status        Native VLAN  Allowed VLANs":"Port                      Mode    Access VLAN   Native VLAN  Allowed VLANs");
                foreach(var port in _device.Interfaces)
                {
                    var cfg=_state.Running.GetValueOrDefault(port)??new();
                    if(cfg.RoutedPort)
                    {
                        if(!c.EndsWith("trunk"))sb.Append($"\n{port,-25} routed  -             -            -");
                        continue;
                    }
                    if(c.EndsWith("trunk")&&!cfg.Trunk)continue;
                    string status=_topology!=null&&TopologyLinkRuntime.IsOperational(_topology,_device,port)?"trunking":"not-trunking";
                    sb.Append($"\n{port,-25} {(cfg.Trunk?"trunk":"access"),-7} {(c.EndsWith("trunk")?status:cfg.AccessVlan.ToString()),-13} {cfg.TrunkNativeVlan,-12} {(cfg.TrunkAllowedVlans==null?"all":cfg.TrunkAllowedVlans.Count==0?"none":string.Join(",",cfg.TrunkAllowedVlans))}");
                }
                response=sb.ToString();return true;
            }
            if(_mode!=3||!_state.Running.TryGetValue(_iface,out var i))return false;
            if(tokens[0].Equals("encapsulation",StringComparison.OrdinalIgnoreCase)||c.StartsWith("no encapsulation "))
            {
                if(_device.Kind!="Router"||!TopologyVlans.Subinterface(_iface)){response="% 802.1Q encapsulation requires a router Ethernet subinterface.";return true;}
                bool remove=tokens[0]=="no";
                if(remove)
                {if(tokens.Length==4&&(!ValidVlan(tokens[3],out int v)||i.Dot1qVlan!=v)){response="% Encapsulation VLAN is not configured.";return true;}i.Dot1qVlan=null;i.Dot1qNative=false;}
                else
                {
                    if(!ValidVlan(tokens[2],out int vlan)){response="% VLAN ID must be between 1 and 4094.";return true;}
                    bool native=tokens.Length==4;
                    if(_state.Running.Any(x=>x.Key!=_iface&&TopologyVlans.Subinterface(x.Key)&&TopologyVlans.Parent(x.Key)==TopologyVlans.Parent(_iface)&&
                        (x.Value.Dot1qVlan==vlan||native&&x.Value.Dot1qNative)))
                    {response="% VLAN or native encapsulation already exists on this parent interface.";return true;}
                    i.Dot1qVlan=vlan;i.Dot1qNative=native;
                }
            }
            else if (IsLayer3Switch && c is "switchport" or "no switchport" &&
                (TopologyDiscovery.Ethernet(_iface) || TopologyEtherChannel.GroupNumber(_iface, out _)))
            {
                bool routed = c == "no switchport";
                if (i.RoutedPort != routed)
                {
                    if (i.ChannelGroup != 0 || TopologyEtherChannel.GroupNumber(_iface, out int group) &&
                        _state.Running.Values.Any(member => member.ChannelGroup == group))
                    {
                        response = "% Remove the channel group from its members before changing port mode.";
                        return true;
                    }
                    if (i.Address != "unassigned" || i.Ipv6Address.Length != 0 || i.DhcpEnabled || i.Vrf.Length != 0 ||
                        i.IsisEnabled || i.OspfProcess.HasValue || i.Ospfv3Process.Length != 0)
                    {
                        response = "% Remove Layer 3 settings before changing port mode.";
                        return true;
                    }
                    i.RoutedPort = routed;
                    i.Trunk = false;
                    i.SwitchportNonegotiate = false;
                    i.AccessVlan = i.TrunkNativeVlan = 1;
                    i.TrunkAllowedVlans = null;
                    i.ChannelSwitchportConfigured = false;
                }
            }
            else if(IsSwitch&&!_iface.StartsWith("Vlan",StringComparison.OrdinalIgnoreCase)&&
                (c.StartsWith("switchport ")||c.StartsWith("no switchport ")))
            {
                if (i.RoutedPort)
                {
                    response = "% Configure switchport before assigning Layer 2 settings.";
                    return true;
                }
                if(c is "switchport mode trunk" or "switchport mode access" or "no switchport mode")i.Trunk=c=="switchport mode trunk";
                else if(c is "switchport nonegotiate" or "no switchport nonegotiate")
                {
                    i.SwitchportNonegotiate = c == "switchport nonegotiate";
                    ConfigurationChanged?.Invoke();
                    return true;
                }
                else if(c=="no switchport access vlan")i.AccessVlan=1;
                else if(c=="no switchport trunk native vlan")i.TrunkNativeVlan=1;
                else if(c=="no switchport trunk allowed vlan")i.TrunkAllowedVlans=null;
                else if(c.StartsWith("switchport trunk native vlan "))
                {if(!ValidVlan(tokens[4],out int vlan)){response="% VLAN ID must be between 1 and 4094.";return true;}i.TrunkNativeVlan=vlan;}
                else if(c.StartsWith("switchport trunk allowed vlan "))
                {
                    if(!VlanList(tokens[^1],out var list)){response="% Invalid VLAN list; use all, none, comma-separated IDs or ascending ranges (1-4094).";return true;}
                    if(tokens.Length==6)
                    {
                        var old=i.TrunkAllowedVlans??Enumerable.Range(1,4094).ToList();
                        i.TrunkAllowedVlans=tokens[4]=="add"?old.Union(list).OrderBy(x=>x).ToList():old.Except(list).OrderBy(x=>x).ToList();
                    }
                    else i.TrunkAllowedVlans=tokens[^1].Equals("all",StringComparison.OrdinalIgnoreCase)?null:list;
                }
                else return false; // access vlan is handled by the established CLI path.
                ApplyChannelSwitchport(i);
            }
            else return false;
            ConfigurationChanged?.Invoke();ProtocolEventJournal.Record(_topology,_device,"VLAN",_iface+" "+c);return true;
        }
        private static void CopyChannelSwitchport(TopologyCliInterface aggregate, TopologyCliInterface member)
        {
            member.Trunk = aggregate.Trunk;
            member.AccessVlan = aggregate.AccessVlan;
            member.TrunkNativeVlan = aggregate.TrunkNativeVlan;
            member.TrunkAllowedVlans = aggregate.TrunkAllowedVlans?.ToList();
        }

        private void ApplyChannelSwitchport(TopologyCliInterface config)
        {
            if (!TopologyEtherChannel.GroupNumber(_iface, out int group)) return;
            config.ChannelSwitchportConfigured = true;
            foreach (var member in _state.Running.Values.Where(member => member.ChannelGroup == group && !member.RoutedPort))
                CopyChannelSwitchport(config, member);
        }
    }
}

