using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Diagnostics;
using System.Runtime.CompilerServices;
namespace CertExamStudio_V2._0;

public sealed partial class TopologyCliEngine
{
    private string _isisProcessTag = "";
    private TopologyIsisSettings SelectedIsisProcess =>
        _state.RoutingFeatures.FindIsisProcess(_isisProcessTag) ?? _state.RoutingFeatures.Isis;

    private IEnumerable<string[]> IsisAdvancedGrammar(int mode)
    {
        var forms=new List<string>();
        if(mode==1)forms.AddRange(new[]{"show isis simulation packets","debug isis simulation packet-mode","no debug isis simulation packet-mode","debug isis simulation fault <interface> iih drop","debug isis simulation fault <interface> lsp drop","debug isis simulation fault <interface> lsp corrupt","debug isis simulation fault <interface> psnp drop","debug isis simulation fault <interface> csnp drop","debug isis simulation fault <interface> iih none","debug isis simulation fault <interface> lsp none","debug isis simulation fault <interface> psnp none","debug isis simulation fault <interface> csnp none","debug isis simulation timers <lifetime> <refresh>","show isis protocol","show isis process","show isis timers","show isis ip summary-address"});
        if(mode==1)
        {
            if(IsNxos)
            {
                foreach(string tag in new[]{"","<tag> "})
                {
                    forms.Add("show isis "+tag+"interface");
                    forms.Add("show isis "+tag+"interface <interface>");
                    foreach(string port in new[]{"","<interface> "})
                        foreach(string view in new[]{"","detail","summary"})
                            forms.Add(("show isis "+tag+"adjacency "+port+view).Trim());
                }
            }
            else forms.AddRange(new[]{"show clns protocol","show clns <tag> protocol","show clns interface","show clns interface <interface>","show clns is-neighbors","show clns is-neighbors detail"});
        }
        if(mode==13)forms.AddRange(IsNxos?new[]{"set-overload-bit always","no set-overload-bit"}:new[]{"set-overload-bit","no set-overload-bit","passive-interface <interface>","no passive-interface <interface>"});
        if(mode==13&&!IsNxos||mode==25&&IsNxos)
        {
            foreach(string level in new[]{"level-1","level-2","level-1-2"})foreach(string no in new[]{"","no "})
                forms.Add(no+"summary-address "+(IsNxos?"<prefix>":"<network> <mask>")+" "+level);
            foreach(string protocol in IsNxos?new[]{"direct","static","ospf"}:new[]{"connected","static","ospf","eigrp","bgp","rip"})
            {
                string source=protocol+(protocol is "ospf" or "eigrp" or "bgp"?" <process>":"");
                forms.Add("no redistribute "+source);
                if(IsNxos)forms.Add("redistribute "+source+" route-map <name>");
                else foreach(string level in new[]{"level-1","level-2","level-1-2"})forms.Add("redistribute "+source+" metric <value> "+level+" route-map <name>");
            }
        }
        if(mode==3)
        {
            foreach(string kind in new[]{"hello-interval","hello-multiplier"})forms.AddRange(new[]{"isis "+kind+" <value>","no isis "+kind});
            foreach(string level in new[]{"level-1","level-2"})forms.AddRange(new[]{"isis metric <value> "+level,"no isis metric "+level});
            if(IsNxos)forms.AddRange(new[]{"isis passive","no isis passive"});
        }
        return forms.Select(x=>x.Split(' '));
    }
    private bool ExecuteIsisAdvanced(string[] words,out string response)
    {
        response="";if(words.Length==0)return false;
        if(ExecuteIsisPacketSimulation(words,out response))return true;
        if(ExecuteIsisPlatformInspection(words,out response))return true;
        var t=words.Select(x=>x.ToLowerInvariant()).ToArray();bool no=t[0]=="no";if(no){t=t.Skip(1).ToArray();words=words.Skip(1).ToArray();}if(t.Length==0)return false;
        var s=SelectedIsisProcess;
        if(_mode==1&&t[0]=="show"&&t.Length>=3&&t[1]=="isis")
        {
            if(_topology==null)return false;
            string kind=string.Join(" ",t.Skip(2));
            if(kind is "protocol" or "process" or "timers" or "ip summary-address")
            {response=TopologyIsisRouting.ShowAdvanced(_device,_topology,kind);return true;}
        }
        bool router=_mode==13,af=_mode==13&&!IsNxos||_mode==25&&IsNxos;
        if(router&&t[0]=="set-overload-bit")
        {
            if(no&&t.Length==1||!no&&(!IsNxos&&t.Length==1||IsNxos&&t.Length==2&&t[1]=="always"))s.Overload=!no;
            else {response="% Supported overload form is "+(IsNxos?"set-overload-bit always":"set-overload-bit")+" or no set-overload-bit.";return true;}
        }
        else if(router&&!IsNxos&&t.Length==2&&t[0]=="passive-interface")
        {
            string? port=_state.Running.Keys.FirstOrDefault(p=>p.Equals(words[1],StringComparison.OrdinalIgnoreCase));
            if(port==null){response="% Interface not found.";return true;}
            if(no)s.PassiveInterfaces.Remove(port);else s.PassiveInterfaces.Add(port);
        }
        else if(af&&t[0]=="summary-address")
        {
            string net="",mask="",level=t.Last();
            if(IsNxos&&t.Length==3&&words[1].Contains('/'))
            {var p=words[1].Split('/');if(p.Length==2&&int.TryParse(p[1],out int len)&&len>=1&&len<=32){net=p[0];mask=TopologyStaticRouting.Format(uint.MaxValue<<(32-len));}}
            if(!IsNxos&&t.Length==4){net=words[1];mask=words[2];}
            if(!TopologyStaticRouting.ParseIp(net,out uint ip)||!TopologyStaticRouting.ParseMask(mask,out uint m)||m==0||(ip&m)!=ip||level is not("level-1" or "level-2" or "level-1-2"))
            {response="% Specify a canonical IPv4 summary and level-1, level-2 or level-1-2.";return true;}
            s.Summaries.RemoveAll(x=>x.Network==net&&x.Mask==mask&&x.Level==level);
            if(!no)s.Summaries.Add(new(){Network=net,Mask=mask,Level=level});
        }
        else if (router && !IsNxos && t is ["redistribute", "static", "ipv6", ..])
        {
            if (no ? t.Length != 3 : t.Length != 5 || t[3] != "route-map")
            { response = "% Specify an IPv6 static redistribution route-map."; return true; }
            s.StaticIpv6ImportMap = no ? "" : words[4];
        }
        else if (router && !IsNxos && t is ["redistribute", "bgp", _, "ipv6", ..])
        {
            if (!int.TryParse(t[2], out int asn) || asn < 1 ||
                (no ? t.Length != 4 : t.Length != 6 || t[4] != "route-map"))
            {
                response = "% Specify a BGP AS number and IPv6 redistribution route-map.";
                return true;
            }
            if (!no || s.BgpIpv6ImportAsn == asn)
            {
                s.BgpIpv6ImportAsn = no ? 0 : asn;
                s.BgpIpv6ImportMap = no ? "" : words[5];
            }
        }
        else if (router && !IsNxos && t is ["redistribute", "rip", _, "ipv6", ..])
        {
            if (no ? t.Length != 4 : t.Length != 6 || t[4] != "route-map")
            {
                response = "% Specify a RIPng process and IPv6 redistribution route-map.";
                return true;
            }
            if (!no || s.RipngImportProcess.Equals(words[2], StringComparison.OrdinalIgnoreCase))
            {
                s.RipngImportProcess = no ? "" : words[2];
                s.RipngImportMap = no ? "" : words[5];
            }
        }
        else if (router && !IsNxos && t is ["redistribute", "ospf", _, "ipv6", ..])
        {
            if (!int.TryParse(t[2], out int process) || process is < 1 or > 65535 ||
                (no ? t.Length != 4 : t.Length != 6 || t[4] != "route-map"))
            {
                response = "% Specify an OSPFv3 process ID and IPv6 redistribution route-map.";
                return true;
            }
            if (!no || s.Ospfv3ImportProcess == process.ToString())
            {
                s.Ospfv3ImportProcess = no ? "" : process.ToString();
                s.Ospfv3ImportMap = no ? "" : words[5];
            }
        }
        else if (router && !IsNxos && t is ["redistribute", "eigrp", _, "ipv6", ..])
        {
            if (!int.TryParse(t[2], out int asn) || asn is < 1 or > 65535 ||
                (no ? t.Length != 4 : t.Length != 6 || t[4] != "route-map"))
            {
                response = "% Specify an EIGRP autonomous system and IPv6 redistribution route-map.";
                return true;
            }
            if (!no || s.EigrpIpv6ImportAsn == asn)
            {
                s.EigrpIpv6ImportAsn = no ? 0 : asn;
                s.EigrpIpv6ImportMap = no ? "" : words[5];
            }
        }
        else if(af&&t.Length>=2&&t[0]=="redistribute"&&t[1] is "connected" or "direct" or "static" or "ospf" or "eigrp" or "bgp" or "rip")
        {
            string proto=t[1]=="direct"?"connected":t[1],process=(proto is "ospf" or "eigrp" or "bgp")&&t.Length>2?words[2]:"";
            int start=proto is "ospf" or "eigrp" or "bgp"?3:2;
            if(proto=="eigrp"&&(IsNxos||!int.TryParse(process,out int asn)||asn<1||asn>65535))
            {response="% EIGRP source requires an IOS XE AS number 1..65535.";return true;}
            if (proto == "rip" && (IsNxos || s.Vrf.Length != 0))
            { response = "% RIP redistribution requires an IOS global IS-IS process."; return true; }
            if (proto == "bgp")
            {
                if (IsNxos || s.Vrf.Length != 0 || !uint.TryParse(process, out uint bgpAs) ||
                    bgpAs == 0 || bgpAs > int.MaxValue)
                {
                    response = "% BGP redistribution requires an IOS global IS-IS process and a valid BGP AS.";
                    return true;
                }
                process = bgpAs.ToString();
            }
            string map="",level="L2";int metric=0;
            if(no&&t.Length==start){s.Imports.RemoveAll(x=>x.Protocol==proto&&x.Process.Equals(process,StringComparison.OrdinalIgnoreCase));}
            else
            {
                bool valid=!no&&(!IsNxos||t[1]!="connected")&&(IsNxos||t[1]!="direct");
                if(IsNxos)valid&=t.Length==start+2&&t[start]=="route-map";
                else {valid&=t.Length==start+5&&t[start]=="metric"&&int.TryParse(t[start+1],out metric)&&metric>=0&&metric<=16777214; if(valid)level=t[start+2] switch{"level-1"=>"L1","level-2"=>"L2","level-1-2"=>"both",_=>""};valid&=level!="";}
                if(valid){int mi=IsNxos?start+1:start+4;valid=t[mi-1]=="route-map";map=words[mi];}
                if(!valid){response="% Use a supported redistribution source, metric/level on IOS XE, and route-map.";return true;}
                s.Imports.RemoveAll(x=>x.Protocol==proto&&x.Process.Equals(process,StringComparison.OrdinalIgnoreCase));s.Imports.Add(new(){Protocol=proto,Process=process,RouteMap=map,Metric=metric,Level=level});
            }
        }
        else if(_mode==3&&_state.Running.TryGetValue(_iface,out var c)&&t[0]=="isis")
        {
            s=_state.RoutingFeatures.FindIsisProcess(_state.RoutingFeatures.BoundIsisTag(c.IsisProcessTag))??_state.RoutingFeatures.Isis;
            if(IsNxos&&_iface.StartsWith("Ethernet",StringComparison.OrdinalIgnoreCase)&&!c.RoutedPort){response="% Configure no switchport before assigning Layer 3 settings.";return true;}
            if(t.Length>=2&&t[1]=="metric")
            {
                string level=t.Last();int? value=null;
                if(!no&&(!int.TryParse(t.ElementAtOrDefault(2),out int n)||n<0||n>(s.WideMetrics?16777215:63))){response="% IS-IS metric is outside the configured metric-style range.";return true;}
                if(!no)value=int.Parse(t[2]);
                if((no?t.Length==2:t.Length==3)){c.IsisMetric=value;}
                else if((no?t.Length==3:t.Length==4)&&level is "level-1" or "level-2"){if(level=="level-1")c.IsisMetricL1=value;else c.IsisMetricL2=value;}
                else {response="% Invalid IS-IS metric syntax.";return true;}
            }
            else if(t.Length>=2&&t[1] is "hello-interval" or "hello-multiplier")
            {
                int? value=null;int max=t[1]=="hello-interval"?65535:1000;int min=t[1]=="hello-multiplier"?3:1;
                if(!no&&(t.Length!=3||!int.TryParse(t[2],out int n)||n<min||n>max)){response=$"% Value must be {min} through {max}.";return true;}
                if(no&&t.Length!=2){response="% Invalid timer reset.";return true;}
                if(!no)value=int.Parse(t[2]);if(t[1]=="hello-interval")c.IsisHelloInterval=value;else c.IsisHelloMultiplier=value;
            }
            else if(IsNxos&&t.Length==2&&t[1]=="passive")c.IsisPassive=!no;
            else return false;
        }
        else return false;
        ConfigurationChanged?.Invoke();return true;
    }
    private bool ExecuteIsisPlatformInspection(string[] words,out string response)
    {
        response="";
        if(_mode!=1||_topology==null||words.Length<3||!words[0].Equals("show",StringComparison.OrdinalIgnoreCase))return false;
        var t=words.Select(x=>x.ToLowerInvariant()).ToArray();
        if(!IsNxos&&t[1]=="clns")
        {
            if(t.Length==3&&t[2]=="protocol")response=TopologyIsisRouting.ShowAdvanced(_device,_topology,"protocol");
            else if(t.Length==4&&t[3]=="protocol")response=_state.RoutingFeatures.FindIsisProcess(words[2]) is { } process?TopologyIsisRouting.ShowAdvanced(_device,_topology,"protocol",process):"% IS-IS instance not found.";
            else if(t[2]=="interface"&&t.Length is 3 or 4)response=TopologyIsisRouting.ShowPlatformInterfaces(_device,_topology,words.ElementAtOrDefault(3)??"");
            else if(t[2]=="is-neighbors"&&(t.Length==3||t.Length==4&&t[3]=="detail"))response=TopologyIsisRouting.ShowPlatformAdjacencies(_device,_topology,"",t.Length==4?"detail":"");
            else response="% Unsupported CLNS inspection syntax.";
            return true;
        }
        if(!IsNxos||t[1]!="isis")return false;
        int start=2;
        if(t[2] is not("interface" or "adjacency"))
        {
            if(t.Length<4||t[3] is not("interface" or "adjacency"))return false;
            if(!words[2].Equals(_state.RoutingFeatures.Isis.Tag,StringComparison.Ordinal))
            {response="% IS-IS instance not found.";return true;}
            start=3;
        }
        string kind=t[start];int index=start+1;string port="",view="";
        if(index<t.Length&&t[index] is not("detail" or "summary"))port=words[index++];
        if(kind=="adjacency"&&index<t.Length&&t[index] is "detail" or "summary")view=t[index++];
        if(index!=t.Length){response="% Unsupported IS-IS inspection syntax.";return true;}
        response=kind=="interface"?TopologyIsisRouting.ShowPlatformInterfaces(_device,_topology,port):TopologyIsisRouting.ShowPlatformAdjacencies(_device,_topology,port,view);
        return true;
    }
    private static void AppendIsisAdvanced(StringBuilder sb,TopologyIsisSettings s,bool nxos)
    {
        string indent=nxos?"\n  ":"\n ";
        foreach(var x in s.Summaries.OrderBy(x=>x.Network).ThenBy(x=>x.Level))
            sb.Append(indent+"summary-address "+x.Network+(nxos?"/"+System.Numerics.BitOperations.PopCount(ParseMask(x.Mask)):" "+x.Mask)+" "+x.Level);
        foreach(var x in s.Imports)
            sb.Append(indent+"redistribute "+(nxos&&x.Protocol=="connected"?"direct":x.Protocol)+(x.Process.Length>0?" "+x.Process:"")+(nxos?"":" metric "+x.Metric+" "+(x.Level=="both"?"level-1-2":x.Level=="L1"?"level-1":"level-2"))+" route-map "+x.RouteMap);
        if(!nxos)foreach(string p in s.PassiveInterfaces.OrderBy(x=>x))sb.Append("\n passive-interface "+p);
        static uint ParseMask(string text){TopologyStaticRouting.ParseMask(text,out uint m);return m;}
    }
}

internal static partial class TopologyIsisRouting
{
    internal static string ShowPlatformInterfaces(TopologyDevice d,NetworkTopologyData t,string port)
    {
        string? selected=port.Length==0?null:d.Cli.Running.Keys.FirstOrDefault(p=>p.Equals(port,StringComparison.OrdinalIgnoreCase));
        if(port.Length>0&&selected==null)return "% Interface not found.";
        var neighbors=Neighbors(d,t);
        var lines=new List<string>{"IS-IS interface state (simulated IPv4; no wire PDU counters)"};
        foreach(var p in d.Cli.Running.Where(x=>selected!=null?x.Key==selected:x.Value.IsisEnabled).OrderBy(x=>x.Key,StringComparer.OrdinalIgnoreCase))
        {
            var c=p.Value;bool up=d.PoweredOn&&PortUp(d,p.Key,t,out _);
            var s=d.Cli.RoutingFeatures.FindIsisProcess(d.Cli.RoutingFeatures.BoundIsisTag(c.IsisProcessTag));
            bool operational=Info(d,out var info,s);
            bool bound=c.IsisEnabled&&s!=null;
            var levels=PortLevels(d,c);bool l1=operational&&bound&&info.Level1&&levels.L1,l2=operational&&bound&&info.Level2&&levels.L2;
            lines.Add($"{p.Key} is {(up?"up":c.AdminUp?"down":"administratively down")}; IS-IS {(!bound?"disabled":operational?"enabled":"inactive (process unavailable or invalid NET)")}");
            if(!bound)continue;
            lines.Add($"  Process {s!.Tag}; levels {(l1&&l2?"L1/L2":l1?"L1":l2?"L2":"none")}; network {(p.Key.StartsWith("Loopback",StringComparison.OrdinalIgnoreCase)?"loopback":c.IsisPointToPoint?"point-to-point":"broadcast")}; {(Passive(d,p.Key)?"passive (no Hellos)":"active")}");
            if(l1)lines.Add($"  L1 metric {InterfaceMetric(d,p.Key,"L1")}; prefix metric {InterfaceMetric(d,p.Key,"L1",true)}");
            if(l2)lines.Add($"  L2 metric {InterfaceMetric(d,p.Key,"L2")}; prefix metric {InterfaceMetric(d,p.Key,"L2",true)}");
            lines.Add($"  Hello {c.IsisHelloInterval??10}s; multiplier {c.IsisHelloMultiplier??3}; advertised hold {Math.Min(65535,(c.IsisHelloInterval??10)*(c.IsisHelloMultiplier??3))}s; UP adjacencies {neighbors.Count(n=>n.Local==p.Key)}");
        }
        if(lines.Count==1)lines.Add("No IS-IS interfaces configured.");
        return string.Join("\n",lines);
    }
    internal static string ShowPlatformAdjacencies(TopologyDevice d,NetworkTopologyData t,string port,string view)
    {
        string? selected=port.Length==0?null:d.Cli.Running.Keys.FirstOrDefault(p=>p.Equals(port,StringComparison.OrdinalIgnoreCase));
        if(port.Length>0&&selected==null)return "% Interface not found.";
        var neighbors=Neighbors(d,t).Where(n=>selected==null||n.Local==selected).OrderBy(n=>n.Local).ThenBy(n=>n.Peer.DisplayHostname).ThenBy(n=>n.Level).ToArray();
        if(view=="summary")return $"IS-IS adjacency summary (simulated)\nUP {neighbors.Length}; L1 {neighbors.Count(n=>n.Level=="L1")}; L2 {neighbors.Count(n=>n.Level=="L2")}\nCounts are per interface and level.";
        var lines=new List<string>{"IS-IS adjacencies (simulated; remaining hold uses logical Hello receive clock)","System ID        Neighbor         Level Interface       State Hold"};
        var rt=Advanced.GetOrCreateValue(t);
        foreach(var n in neighbors)
        {
            ValidNet(n.Peer.Cli.RoutingFeatures.Isis.Net,out _,out string id);
            if(n.PeerSystem.Length>0)id=n.PeerSystem;
            string key=d.Id+"|"+n.Local+"|"+n.Peer.Id+"|"+n.Remote+"|"+n.Level;
            int hold=rt.Hellos.TryGetValue(key,out var session)?Math.Max(0,(int)Math.Ceiling(session.Hold-(rt.Now()-session.Last))):0;
            lines.Add($"{id,-16} {n.Peer.DisplayHostname,-16} {n.Level,-5} {n.Local,-15} UP {hold}s");
            if(view=="detail")lines.Add($"  Peer interface {n.Remote}; IPv4 next hop {TopologyStaticRouting.Format(n.NextHop)}; local metric {InterfaceMetric(d,n.Local,n.Level)}");
        }
        if(neighbors.Length==0)lines.Add("No UP IS-IS adjacencies.");
        return string.Join("\n",lines);
    }
    private sealed class HelloSession {internal double Last,Next;internal int Hold;internal bool Expired;}
    private sealed class AdvancedRuntime
    {
        internal Func<double> Now=()=>Stopwatch.GetTimestamp()/(double)Stopwatch.Frequency;
        internal Dictionary<string,HelloSession> Hellos=new();
        internal Dictionary<string,string> Observations=new();
    }
    private static readonly ConditionalWeakTable<NetworkTopologyData,AdvancedRuntime> Advanced=new();
    internal static void SetClock(NetworkTopologyData t,Func<double> now){var r=Advanced.GetOrCreateValue(t);r.Now=now;r.Hellos.Clear();}
    private static bool Passive(TopologyDevice d,string p)=>d.Cli.Running[p].IsisPassive||(d.Cli.RoutingFeatures.FindIsisProcess(d.Cli.RoutingFeatures.BoundIsisTag(d.Cli.Running[p].IsisProcessTag))?.PassiveInterfaces.Contains(p)??false);
    private static int InterfaceMetric(TopologyDevice d,string p,string level,bool prefix=false)
    {
        var c=d.Cli.Running[p];return (level=="L1"?c.IsisMetricL1:c.IsisMetricL2)??c.IsisMetric??(prefix?0:d.ComponentModel=="CiscoNexus"?40:10);
    }
    private static bool HelloEligible(TopologyDevice d,string port,TopologyDevice peer,string remote,string level,NetworkTopologyData t)
    {
        var r=Advanced.GetOrCreateValue(t);string key=d.Id+"|"+port+"|"+peer.Id+"|"+remote+"|"+level;double now=r.Now();
        if(Passive(d,port)){r.Hellos.Remove(key);return false;}
        bool silent=Passive(peer,remote);
        if(!r.Hellos.TryGetValue(key,out var session))
        {if(silent)return false;r.Hellos[key]=session=new(){Last=now,Next=now};}
        if(!silent&&now>=session.Next)
        {
            var c=peer.Cli.Running[remote];session.Last=now;session.Hold=Math.Min(65535,(c.IsisHelloInterval??10)*(c.IsisHelloMultiplier??3));session.Next=now+(c.IsisHelloInterval??10);session.Expired=false;
        }
        if(now-session.Last>=session.Hold)
        {
            if(!session.Expired)ProtocolEventJournal.Record(t,d,"IS-IS",$"{level} Hello hold-time EXPIRED with {peer.DisplayHostname} on {port}; advertised hold {session.Hold}s; simulated receive silence");
            session.Expired=true;return false;
        }
        return true;
    }
    internal static string ShowAdvanced(TopologyDevice d,NetworkTopologyData t,string kind,TopologyIsisSettings? process=null)
    {
        if(PacketEnabled(t))return PacketShow(d,t,process?.Tag);
        var s=process??d.Cli.RoutingFeatures.Isis;if(!Info(d,out _,s))return "IS-IS is not configured or NET is invalid.";
        var lines=new List<string>{$"IS-IS process {s.Tag}; NET {s.Net}; overload {(s.Overload?"SET":"CLEAR")}; metric style {(s.WideMetrics?"wide":"narrow")}","Level "+s.Level.Replace("level-2-only","level-2"), "IPv4 unicast, "+(s.WideMetrics?"wide":"narrow")+" metrics", "Educational topology simulation; logical Hello receive clock, no wire LSP synchronization."};
        if(kind is "timers" or "protocol" or "process")foreach(var p in d.Cli.Running.Where(x=>x.Value.IsisEnabled))
        {lines.Add($"{p.Key}: Hello {p.Value.IsisHelloInterval??10}s multiplier {p.Value.IsisHelloMultiplier??3}; advertised hold {Math.Min(65535,(p.Value.IsisHelloInterval??10)*(p.Value.IsisHelloMultiplier??3))}s; {(Passive(d,p.Key)?"passive (no Hellos)":"active")}");}
        if(kind=="timers")
        {
            Neighbors(d,t);var rt=Advanced.GetOrCreateValue(t);
            foreach(var p in rt.Hellos.Where(x=>x.Key.StartsWith(d.Id+"|",StringComparison.Ordinal)))
            {
                var fields=p.Key.Split('|');var peer=t.Devices.FirstOrDefault(x=>x.Id==fields[2]);
                lines.Add($"{fields[1]} -> {peer?.DisplayHostname??"removed peer"} {fields[3]} {fields[4]}: remaining "+Math.Max(0,(int)Math.Ceiling(p.Value.Hold-(rt.Now()-p.Value.Last)))+"s; "+(p.Value.Expired?"EXPIRED":"UP"));
            }
        }
        if(kind=="ip summary-address")foreach(var x in s.Summaries)lines.Add(x.Network+"/"+System.Numerics.BitOperations.PopCount(Mask(x.Mask))+" "+x.Level+"; "+(SummaryActive(d,t,x)?"ACTIVE":"INACTIVE (no contributor)"));
        return string.Join("\n",lines);
    }
    private static uint Mask(string text){TopologyStaticRouting.ParseMask(text,out uint m);return m;}
    private sealed record Advertisement(uint Network,uint Mask,int Metric)
    {
        internal bool IsSummary {get;init;}
        internal bool External {get;init;}
        internal string SourceProtocol { get; init; } = "";
    }
    private static List<Advertisement> Summarize(TopologyDevice border,IEnumerable<Advertisement> input,string level,TopologyIsisSettings? process=null)
    {
        var all=input.GroupBy(x=>(x.Network,x.Mask)).Select(g=>g.OrderBy(x=>x.Metric).First()).ToList();
        var rules=(process??border.Cli.RoutingFeatures.Isis).Summaries.Where(x=>x.Level=="level-1-2"||x.Level==(level=="L1"?"level-1":"level-2")).OrderByDescending(x=>System.Numerics.BitOperations.PopCount(Mask(x.Mask))).ToArray();
        var result=new List<Advertisement>();
        foreach(var rule in rules)
        {
            TopologyStaticRouting.ParseIp(rule.Network,out uint net);uint mask=Mask(rule.Mask);
            var contributors=all.Where(x=>x.Mask>mask&&(x.Network&mask)==net).ToArray();if(contributors.Length==0)continue;
            result.Add(new(net,mask,contributors.Min(x=>x.Metric)){IsSummary=true,External=contributors.Any(p=>p.External)});all.RemoveAll(x=>contributors.Contains(x));
        }
        return all.Concat(result).ToList();
    }
    private static IEnumerable<LearnedRoute> SummaryDiscards(TopologyDevice d,NetworkTopologyData t)
    {
        if(!Info(d,out _))yield break;
        foreach(var s in d.Cli.RoutingFeatures.Isis.Summaries)
        foreach(string level in s.Level=="level-1-2"?new[]{"L1","L2"}:new[]{s.Level=="level-1"?"L1":"L2"})
        {
            var inputs=level=="L1"?DownAdvertisements(d,t):UpAdvertisements(d,t);
            uint mask=Mask(s.Mask);TopologyStaticRouting.ParseIp(s.Network,out uint net);
            var contributors=inputs.Where(x=>x.Mask>mask&&(x.Network&mask)==net).ToArray();
            if(contributors.Length>0)yield return new(){Network=net,Mask=mask,Port="Null0",Metric=contributors.Min(x=>x.Metric),Level=level};
        }
    }
    private static bool SummaryActive(TopologyDevice d,NetworkTopologyData t,TopologyIsisSummary s)
    {
        string level=s.Level=="level-1"?"L1":"L2";uint mask=Mask(s.Mask);TopologyStaticRouting.ParseIp(s.Network,out uint net);
        var inputs=level=="L2"?UpAdvertisements(d,t):DownAdvertisements(d,t);
        return inputs.Any(x=>x.Mask>mask&&(x.Network&mask)==net);
    }
    private static List<Advertisement> UpAdvertisements(TopologyDevice border,NetworkTopologyData t)
    {
        if(!Info(border,out var bi)||!bi.Level1||!bi.Level2||border.ComponentModel=="CiscoNexus"&&!border.Cli.RoutingFeatures.Isis.NxosL1ToL2)return new();
        var paths=EqualPaths(border,t,"L1");var inputs=new List<Advertisement>();
        foreach(var origin in t.Devices.Where(o=>paths.ContainsKey(o.Id)&&Info(o,out var oi)&&oi.Level1&&oi.Area==bi.Area))
        foreach(var p in Prefixes(origin,t,"L1"))
        {
            var policy=InterlevelPolicy(border,border.Cli.RoutingFeatures.Isis.UpRouteMap,p.Network,p.Mask);if(!policy.Permit)continue;
            long metric=policy.Metric??((long)paths[origin.Id][0].Cost+p.Metric);
            if(metric<=int.MaxValue)inputs.Add(new(p.Network,p.Mask,(int)metric));
        }
        return inputs;
    }
    private static List<Advertisement> DownAdvertisements(TopologyDevice border,NetworkTopologyData t)=>
        LearnedCandidates(border,t).Where(r=>r.Level=="L2"&&r.Mask!=0).GroupBy(r=>(r.Network,r.Mask)).Select(g=>g.OrderBy(x=>x.Metric).First()).Select(r=>
        {var p=InterlevelPolicy(border,border.Cli.RoutingFeatures.Isis.LeakRouteMap,r.Network,r.Mask);return p.Permit?new Advertisement(r.Network,r.Mask,p.Metric??r.Metric):null;}).Where(x=>x!=null).Select(x=>x!).ToList();
    internal static bool ExportsRipRoute(TopologyDevice device, TopologyRipRouting.LearnedRoute route, string level) =>
        route.Mask != 0 && !route.FromIsis && device.Cli.RoutingFeatures.IsisProcesses().Any(process =>
            process.Vrf.Length == 0 && process.Imports.Any(rule => rule.Protocol == "rip" &&
                (rule.Level == level || rule.Level == "both") &&
                InterlevelPolicy(device,rule.RouteMap,route.Network,route.Mask) is { Permit:true } decision &&
                (decision.Metric ?? rule.Metric) >= 0 &&
                (decision.Metric ?? rule.Metric) <= (process.WideMetrics ? 16777214 : 63)));

    private static IEnumerable<Advertisement> Imported(TopologyDevice d,NetworkTopologyData t,string level,TopologyIsisSettings? process=null,bool includeBgp=true,bool includeRip=true)
    {
        var settings = process ?? d.Cli.RoutingFeatures.Isis;
        foreach(var rule in settings.Imports.Where(x=>x.Level==level||x.Level=="both"))
        {
            if (rule.Protocol == "bgp" && (!includeBgp || !d.Cli.BgpEnabled || rule.Process != d.Cli.BgpAs.ToString()))
                continue;
            var raw=new List<(uint Network,uint Mask)>();
            var connected=d.Cli.Running.Where(p=>p.Value.Vrf.Equals(settings.Vrf,StringComparison.OrdinalIgnoreCase)&&PortUp(d,p.Key,t,out _)&&TopologyStaticRouting.ParseIp(p.Value.Address,out _)&&TopologyStaticRouting.ParseMask(p.Value.Mask,out _)).Select(p=>(p.Key,Ip:Ip(p.Value.Address),Mask:Mask(p.Value.Mask))).ToArray();
            if(rule.Protocol=="connected")raw.AddRange(connected.Select(p=>(p.Ip&p.Mask,p.Mask)));
            if(rule.Protocol=="static")foreach(var sr in d.Cli.StaticRoutes.Where(route => route.Vrf.Equals(settings.Vrf,StringComparison.OrdinalIgnoreCase)))
            {
                if(sr.Distance>=255||!TopologyIpSla.Active(d,t,sr.TrackId)||!TopologyStaticRouting.ParseIp(sr.Network,out uint net)||!TopologyStaticRouting.ParseMask(sr.Mask,out uint m))continue;
                bool hop=TopologyStaticRouting.ParseIp(sr.NextHop,out uint nh);
                bool valid=sr.ExitInterface=="Null0"||(sr.ExitInterface.Length>0?connected.Any(c=>c.Key==sr.ExitInterface&&(!hop||(nh&c.Mask)==(c.Ip&c.Mask))):hop&&connected.Any(c=>(nh&c.Mask)==(c.Ip&c.Mask)));
                if(valid)raw.Add((net&m,m));
            }
            if(rule.Protocol=="ospf"&&d.Cli.OspfEnabled&&(rule.Process==d.Cli.OspfProcessId.ToString()||rule.Process==d.Cli.RoutingFeatures.NxosOspfTag))
                raw.AddRange(TopologyOspfRouting.Learned(d,t).Where(x=>!TopologyRedistribution.ConnectedOrStaticWins(d,t,x.Network,x.Mask,110)).Select(x=>(x.Network,x.Mask)));
            if(rule.Protocol=="eigrp"&&d.Cli.EigrpEnabled&&rule.Process==d.Cli.EigrpAs.ToString())
                raw.AddRange(TopologyEigrpRouting.Learned(d,t).Where(x=>!TopologyRedistribution.ConnectedOrStaticWins(d,t,x.Network,x.Mask,90)).Select(x=>(x.Network,x.Mask)));
            if (rule.Protocol == "bgp")
                foreach (var route in BgpRoutingR82.Best(d,t).Values.Where(r => !r.Local && !r.Ibgp &&
                    !r.RedistributionPath.Contains(TopologyIgpRedistribution.IsisOrigin)))
                {
                    var prefix = route.Prefix.Split('/');
                    if (TopologyStaticRouting.ParseIp(prefix[0],out uint net) &&
                        int.TryParse(prefix[1],out int length) && length is > 0 and <= 32)
                    {
                        uint mask = uint.MaxValue << (32-length);
                        if (!TopologyRedistribution.ConnectedOrStaticWins(d,t,net,mask,20))
                            raw.Add((net,mask));
                    }
                }
            if (rule.Protocol == "rip" && includeRip)
                raw.AddRange(TopologyRipRouting.Learned(d,t)
                    .Where(r => !r.FromIsis && !TopologyRedistribution.ConnectedOrStaticWins(d,t,r.Network,r.Mask,120))
                    .Select(r => (r.Network,r.Mask)));
            foreach(var p in raw.Distinct().Where(p=>p.Mask!=0))
            {
                var decision=InterlevelPolicy(d,rule.RouteMap,p.Network,p.Mask);int metric=decision.Metric??rule.Metric;
                if(decision.Permit&&metric>=0&&metric<=(d.Cli.RoutingFeatures.Isis.WideMetrics?16777214:63))yield return new(p.Network,p.Mask,metric){External=true, SourceProtocol=rule.Protocol};
            }
        }
        static uint Ip(string text){TopologyStaticRouting.ParseIp(text,out uint x);return x;}
    }
    internal static IEnumerable<string> RedistributionAdvertisements(TopologyDevice device, NetworkTopologyData topology)
    {
        var features = device.Cli.RoutingFeatures;
        bool packetMode = PacketEnabled(topology);
        foreach (var process in features.IsisProcesses())
        {
            if (process.Vrf.Length != 0 || process.Imports.Count == 0 ||
                (!packetMode && process != features.Isis) || !Info(device, out var info, process)) continue;
            foreach (string level in new[] { "L1", "L2" })
            {
                if (level == "L1" ? !info.Level1 : !info.Level2) continue;
                foreach (var route in Imported(device, topology, level, process))
                    if (route.SourceProtocol is "ospf" or "eigrp" or "rip" or "bgp")
                        yield return $"{route.SourceProtocol.ToUpperInvariant()} -> IS-IS " +
                            $"{TopologyStaticRouting.Format(route.Network)}/{System.Numerics.BitOperations.PopCount(route.Mask)} " +
                            $"process {process.Tag} {level} metric {route.Metric}";
            }
        }
    }

    private static void ObserveAdvanced(NetworkTopologyData t)
    {
        var r=Advanced.GetOrCreateValue(t);var current=new Dictionary<string,string>();
        foreach(var d in t.Devices.Where(d=>Info(d,out _)))
        {
            var s=d.Cli.RoutingFeatures.Isis;current[d.Id+"|overload"]=$"overload bit {(s.Overload?"SET; excluded from transit SPF":"CLEAR; transit SPF eligible")}";
            foreach(var x in s.Summaries)current[d.Id+"|summary|"+x.Network+"|"+x.Level]=$"summary {x.Network}/{System.Numerics.BitOperations.PopCount(Mask(x.Mask))} {x.Level} {(SummaryActive(d,t,x)?"ACTIVE":"WITHDRAWN (no contributor)")}";
            foreach(string level in new[]{"L1","L2"})foreach(var x in Imported(d,t,level))current[d.Id+"|import|"+level+"|"+x.Network+"|"+x.Mask]=$"redistributed IPv4 {TopologyStaticRouting.Format(x.Network)}/{System.Numerics.BitOperations.PopCount(x.Mask)} into {level}; metric {x.Metric}; filtered source import";
        }
        foreach(var x in current)if(!r.Observations.TryGetValue(x.Key,out var old)||old!=x.Value){var d=t.Devices.First(d=>x.Key.StartsWith(d.Id+"|",StringComparison.Ordinal));ProtocolEventJournal.Record(t,d,"IS-IS",x.Value+"; simulated");}
        foreach(var x in r.Observations.Where(x=>!current.ContainsKey(x.Key))){var d=t.Devices.FirstOrDefault(d=>x.Key.StartsWith(d.Id+"|",StringComparison.Ordinal));if(d!=null)ProtocolEventJournal.Record(t,d,"IS-IS","advanced observation WITHDRAWN: "+x.Value+"; simulated");}
        r.Observations=current;
    }
}
