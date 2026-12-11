using System;
using System.Collections.Generic;
using System.Linq;

namespace CertExamStudio_V2._0
{
    // Logical 802.1Q forwarding. Tags are metadata, never constructed Ethernet bytes.
    internal static class TopologyVlans
    {
        private static readonly System.Runtime.CompilerServices.ConditionalWeakTable<TopologyCliState,
            Dictionary<(int Vlan, ulong Mac), (string Port, long Seen)>> MacTables = new();

        private static void AgeMacTable(Dictionary<(int Vlan, ulong Mac), (string Port, long Seen)> table,
            TopologyDevice device, long now)
        {
            foreach (var row in table.Where(row => now - row.Value.Seen >= 300_000 ||
                !TopologyLinkRuntime.AdministrativeUp(device, row.Value.Port) ||
                !Member(device, row.Value.Port, row.Key.Vlan)).ToArray())
                table.Remove(row.Key);
        }

        internal static void LearnMac(TopologyDevice device, string port, int vlan, ulong mac)
        {
            if (!Switch(device) || vlan < 1 || mac == 0 || ((mac >> 40) & 1) != 0 || !Member(device, port, vlan)) return;
            var table = MacTables.GetOrCreateValue(device.Cli);
            lock (table)
            {
                long now = Environment.TickCount64;
                var key = (vlan, mac);
                if (table.Count >= 4096 && !table.ContainsKey(key))
                {
                    AgeMacTable(table, device, now);
                    if (table.Count >= 4096) table.Remove(table.MinBy(row => row.Value.Seen).Key);
                }
                table[key] = (port, now);
            }
        }

        internal static string ShowMacTable(TopologyDevice device, NetworkTopologyData? topology, int? vlan, string? port, bool countOnly)
        {
            var rows = new List<string>();
            if (MacTables.TryGetValue(device.Cli, out var table))
            {
                lock (table)
                {
                    AgeMacTable(table, device, Environment.TickCount64);
                    foreach (var row in table.OrderBy(row => row.Key.Vlan).ThenBy(row => row.Key.Mac))
                    {
                        if ((vlan.HasValue && row.Key.Vlan != vlan.Value) ||
                            (port != null && !row.Value.Port.Equals(port, StringComparison.OrdinalIgnoreCase)) ||
                            (topology != null && !TopologyLinkRuntime.IsOperational(topology, device, row.Value.Port))) continue;
                        rows.Add($"{row.Key.Vlan,4}    {TopologyMacRule.Mac(row.Key.Mac),-15} DYNAMIC     {row.Value.Port}");
                    }
                }
            }
            if (countOnly) return $"Total Mac Addresses for this criterion: {rows.Count}";
            return "          Mac Address Table\nVlan    Mac Address     Type        Ports\n" +
                string.Join("\n", rows.Append($"Total Mac Addresses for this criterion: {rows.Count}"));
        }

        internal static bool Switch(TopologyDevice d) => d.Kind is "Switch" or "Layer3Switch";
        internal static string Parent(string port) => port.Contains('.') ? port[..port.IndexOf('.')] : port;
        internal static bool Subinterface(string port) => port.Contains('.');
        internal static bool Allows(TopologyCliInterface c,int vlan) =>
            c.TrunkAllowedVlans==null || c.TrunkAllowedVlans.Contains(vlan);
        internal static bool Member(TopologyDevice d,string port,int vlan)
        {
            var c=d.Cli.Running.GetValueOrDefault(port);
            if(c?.RoutedPort==true)return false;
            return c?.Trunk==true ? d.Cli.Vlans.ContainsKey(vlan)&&Allows(c,vlan) : (c?.AccessVlan??1)==vlan;
        }
        internal static bool SviUp(NetworkTopologyData t,TopologyDevice d,string port) =>
            port.StartsWith("Vlan",StringComparison.OrdinalIgnoreCase)&&int.TryParse(port[4..],out int v)&&
            d.Cli.Vlans.ContainsKey(v)&&d.Cli.Running.GetValueOrDefault(port)?.AdminUp==true&&
            d.Interfaces.Any(p=>Member(d,p,v)&&TopologyLinkRuntime.IsOperational(t,d,p));
        internal sealed record Edge(TopologyDevice From,string FromPort,TopologyDevice To,string ToPort,int Tag,int Vlan);
        private sealed record State(TopologyDevice Device,string Port,int Tag,List<Edge>? Path);
        // Reusable only during a synchronous discovery pass. Link state and STP
        // transitions are sampled again when the next pass begins.
        internal sealed class ForwardingSnapshot(NetworkTopologyData topology)
        {
            private TopologyEtherChannel? _channels;
            private TopologySpanningTree? _tree;
            private readonly Dictionary<(string Device, string Port), List<(TopologyLink Cable, bool From)>> _cables = new();
            private bool _indexed;

            internal TopologyEtherChannel Channels => _channels ??= TopologyEtherChannel.Compute(topology);
            internal TopologySpanningTree Tree => _tree ??= TopologySpanningTree.Compute(topology, Channels);

            internal IEnumerable<(TopologyLink Cable, bool From)> Cables(TopologyDevice device, string port)
            {
                if (!_indexed)
                {
                    foreach (var cable in topology.Links.Where(Channels.Carries))
                    {
                        Add(cable.FromId, cable.FromInterface, cable, true);
                        if (cable.FromId != cable.ToId || !cable.FromInterface.Equals(cable.ToInterface, StringComparison.OrdinalIgnoreCase))
                            Add(cable.ToId, cable.ToInterface, cable, false);
                    }
                    _indexed = true;
                }
                return _cables.TryGetValue((device.Id, port.ToUpperInvariant()), out var cables) ? cables : [];
            }

            private void Add(string device, string port, TopologyLink cable, bool from)
            {
                var key = (device, port.ToUpperInvariant());
                if (!_cables.TryGetValue(key, out var cables))
                    _cables.Add(key, cables = new());
                cables.Add((cable, from));
            }
        }

        internal static List<Edge>? Path(NetworkTopologyData t,TopologyDevice source,string sourcePort,TopologyDevice target,string targetPort,bool wiredOnly=false,
            ForwardingSnapshot? forwarding=null)
        {
            if(!TopologyLinkRuntime.AdministrativeUp(source,sourcePort)||!TopologyLinkRuntime.AdministrativeUp(target,targetPort))return null;
            forwarding ??= new ForwardingSnapshot(t);
            if (TopologyEtherChannel.GroupNumber(sourcePort, out _) || TopologyEtherChannel.GroupNumber(targetPort, out _))
                return forwarding.Channels.RoutedPath(source, sourcePort, target, targetPort);
            return Trace(t, source, sourcePort, wiredOnly, forwarding, targetPort,
                (device, port) => TopologyWireless.AccessPoint(device)
                    ? device == target && port == targetPort
                    : device.Id == target.Id && port.Equals(targetPort, StringComparison.OrdinalIgnoreCase));
        }

        internal static HashSet<(string Device, string Port)> ReachablePorts(NetworkTopologyData topology,
            TopologyDevice source, string sourcePort, ForwardingSnapshot forwarding)
        {
            var reachable = new HashSet<(string Device, string Port)>();
            if (TopologyLinkRuntime.AdministrativeUp(source, sourcePort))
                Trace(topology, source, sourcePort, false, forwarding, null, (device, port) =>
                {
                    reachable.Add(ReachabilityKey(device, port));
                    return false;
                });
            return reachable;
        }

        internal static (string Device, string Port) ReachabilityKey(TopologyDevice device, string port) =>
            (device.Id, TopologyWireless.AccessPoint(device) ? port : port.ToUpperInvariant());

        private static List<Edge>? Trace(NetworkTopologyData t, TopologyDevice source, string sourcePort,
            bool wiredOnly, ForwardingSnapshot forwarding, string? targetPort, Func<TopologyDevice, string, bool> accept)
        {
            var tree=forwarding.Tree;
            var queue=new Queue<State>();var seen=new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            List<Edge>? Extend(List<Edge>? path, TopologyDevice from, string fromPort, TopologyDevice to, string toPort, int tag, int vlan)
                => path == null ? null : new List<Edge>(path) { new(from, fromPort, to, toPort, tag, vlan) };

            void Send(TopologyDevice d,string p,int tag,int vlan,List<Edge>? path)
            {
                if(!TopologyLinkRuntime.AdministrativeUp(d,p))return;
                if (TopologyWireless.WirelessPort(p))
                {
                    if (wiredOnly || tag != 0) return;
                    foreach (var (peer, peerPort) in TopologyWireless.Peers(t, d, p))
                        queue.Enqueue(new(peer, peerPort, 0, Extend(path, d, p, peer, peerPort, 0, vlan == 0 ? 1 : vlan)));
                    return;
                }
                foreach(var (l, from) in forwarding.Cables(d, p))
                {
                    string id = from ? l.ToId : l.FromId;
                    string rp = from ? l.ToInterface : l.FromInterface;
                    var peer=t.Devices.FirstOrDefault(x=>x.Id==id);
                    if(peer==null||TopologyWireless.WirelessPort(rp)||!TopologyLinkRuntime.IsCableOperational(l,d,p,peer,rp)||!TopologyLocalSpan.ForwardingPorts(d,p,peer,rp)||!TopologyDot1x.Allows(l,d,p,peer,rp))continue;
                    int observedVlan=vlan;
                    if(vlan==0){var pc=peer.Cli.Running.GetValueOrDefault(rp);observedVlan=tag>0?tag:Switch(peer)?(pc?.Trunk==true?pc.TrunkNativeVlan:pc?.AccessVlan??1):1;}
                    var next=Extend(path,d,p,peer,rp,tag,observedVlan);
                    queue.Enqueue(new(peer,rp,tag,next));
                }
            }
            List<Edge>? found=null;
            void Bridge(TopologyDevice d,int vlan,string ingress,List<Edge>? path)
            {
                string svi = "Vlan" + vlan;
                if (targetPort == null ? SviUp(t, d, svi) && accept(d, svi) :
                    accept(d, svi) && SviUp(t, d, targetPort)) found = path;
                foreach(string p in d.Interfaces.Where(p=>!p.Equals(ingress,StringComparison.OrdinalIgnoreCase)))
                {
                    if ((!Member(d,p,vlan) && d.Cli.Running.GetValueOrDefault(p)?.VoiceVlan != vlan) || !tree.Forwards(d,p,vlan)) continue;
                    var c=d.Cli.Running.GetValueOrDefault(p);
                    if (c?.Trunk != true && c?.VoiceVlan == vlan && d.Cli.Vlans.ContainsKey(vlan)) Send(d,p,vlan,vlan,path);
                    if (Member(d,p,vlan)) Send(d,p,c?.Trunk==true&&c.TrunkNativeVlan!=vlan?vlan:0,vlan,path);
                }
            }
            List<Edge>? initialPath = targetPort == null ? null : new();
            if(Switch(source)&&sourcePort.StartsWith("Vlan",StringComparison.OrdinalIgnoreCase))
            {if(!SviUp(t,source,sourcePort))return null;Bridge(source,int.Parse(sourcePort[4..]),"",initialPath);}
            else if(Subinterface(sourcePort))
            {
                var c=source.Cli.Running.GetValueOrDefault(sourcePort);
                if(c?.Dot1qVlan==null||!TopologyLinkRuntime.AdministrativeUp(source,Parent(sourcePort)))return null;
                Send(source,Parent(sourcePort),c.Dot1qNative?0:c.Dot1qVlan.Value,c.Dot1qVlan.Value,initialPath);
            }
            else if (source.Kind == "IPPhone" && TopologyVoice.VoiceTag(t, source) is > 0 and var voiceTag)
                Send(source,sourcePort,voiceTag,voiceTag,initialPath);
            else Send(source,sourcePort,0,0,initialPath);
            while(queue.Count>0&&found==null)
            {
                var s=queue.Dequeue();var d=s.Device;
                if(!seen.Add(d.Id+"|"+s.Port+"|"+s.Tag))continue;
                if(Switch(d) && d.Cli.Running.GetValueOrDefault(s.Port)?.RoutedPort!=true)
                {
                    var c=d.Cli.Running.GetValueOrDefault(s.Port);
                    int vlan=c?.Trunk==true?(s.Tag==0?c.TrunkNativeVlan:s.Tag):(s.Tag==0?(c?.AccessVlan??1):-1);
                    bool voice = c is { Trunk: false, VoiceVlan: > 0 } && s.Tag == c.VoiceVlan && d.Cli.Vlans.ContainsKey(s.Tag);
                    if (voice) vlan = s.Tag;
                    if (vlan < 1 || (!voice && !Member(d,s.Port,vlan)) || !tree.Forwards(d,s.Port,vlan)) continue;
                    if(s.Tag==0&&accept(d,s.Port))return s.Path;
                    Bridge(d,vlan,s.Port,s.Path);
                }
                else if (TopologyWireless.AccessPoint(d))
                {
                    if (s.Tag != 0) continue;
                    if (accept(d, s.Port)) return s.Path;
                    if (wiredOnly) continue;
                    if (d.Cli.WirelessControllerAddress.Length == 0)
                    {
                        if (s.Port == TopologyWireless.Uplink) Send(d, TopologyWireless.Radio, 0, 0, s.Path);
                        else if (s.Port == TopologyWireless.Radio) Send(d, TopologyWireless.Uplink, 0, 0, s.Path);
                    }
                    else if (s.Port == TopologyWireless.Radio && TopologyWirelessController.JoinedController(t, d) is { } controller)
                    {
                        int vlan = controller.Cli.WirelessController.ClientVlan;
                        if (vlan is < 1 or > 4094) continue;
                        var tunnelPath = Extend(s.Path, d, TopologyWirelessController.Tunnel,
                            controller, TopologyWirelessController.Tunnel, 0, vlan);
                        Send(controller, TopologyWireless.Uplink, vlan, vlan, tunnelPath);
                    }
                }
                else if (!wiredOnly && TopologyWirelessController.Supported(d) &&
                    s.Port == TopologyWireless.Uplink && s.Tag > 0 && s.Tag == d.Cli.WirelessController.ClientVlan)
                {
                    foreach (var ap in t.Devices.Where(ap => TopologyWirelessController.JoinedController(t, ap) == d))
                    {
                        var tunnelPath = Extend(s.Path, d, TopologyWirelessController.Tunnel,
                            ap, TopologyWirelessController.Tunnel, 0, s.Tag);
                        Send(ap, TopologyWireless.Radio, 0, s.Tag, tunnelPath);
                    }
                }
                else
                {
                    if (s.Tag == (d.Kind == "IPPhone" ? TopologyVoice.VoiceTag(t, d) : 0) && accept(d, s.Port)) return s.Path;
                    if (targetPort != null)
                    {
                        if (Subinterface(targetPort) && Parent(targetPort).Equals(s.Port, StringComparison.OrdinalIgnoreCase) &&
                            d.Cli.Running.TryGetValue(targetPort, out var config) && config.Dot1qVlan.HasValue &&
                            (config.Dot1qNative ? s.Tag == 0 : s.Tag == config.Dot1qVlan.Value) &&
                            accept(d, targetPort)) return s.Path;
                        continue;
                    }
                    foreach (var (port, config) in d.Cli.Running)
                    {
                        if (config.Dot1qVlan.HasValue && Subinterface(port) &&
                            Parent(port).Equals(s.Port, StringComparison.OrdinalIgnoreCase) &&
                            (config.Dot1qNative ? s.Tag == 0 : s.Tag == config.Dot1qVlan.Value) &&
                            accept(d, port)) return s.Path;
                    }
                }
            }
            return found;
        }
        internal static void Observe(NetworkTopologyData t,List<Edge> path,string protocol,string sourceIp,string destinationIp,string description,long probe=0)
        {
            if (!SimulatedSpanJournal.Observing(t)) return;
            foreach(var e in path)
                SimulatedSpanJournal.Observe(t,e.From,e.FromPort,e.To,e.ToPort,protocol,sourceIp,destinationIp,
                    description + (e.Vlan == 0 ? "; routed port-channel member, untagged" : TopologyWireless.WirelessPort(e.FromPort) ? "; associated Wi-Fi link" :
                        e.FromPort == TopologyWirelessController.Tunnel ? $"; CAPWAP data tunnel; client VLAN {e.Vlan}" :
                        $"; VLAN {e.Vlan}; " + (e.Tag == 0 ? "untagged" : "802.1Q tag " + e.Tag)) + " (synthetic)", probe);
        }
    }

    // A bundle uses one deterministic carrier in the simulator. Other negotiated
    // members are available for failover and never create extra STP edges.
    internal sealed class TopologyEtherChannel
    {
        private readonly HashSet<TopologyLink> _excluded = new();
        private readonly HashSet<TopologyLink> _bundled = new();
        private readonly HashSet<TopologyLink> _selected = new();
        private readonly Dictionary<(string Device, string Port), string> _issues = new();

        internal bool Carries(TopologyLink link) => !_excluded.Contains(link) || _selected.Contains(link);

        internal static bool GroupNumber(string port, out int group)
        {
            group = 0;
            string? value = port.StartsWith("Port-channel", StringComparison.OrdinalIgnoreCase) ? port[12..] :
                port.StartsWith("Po", StringComparison.OrdinalIgnoreCase) ? port[2..] : null;
            return int.TryParse(value, out group) && group is >= 1 and <= 48;
        }

        private static string Protocol(string mode) => mode switch
        {
            "active" or "passive" => "LACP",
            "desirable" or "auto" => "PAgP",
            "on" => "Static",
            _ => "Unknown"
        };

        private static string? PortMismatch(TopologyCliInterface a, TopologyCliInterface b)
        {
            if (a.RoutedPort != b.RoutedPort) return "Layer 2/Layer 3 mode mismatch";
            if (a.RoutedPort) return null;
            if (a.Trunk != b.Trunk) return "access/trunk mode mismatch";
            if (!a.Trunk) return a.AccessVlan == b.AccessVlan ? null : "access VLAN mismatch";
            if (a.TrunkNativeVlan != b.TrunkNativeVlan) return "native VLAN mismatch";
            if (a.TrunkAllowedVlans == null ? b.TrunkAllowedVlans != null :
                b.TrunkAllowedVlans == null || !a.TrunkAllowedVlans.ToHashSet().SetEquals(b.TrunkAllowedVlans))
                return "allowed VLAN mismatch";
            return null;
        }

        private static string? LocalIssue(TopologyDevice device, TopologyCliInterface member)
        {
            if (device.Cli.Running.TryGetValue("Port-channel" + member.ChannelGroup, out var aggregate))
            {
                if (!aggregate.AdminUp) return "port channel is administratively down";
                if (aggregate.RoutedPort != member.RoutedPort) return "member mode differs from port channel";
            }
            else if (member.RoutedPort) return "routed port channel is missing";

            foreach (var peer in device.Cli.Running.Values.Where(port => port.ChannelGroup == member.ChannelGroup))
            {
                if (Protocol(peer.ChannelMode) != Protocol(member.ChannelMode)) return "local members use different protocols";
                if (PortMismatch(member, peer) is string mismatch) return "local members: " + mismatch;
            }
            return null;
        }

        internal static TopologyEtherChannel Compute(NetworkTopologyData topology)
        {
            var result = new TopologyEtherChannel();
            var switches = topology.Devices.Where(TopologyVlans.Switch).ToDictionary(device => device.Id);
            var candidates = new List<(TopologyLink Link, string Left, int LeftGroup, string Right, int RightGroup)>();
            void Reject(TopologyLink link, string reason)
            {
                result._issues[(link.FromId, link.FromInterface)] = reason;
                result._issues[(link.ToId, link.ToInterface)] = reason;
            }

            foreach (var link in topology.Links)
            {
                switches.TryGetValue(link.FromId, out var left);
                switches.TryGetValue(link.ToId, out var right);
                var a = left?.Cli.Running.GetValueOrDefault(link.FromInterface);
                var b = right?.Cli.Running.GetValueOrDefault(link.ToInterface);
                if ((a?.ChannelGroup ?? 0) == 0 && (b?.ChannelGroup ?? 0) == 0) continue;
                result._excluded.Add(link);
                if (a == null || b == null || a.ChannelGroup == 0 || b.ChannelGroup == 0 || left == right)
                {
                    Reject(link, "peer port is not in a channel group");
                    continue;
                }
                if (!TopologyLinkRuntime.IsUp(left!, link.FromInterface, right!, link.ToInterface))
                {
                    Reject(link, "member link is down");
                    continue;
                }
                string? issue = PortMismatch(a, b) ?? LocalIssue(left!, a) ?? LocalIssue(right!, b);
                if (issue == null && Protocol(a.ChannelMode) != Protocol(b.ChannelMode))
                    issue = "channel protocol mismatch";
                bool negotiates = (a.ChannelMode, b.ChannelMode) is ("on", "on") or
                    ("active", "active" or "passive") or ("passive", "active") or
                    ("desirable", "desirable" or "auto") or ("auto", "desirable");
                if (issue != null || !negotiates)
                {
                    Reject(link, issue ?? $"neither peer initiates negotiation ({a.ChannelMode}/{b.ChannelMode})");
                    continue;
                }
                candidates.Add(string.CompareOrdinal(link.FromId, link.ToId) < 0
                    ? (link, link.FromId, a.ChannelGroup, link.ToId, b.ChannelGroup)
                    : (link, link.ToId, b.ChannelGroup, link.FromId, a.ChannelGroup));
            }
            var bundles = candidates.GroupBy(c => (c.Left, c.LeftGroup, c.Right, c.RightGroup)).ToArray();
            var counts = bundles.SelectMany(g => new[] { (g.Key.Left, g.Key.LeftGroup), (g.Key.Right, g.Key.RightGroup) })
                .GroupBy(key => key).ToDictionary(group => group.Key, group => group.Count());
            foreach (var bundle in bundles)
            {
                if (counts[(bundle.Key.Left, bundle.Key.LeftGroup)] != 1 || counts[(bundle.Key.Right, bundle.Key.RightGroup)] != 1)
                {
                    foreach (var member in bundle) Reject(member.Link, "members terminate in different peer groups");
                    continue;
                }
                foreach (var member in bundle) result._bundled.Add(member.Link);
                result._selected.Add(bundle.OrderBy(member => member.Link.Id, StringComparer.Ordinal).First().Link);
            }
            return result;
        }

        private static string? MemberPort(TopologyLink link, TopologyDevice device) =>
            link.FromId == device.Id ? link.FromInterface : link.ToId == device.Id ? link.ToInterface : null;

        private static int Group(TopologyLink link, TopologyDevice device) =>
            MemberPort(link, device) is string port ? device.Cli.Running.GetValueOrDefault(port)?.ChannelGroup ?? 0 : 0;

        internal bool Up(TopologyDevice device, int group) => _selected.Any(link => Group(link, device) == group);

        internal List<TopologyVlans.Edge>? RoutedPath(TopologyDevice source, string sourcePort, TopologyDevice target, string targetPort)
        {
            if (!GroupNumber(sourcePort, out int left) || !GroupNumber(targetPort, out int right) ||
                source.Cli.Running.GetValueOrDefault(sourcePort)?.RoutedPort != true ||
                target.Cli.Running.GetValueOrDefault(targetPort)?.RoutedPort != true) return null;
            var link = _selected.FirstOrDefault(member => Group(member, source) == left && Group(member, target) == right);
            return link == null ? null : new() { new(source, MemberPort(link, source)!, target, MemberPort(link, target)!, 0, 0) };
        }

        internal string Show(TopologyDevice device, bool detail = false, int requestedGroup = 0)
        {
            var lines = new List<string> { "Group  Port-channel  Protocol  Member ports (P = bundled, s = suspended)" };
            foreach (var group in device.Cli.Running.Where(p => p.Value.ChannelGroup > 0 &&
                (requestedGroup == 0 || p.Value.ChannelGroup == requestedGroup)).GroupBy(p => p.Value.ChannelGroup).OrderBy(g => g.Key))
            {
                string layer = group.All(port => port.Value.RoutedPort) ? "R" : "S";
                var members = group.OrderBy(port => port.Key, StringComparer.OrdinalIgnoreCase).Select(port => (
                    port.Key, Bundled: _bundled.Any(link => MemberPort(link, device) == port.Key))).ToArray();
                var protocols = group.Select(port => Protocol(port.Value.ChannelMode)).Distinct();
                lines.Add($"{group.Key,-6} Po{group.Key}({layer}{(Up(device, group.Key) ? "U" : "D")})       " +
                    $"{string.Join("/", protocols),-9} {string.Join(" ", members.Select(port => TopologySpanningTree.PortLabel(port.Key) + (port.Bundled ? "(P)" : "(s)")))}");
                if (detail)
                    foreach (var port in members)
                    {
                        string reason = port.Bundled ? "bundled" : _issues.GetValueOrDefault((device.Id, port.Key), "no connected peer");
                        lines.Add($"  {port.Key}: {reason}");
                    }
            }
            return string.Join("\n", lines);
        }
    }

    // VLAN 1 point-to-point spanning-tree topology model.
    internal sealed class TopologySpanningTree
    {
        private sealed record Port(TopologyDevice Device,string Name);
        private sealed record Cable(string Id,Port A,Port B);
        private sealed record Route(TopologyDevice Root,int Cost,Port? RootPort);
        private readonly Dictionary<TopologyDevice,Route> _routes=new();
        private readonly HashSet<Port> _alternate=new();
        private readonly List<Cable> _cables=new();
        private readonly HashSet<Port> _rootInconsistent = new();
        private readonly Dictionary<int, TopologySpanningTree> _otherVlans = new();
        private NetworkTopologyData? _topology;
        private TopologyEtherChannel? _channels;
        private int _vlan = 1;
        private bool _hasRapidSwitch;
        private TopologyMstSettings? _mstRegion;
        private bool _mstMixed;

        private const int ForwardDelay=15;
        private sealed class TransitionRuntime
        {
            internal Func<double> Clock=()=>System.Diagnostics.Stopwatch.GetTimestamp()/(double)System.Diagnostics.Stopwatch.Frequency;
            internal Dictionary<int, Dictionary<(string Cable,Port Local,Port Peer,int LocalBoot,int PeerBoot),double>> EligibleSince = new();
        }
        private static readonly System.Runtime.CompilerServices.ConditionalWeakTable<NetworkTopologyData,TransitionRuntime> Transitions=new();
        private readonly Dictionary<Port,string> _transitional=new();
        internal static void SetClock(NetworkTopologyData topology,Func<double> clock)
        {
            Transitions.Remove(topology);
            Transitions.GetOrCreateValue(topology).Clock=clock;
        }
        internal string State(TopologyDevice device,string port,int vlan=1)
        {
            if (device.Cli.Running.GetValueOrDefault(port)?.SpanningTreeBpduGuardTripped == true) return "err-disabled";
            if (vlan != 1 && !_hasRapidSwitch) return "forwarding";
            var tree = Instance(vlan > 0 && _mstRegion != null ? -1 - (_mstMixed ? 0 : _mstRegion.Vlans.GetValueOrDefault(vlan)) : vlan);
            var endpoint = new Port(device, port);
            if (tree._rootInconsistent.Contains(endpoint)) return "root-inconsistent";
            return tree._alternate.Contains(endpoint) ? "discarding" : tree._transitional.GetValueOrDefault(endpoint, "forwarding");
        }

        internal bool Forwards(TopologyDevice device,string port,int vlan) => State(device,port,vlan)=="forwarding";

        internal string PortStatus(TopologyDevice device, string port)
        {
            if (!TopologyVlans.Switch(device)) return "";
            if (device.Cli.Running.GetValueOrDefault(port)?.SpanningTreeBpduGuardTripped == true)
                return "BPDU Guard err-disabled";
            return string.Join(", ", ActiveVlans(device).Where(vlan => TopologyVlans.Member(device, port, vlan))
                .Select(vlan => (Vlan: vlan, State: State(device, port, vlan)))
                .Where(status => status.State != "forwarding")
                .Select(status => $"VLAN {status.Vlan} {status.State}"));
        }

        private TopologySpanningTree Instance(int vlan)
        {
            if (_topology == null || vlan == _vlan) return this;
            if (!_otherVlans.TryGetValue(vlan, out var tree))
                _otherVlans[vlan] = tree = Build(_topology, _channels!, vlan, _hasRapidSwitch, _mstRegion, _mstMixed);
            return tree;
        }

        private static bool Disabled(TopologyDevice device, int vlan) =>
            vlan == 1 ? device.Cli.SpanningTreeDisabled : device.Cli.SpanningTreeDisabledVlans.Contains(vlan);

        private static int Priority(TopologyDevice device, int vlan) =>
            vlan < 0 ? device.Cli.RoutingFeatures.Mst.Priorities.GetValueOrDefault(-vlan - 1, 32768) :
            (vlan == 1 ? device.Cli.SpanningTreePriority : device.Cli.SpanningTreeVlanPriorities.GetValueOrDefault(vlan, 32768)) ?? 32768;

        private static bool EdgeEnabled(TopologyDevice device, string port)
        {
            var config = device.Cli.Running.GetValueOrDefault(port);
            return config?.SpanningTreePortFast switch
            {
                "trunk" => true,
                "enable" => config.Trunk != true,
                "disable" => false,
                _ => device.Cli.SpanningTreePortFastDefault && config?.Trunk != true
            };
        }

        internal static void ObserveGuards(NetworkTopologyData topology)
        {
            var guarded = topology.Devices.Where(device => TopologyVlans.Switch(device) && TopologyDevicePower.Ready(device) &&
                (device.Cli.SpanningTreeBpduGuardDefault || device.Cli.Running.Values.Any(port => port.SpanningTreeBpduGuard == true)))
                .ToDictionary(device => device.Id);
            if (guarded.Count == 0) return;
            var devices = topology.Devices.Where(TopologyVlans.Switch).ToDictionary(device => device.Id);
            var violations = new List<(TopologyDevice Device, string Port)>();
            foreach (var link in topology.Links)
            {
                Check(link.FromId, link.FromInterface, link.ToId, link.ToInterface);
                Check(link.ToId, link.ToInterface, link.FromId, link.FromInterface);
            }
            foreach (var (device, port) in violations.Distinct())
            {
                var config = device.Cli.Running[port];
                if (config.SpanningTreeBpduGuardTripped) continue;
                config.SpanningTreeBpduGuardTripped = true;
                var runtime = Observations.GetOrCreateValue(topology);
                string message = $"*{TopologyTimeSync.SyslogTimestamp(topology, device)}: %SPANTREE-2-BLOCK_BPDUGUARD: Received BPDU on {PortLabel(port)}; port err-disabled.";
                Record(topology, runtime, device, message);
            }

            void Check(string localId, string localPort, string peerId, string peerPort)
            {
                if (!guarded.TryGetValue(localId, out var local) || !devices.TryGetValue(peerId, out var peer) ||
                    !TopologyDevicePower.Ready(peer) || !TopologyLinkRuntime.IsUp(local, localPort, peer, peerPort)) return;
                var config = local.Cli.Running.GetValueOrDefault(localPort);
                if (config == null || config.RoutedPort ||
                    !(config.SpanningTreeBpduGuard ?? (local.Cli.SpanningTreeBpduGuardDefault && EdgeEnabled(local, localPort)))) return;
                var vlans = peer.Cli.Vlans.Keys.Append(1);
                if (vlans.Any(vlan => !Disabled(peer, vlan) && TopologyVlans.Member(peer, peerPort, vlan) &&
                    TopologyVlans.Member(local, localPort, vlan))) violations.Add((local, localPort));
            }
        }

        internal static bool Legacy2960(TopologyDevice device) => device.ComponentModel=="Cisco2960";
        private static int PortCost(Port port) => port.Name.StartsWith("FastEthernet",StringComparison.OrdinalIgnoreCase)
            ? (Legacy2960(port.Device)?19:200000) : (Legacy2960(port.Device)?4:20000);
        private static int PortNumber(Port port) => port.Device.Interfaces.IndexOf(port.Name)+1;
        internal static string PortLabel(string port) => port.Replace("FastEthernet","Fa",StringComparison.OrdinalIgnoreCase)
            .Replace("GigabitEthernet","Gi",StringComparison.OrdinalIgnoreCase).Replace("Ethernet","Eth",StringComparison.OrdinalIgnoreCase);
        private static string BridgeAddress(TopologyDevice device) => string.Join(".",
            new string(device.BaseMacAddress.Where(Uri.IsHexDigit).ToArray()).Chunk(4).Select(c=>new string(c))).ToLowerInvariant();

        internal static TopologySpanningTree Compute(NetworkTopologyData? topology,TopologyEtherChannel? channels=null)
        {
            if (topology == null) return new TopologySpanningTree();
            ObserveGuards(topology);
            bool rapid = topology.Devices.Any(device => TopologyVlans.Switch(device) && device.Cli.SpanningTreeRapid);
            var switches = topology.Devices.Where(TopologyVlans.Switch).ToArray();
            var mst = switches.Select(d => d.Cli.RoutingFeatures.Mst).FirstOrDefault(config => config.Enabled);
            bool mixed = mst != null && switches.Any(d => !mst.Matches(d.Cli.RoutingFeatures.Mst));
            return Build(topology, channels ?? TopologyEtherChannel.Compute(topology), mst == null ? 1 : -1, rapid || mst != null, mst, mixed);
        }

        private static TopologySpanningTree Build(NetworkTopologyData topology, TopologyEtherChannel channels, int vlan, bool rapid, TopologyMstSettings? mst, bool mixed)
        {
            var tree = new TopologySpanningTree { _topology = topology, _channels = channels, _vlan = vlan, _hasRapidSwitch = rapid, _mstRegion = mst, _mstMixed = mixed };
            var runtime = Transitions.GetOrCreateValue(topology);
            var switches=topology.Devices.Where(d=>TopologyVlans.Switch(d)&&(vlan < 0 || !Disabled(d,vlan)) &&
                    (vlan <= 1 || d.Cli.Vlans.ContainsKey(vlan))).OrderBy(d=>Priority(d,vlan))
                .ThenBy(d=>d.BaseMacAddress,StringComparer.Ordinal).ThenBy(d=>d.Id,StringComparer.Ordinal).ToArray();
            if (vlan > 1 && !switches.Any(device => device.Cli.SpanningTreeRapid))
            {
                runtime.EligibleSince.Remove(vlan);
                return tree;
            }
            var rank=switches.Select((device,index)=>(device,index)).ToDictionary(x=>x.device,x=>x.index);
            var ports=switches.ToDictionary(d=>d.Id,d=>d);
            var neighbors=switches.ToDictionary(d=>d,d=>new List<(Port Local,Port Peer)>());
            bool CarriesInstance(TopologyDevice d, string port)
            {
                if (vlan >= 0) return TopologyVlans.Member(d, port, vlan);
                var config = d.Cli.Running.GetValueOrDefault(port);
                if (config?.RoutedPort == true) return false;
                return config?.Trunk == true || mixed || mst!.Vlans.GetValueOrDefault(config?.AccessVlan ?? 1) == -vlan - 1 ||
                    (config?.VoiceVlan > 0 && mst!.Vlans.GetValueOrDefault(config.VoiceVlan) == -vlan - 1);
            }
            bool Tagged(TopologyDevice d,string port) =>
                d.Cli.Running.GetValueOrDefault(port) is {Trunk:true} config && config.TrunkNativeVlan != vlan;
            foreach(var link in topology.Links.Where(channels.Carries))
            {
                if(!ports.TryGetValue(link.FromId,out var a)||!ports.TryGetValue(link.ToId,out var b)||
                    !CarriesInstance(a,link.FromInterface)||!CarriesInstance(b,link.ToInterface)||
                    !TopologyLinkRuntime.IsUp(a,link.FromInterface,b,link.ToInterface)||
                    (vlan >= 0 && Tagged(a,link.FromInterface)!=Tagged(b,link.ToInterface)))continue;
                var left=new Port(a,link.FromInterface);
                var right=new Port(b,link.ToInterface);
                tree._cables.Add(new(link.Id,left,right));
                neighbors[a].Add((left,right));
                neighbors[b].Add((right,left));
            }

            while (true)
            {
                tree._routes.Clear();
                tree._alternate.Clear();
                foreach(var root in switches)
                {
                    if(tree._routes.ContainsKey(root))continue;
                    tree._routes.Add(root,new(root,0,null));
                    var pending=new PriorityQueue<TopologyDevice,int>();
                    pending.Enqueue(root,0);
                    while(pending.TryDequeue(out var device,out int cost))
                    {
                        if(tree._routes[device].Cost!=cost)continue;
                        foreach(var (_,peer) in neighbors[device])
                        {
                            int candidate=cost+PortCost(peer);
                            if(tree._routes.TryGetValue(peer.Device,out var current)&&current.Cost<=candidate)continue;
                            tree._routes[peer.Device]=new(root,candidate,null);
                            pending.Enqueue(peer.Device,candidate);
                        }
                    }
                }
                foreach(var device in switches)
                {
                    var route=tree._routes[device];
                    if(route.Cost==0)continue;
                    var best=neighbors[device].Where(n=>tree._routes[n.Peer.Device].Cost+PortCost(n.Local)==route.Cost)
                        .OrderBy(n=>rank[n.Peer.Device]).ThenBy(n=>PortNumber(n.Peer)).ThenBy(n=>PortNumber(n.Local)).First();
                    tree._routes[device]=route with {RootPort=best.Local};
                }
                var restricted = new List<Cable>();
                foreach(var cable in tree._cables)
                {
                    var a=tree._routes[cable.A.Device];
                    var b=tree._routes[cable.B.Device];
                    int comparison=(a.Cost,rank[cable.A.Device]).CompareTo((b.Cost,rank[cable.B.Device]));
                    var loser=(comparison<0||comparison==0&&PortNumber(cable.A)<PortNumber(cable.B))?cable.B:cable.A;
                    if (loser.Device.Cli.Running.GetValueOrDefault(loser.Name)?.SpanningTreeRootGuard == true)
                    {
                        tree._rootInconsistent.Add(loser);
                        restricted.Add(cable);
                    }
                    else if(tree._routes[loser.Device].RootPort!=loser)tree._alternate.Add(loser);
                }
                if (restricted.Count == 0) break;
                foreach (var cable in restricted)
                {
                    tree._cables.Remove(cable);
                    neighbors[cable.A.Device].Remove((cable.A, cable.B));
                    neighbors[cable.B.Device].Remove((cable.B, cable.A));
                }
            }
            var active=new Dictionary<(string Cable,Port Local,Port Peer,int LocalBoot,int PeerBoot),double>();
            double now=runtime.Clock();
            var previous = runtime.EligibleSince.GetValueOrDefault(vlan);
            foreach(var cable in tree._cables)
            {
                if ((vlan < 0 && !mixed) || (cable.A.Device.Cli.SpanningTreeRapid && cable.B.Device.Cli.SpanningTreeRapid)) continue;
                foreach(var (local,peer) in new[]{(cable.A,cable.B),(cable.B,cable.A)})
                {
                    if(tree._alternate.Contains(local))continue;
                    int localGroup=local.Device.Cli.Running.GetValueOrDefault(local.Name)?.ChannelGroup??0;
                    int peerGroup=peer.Device.Cli.Running.GetValueOrDefault(peer.Name)?.ChannelGroup??0;
                    var key=localGroup>0
                        ? ("bundle",new Port(local.Device,"Po"+localGroup),new Port(peer.Device,"Po"+peerGroup),local.Device.PowerGeneration,peer.Device.PowerGeneration)
                        : (cable.Id,local,peer,local.Device.PowerGeneration,peer.Device.PowerGeneration);
                    Transition(key, local);
                }
            }
            if (rapid)
            {
                var nonSwitches = topology.Devices.Where(device => !TopologyVlans.Switch(device)).ToDictionary(device => device.Id);
                foreach (var link in topology.Links)
                {
                    if (nonSwitches.TryGetValue(link.ToId, out var right))
                        CheckEdge(link.Id, link.FromId, link.FromInterface, right, link.ToInterface);
                    if (nonSwitches.TryGetValue(link.FromId, out var left))
                        CheckEdge(link.Id, link.ToId, link.ToInterface, left, link.FromInterface);
                }
            }
            runtime.EligibleSince[vlan] = active;
            return tree;

            void CheckEdge(string cable, string localId, string localPort, TopologyDevice peer, string peerPort)
            {
                if (!ports.TryGetValue(localId, out var local) || (!local.Cli.SpanningTreeRapid && !local.Cli.RoutingFeatures.Mst.Enabled) ||
                    !CarriesInstance(local, localPort) ||
                    !TopologyLinkRuntime.IsUp(local, localPort, peer, peerPort) || EdgeEnabled(local, localPort)) return;
                var endpoint = new Port(local, localPort);
                Transition((cable, endpoint, new Port(peer, peerPort), local.PowerGeneration, peer.PowerGeneration), endpoint);
            }

            void Transition((string Cable,Port Local,Port Peer,int LocalBoot,int PeerBoot) key, Port local)
            {
                double since = previous?.GetValueOrDefault(key, now) ?? now;
                active[key] = since;
                double elapsed = now - since;
                if (elapsed < 2 * ForwardDelay)
                    tree._transitional[local] = elapsed < ForwardDelay ? "listening" : "learning";
            }
        }

        internal string ShowMst(NetworkTopologyData? topology, TopologyDevice device, int? selected)
        {
            if (!device.Cli.RoutingFeatures.Mst.Enabled || _mstRegion == null) return "MST is disabled.";
            if (_mstMixed && selected is > 0) return "Region mismatch or mixed STP modes. Only the common tree is active.";
            var instances = selected.HasValue ? new[] { selected.Value } : (_mstMixed ? new[] { 0 } :
                _mstRegion.Vlans.Values.Append(0).Distinct().Order().ToArray());
            return (_mstMixed ? "Region mismatch or mixed STP modes. Showing the common tree.\n" : "") +
                string.Join("\n\n", instances.Select(id => Instance(-id - 1).ShowInstance(topology, device)));
        }

        internal string Show(NetworkTopologyData? topology,TopologyDevice device,int? vlan=null) =>
            _mstRegion != null && device.Cli.RoutingFeatures.Mst.Enabled ? ShowMst(topology, device,
                vlan is int mapped ? (_mstMixed ? 0 : _mstRegion.Vlans.GetValueOrDefault(mapped)) : null) :
            vlan is int selected ? Instance(selected).ShowInstance(topology,device) :
            string.Join("\n\n", ActiveVlans(device).Select(id => Instance(id).ShowInstance(topology,device)));

        internal string ShowInconsistentPorts(TopologyDevice device)
        {
            var rows = ActiveVlans(device).SelectMany(vlan => Instance(vlan)._rootInconsistent
                .Where(port => port.Device == device).Select(port => $"VLAN{vlan:0000}   {PortLabel(port.Name)}   Root Inconsistent")).ToList();
            return "VLAN       Interface   Inconsistency\n" + string.Join("\n", rows) +
                $"\nNumber of inconsistent ports (segments) in the system : {rows.Count}";
        }

        private static IEnumerable<int> ActiveVlans(TopologyDevice device) =>
            device.Cli.SpanningTreeRapid ? device.Cli.Vlans.Keys.Append(1).Distinct().Order() : new[] { 1 };

        private string ShowInstance(NetworkTopologyData? topology,TopologyDevice device)
        {
            int vlan = _vlan;
            if(!_routes.TryGetValue(device,out var route))return $"VLAN {vlan} spanning tree is inactive on this switch.";
            bool rapid = vlan < 0 || device.Cli.SpanningTreeRapid;
            int instance = vlan < 0 ? -vlan - 1 : vlan;
            int priority=Priority(device,vlan);
            const string timers="Hello Time  2 sec  Max Age 20 sec  Forward Delay 15 sec";
            var lines=new List<string>
            {
                vlan < 0 ? $"MST{instance:0000}" : $"VLAN{instance:0000}",
                "  Spanning tree enabled protocol "+(vlan < 0 ? "mstp" : rapid ? "rstp" : "ieee"),
                $"  Root ID    Priority    {Priority(route.Root,vlan)+instance}",
                $"             Address     {BridgeAddress(route.Root)} ({route.Root.DisplayHostname})"
            };
            if(route.RootPort is { } rootPort)
            {
                lines.Add($"             Cost        {route.Cost}");
                lines.Add($"             Port        {PortNumber(rootPort)} ({rootPort.Name})");
            }
            else lines.Add("             This bridge is the root");
            lines.Add("             "+timers);
            lines.Add("");
            lines.Add($"  Bridge ID  Priority    {priority+instance} (priority {priority} sys-id-ext {instance})");
            lines.Add($"             Address     {BridgeAddress(device)}");
            lines.Add("             "+timers);
            lines.Add("");
            lines.Add("Interface           Role Sts Cost      Prio.Nbr Type");
            lines.Add("------------------- ---- --- --------- -------- ----");
            foreach(var port in device.Interfaces.Where(p=>!p.StartsWith("Vlan",StringComparison.OrdinalIgnoreCase)&&
                !TopologyVlans.Subinterface(p)&&(vlan < 0 || TopologyVlans.Member(device,p,vlan))&& topology!=null &&
                (TopologyLinkRuntime.IsOperational(topology,device,p) || _rootInconsistent.Contains(new(device,p)) ||
                 device.Cli.Running.GetValueOrDefault(p)?.SpanningTreeBpduGuardTripped == true)))
            {
                var endpoint=new Port(device,port);
                int group=device.Cli.Running.GetValueOrDefault(port)?.ChannelGroup??0;
                if(group>0&&!_cables.Any(c=>c.A==endpoint||c.B==endpoint))continue;
                bool alternate=_alternate.Contains(endpoint);
                string role=alternate?"Altn":route.RootPort==endpoint?"Root":"Desg";
                string state=State(device,port,vlan) switch
                {
                    "discarding"=>rapid?"DSC":"BLK",
                    "listening"=>rapid?"DSC":"LIS",
                    "learning"=>"LRN",
                    "root-inconsistent"=>"ROOT_Inc",
                    "err-disabled"=>"ERR",
                    _=>"FWD"
                };
                string label=group>0?"Po"+group:PortLabel(port);
                string type = state == "FWD" && EdgeEnabled(device,port) && !_cables.Any(c=>c.A==endpoint||c.B==endpoint) ? "P2p Edge" : "P2p";
                lines.Add($"{label,-19} {role,-4} {state,-3} {PortCost(endpoint),-9} {$"128.{PortNumber(endpoint)}",-8} {type}");
            }
            return string.Join("\n",lines);
        }

        private sealed class ObservationRuntime
        {
            internal DateTime NextCapture;
            internal long Sequence;
            internal Dictionary<(Port Port, int Boot, int Vlan), string> States = new();
            internal Queue<(long Sequence, TopologyDevice Device, string Message)> Events = new();
        }
        private static readonly System.Runtime.CompilerServices.ConditionalWeakTable<NetworkTopologyData, ObservationRuntime> Observations = new();

        internal static long LogCursor(NetworkTopologyData? topology) =>
            topology != null && Observations.TryGetValue(topology, out var runtime) ? runtime.Sequence : 0;

        internal static IEnumerable<string> History(NetworkTopologyData topology, TopologyDevice device, long after = 0) =>
            Observations.TryGetValue(topology, out var runtime)
                ? runtime.Events.Where(entry => entry.Device == device && entry.Sequence > after).Select(entry => entry.Message)
                : Array.Empty<string>();

        private static void Record(NetworkTopologyData topology, ObservationRuntime runtime, TopologyDevice device, string message)
        {
            runtime.Events.Enqueue((++runtime.Sequence, device, message));
            if (runtime.Events.Count > 500) runtime.Events.Dequeue();
            TopologySyslog.Emit(topology, device, message);
        }

        private void ObserveStatus(NetworkTopologyData topology, ObservationRuntime runtime, int[] vlans)
        {
            var states = new Dictionary<(Port Port, int Boot, int Vlan), string>();
            foreach (int vlan in vlans.Prepend(1))
            foreach (var device in Instance(vlan)._routes.Keys.Where(TopologyDevicePower.Ready))
            foreach (var (port, config) in device.Cli.Running)
            {
                if (!config.LogSpanningTreeStatus || !TopologyVlans.Member(device, port, vlan)) continue;
                var key = (new Port(device, port), device.PowerGeneration, vlan);
                string state = TopologyLinkRuntime.IsOperational(topology, device, port)
                    ? State(device, port, vlan) : "disabled";
                states[key] = state;
                if (!runtime.States.TryGetValue(key, out string? previous) || previous == state) continue;

                string message = $"*{TopologyTimeSync.SyslogTimestamp(topology, device)}: %SPANTREE-6-PORT_STATE: Port {PortLabel(port)} instance {vlan} moving from {previous} to {state}";
                Record(topology, runtime, device, message);
            }
            runtime.States = states;
        }

        private void ObserveBpdu(NetworkTopologyData topology, Port from, Port to, int vlan, bool rapid, string receiverState)
        {
            if (Disabled(from.Device, vlan)) return;
            var route = _routes[from.Device];
            var ethernet = new SimulatedSpanJournal.EthernetHeader(BridgeAddress(from.Device),
                "01:80:C2:00:00:00", "DSAP 0x42 · SSAP 0x42 · Control 0x03", rapid ? "RSTP BPDU" : "STP BPDU",
                [("Version", rapid ? "2" : "0"), ("Message type", rapid ? "Rapid BPDU (0x02)" : "Configuration BPDU (0x00)"),
                 ("VLAN", vlan.ToString()), ("Root ID", $"{Priority(route.Root, vlan) + vlan} / {BridgeAddress(route.Root)}"),
                 ("Root path cost", route.Cost.ToString()),
                 ("Bridge ID", $"{Priority(from.Device, vlan) + vlan} / {BridgeAddress(from.Device)}"),
                 ("Port ID", (32768 + PortNumber(from)).ToString()),
                 ("Hello time", "2 s"), ("Max age", "20 s"), ("Forward delay", "15 s")]);
            SimulatedSpanJournal.Observe(topology, from.Device, from.Name, to.Device, to.Name,
                rapid ? "RSTP" : "STP", "", "", $"Synthetic VLAN {vlan} BPDU; root {route.Root.BaseMacAddress}; sender cost {route.Cost}; receiver {receiverState}",
                ethernet: ethernet);
        }

        internal static void ObserveDtp(NetworkTopologyData topology)
        {
            if (!SimulatedSpanJournal.Observing(topology)) return;
            foreach (var link in topology.Links)
            {
                var a = topology.Devices.FirstOrDefault(device => device.Id == link.FromId);
                var b = topology.Devices.FirstOrDefault(device => device.Id == link.ToId);
                if (a == null || b == null || !TopologyDevicePower.Ready(a) || !TopologyDevicePower.Ready(b) ||
                    !TopologyLinkRuntime.IsCableOperational(link, a, link.FromInterface, b, link.ToInterface)) continue;
                Send(a, link.FromInterface, b, link.ToInterface);
                Send(b, link.ToInterface, a, link.FromInterface);
            }

            void Send(TopologyDevice device, string port, TopologyDevice peer, string peerPort)
            {
                var config = device.Cli.Running.GetValueOrDefault(port);
                if (!TopologyVlans.Switch(device) || !port.Contains("Ethernet", StringComparison.OrdinalIgnoreCase) ||
                    config?.RoutedPort == true || config?.SwitchportNonegotiate == true ||
                    !TopologyLocalSpan.ForwardingPorts(device, port, peer, peerPort)) return;
                string mode = config?.Trunk == true ? "Trunk" : "Non-trunk";
                var ethernet = new SimulatedSpanJournal.EthernetHeader(BridgeAddress(device), "01:00:0C:CC:CC:CC",
                    "SNAP · OUI 00:00:0C · PID 0x2004", "DTP",
                    [("Version", "1"), ("Port status", mode), ("Advertiser", BridgeAddress(device))]);
                SimulatedSpanJournal.Observe(topology, device, port, peer, peerPort, "DTP", "", "",
                    "Simulated DTP advertisement", ethernet: ethernet);
            }
        }

        internal static void Observe(NetworkTopologyData topology)
        {
            var runtime = Observations.GetOrCreateValue(topology);
            var now = DateTime.UtcNow;
            bool captureDue = now >= runtime.NextCapture;
            bool observeStatus = runtime.States.Count > 0 || topology.Devices.Any(device =>
                device.Cli.Running.Values.Any(port => port.LogSpanningTreeStatus));
            var vlans = topology.Devices.Where(device => TopologyVlans.Switch(device) && device.Cli.SpanningTreeRapid)
                .SelectMany(ActiveVlans).Where(vlan => vlan != 1).Distinct().ToArray();
            if (!captureDue && !observeStatus && vlans.Length == 0)
            {
                ObserveGuards(topology);
                return;
            }
            var tree = Compute(topology);
            foreach (int vlan in vlans) tree.Instance(vlan);
            if (observeStatus) tree.ObserveStatus(topology, runtime, vlans);
            if (!captureDue) return;
            runtime.NextCapture = now.AddSeconds(2);
            if (!SimulatedSpanJournal.Observing(topology)) return;
            foreach (int vlan in vlans.Prepend(1))
            {
                var instance = tree.Instance(vlan);
                foreach (var link in topology.Links)
                {
                    var a = topology.Devices.FirstOrDefault(device => device.Id == link.FromId);
                    var b = topology.Devices.FirstOrDefault(device => device.Id == link.ToId);
                    if (a == null || b == null || !TopologyDevicePower.Ready(a) || !TopologyDevicePower.Ready(b) ||
                        !TopologyLinkRuntime.IsCableOperational(link, a, link.FromInterface, b, link.ToInterface) ||
                        !TopologyLocalSpan.ForwardingPorts(a, link.FromInterface, b, link.ToInterface)) continue;
                    if (TopologyVlans.Switch(b)) { (a, b) = (b, a); }
                    string port = a.Id == link.FromId ? link.FromInterface : link.ToInterface;
                    string peerPort = a.Id == link.FromId ? link.ToInterface : link.FromInterface;
                    if (TopologyVlans.Switch(b) || !instance._routes.ContainsKey(a) ||
                        !port.Contains("Ethernet", StringComparison.OrdinalIgnoreCase) ||
                        a.Cli.Running.GetValueOrDefault(port) is { RoutedPort: true } ||
                        (!TopologyVlans.Member(a, port, vlan) &&
                         (vlan != 1 || a.Cli.SpanningTreeRapid || a.Cli.Running.GetValueOrDefault(port)?.Trunk == true))) continue;
                    instance.ObserveBpdu(topology, new(a, port), new(b, peerPort), vlan, a.Cli.SpanningTreeRapid, "endpoint");
                }
                foreach(var cable in instance._cables)
                {
                    var from=instance._routes[cable.A.Device].RootPort==cable.A||instance._alternate.Contains(cable.A)?cable.B:cable.A;
                    var to=from==cable.A?cable.B:cable.A;
                    if (TopologyLocalSpan.ForwardingPorts(from.Device, from.Name, to.Device, to.Name))
                        instance.ObserveBpdu(topology, from, to, vlan, from.Device.Cli.SpanningTreeRapid && to.Device.Cli.SpanningTreeRapid,
                            instance.State(to.Device, to.Name, vlan));
                }
            }
        }
    }

}

