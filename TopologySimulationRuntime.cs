using System;
using System.Collections.Generic;
using System.Linq;
using System.Runtime.CompilerServices;

namespace CertExamStudio_V2._0;

// One production runtime per topology, advanced by the simulation scheduler.
// The analyzer consumes its journals and never advances this runtime.
internal sealed class TopologySimulationRuntime
{
    private static readonly ConditionalWeakTable<NetworkTopologyData,TopologySimulationRuntime> States=new();
    private readonly NetworkTopologyData _topology;
    private readonly Dictionary<string,(TopologyDevice Device,TopologyCliState State,TopologyCliEngine Engine)> _offline=new();
    private Dictionary<(TopologyDevice Device, string Port), TopologyIpv6StaticForwarding.SlaacState> _ipv6Clients = new();
    private readonly TopologyOspfv3.ObservationState _ospfv3Observations = new();
    private Dictionary<(TopologyDevice Device, string Port, int PowerGeneration), (string Mode, bool Up)> _tunnelLinks = new();
    private bool _busy, _bgpBaselineReady;
    private double _nextTick=double.NegativeInfinity, _nextSample=double.NegativeInfinity, _nextControl=double.NegativeInfinity;
    private string? _lastEigrpSignature;
    private double _nextDtp = double.NegativeInfinity;
    private double _nextMailRelay = double.NegativeInfinity;
    private System.Collections.Generic.HashSet<string> _bgpRedistributed=new();
    private TopologySimulationRuntime(NetworkTopologyData topology)=>_topology=topology;

    // A monotonic caller clock permits deterministic headless checks. Repeated
    // owners on the same dispatcher cannot advance a topology twice per tick.
    internal static bool Advance(NetworkTopologyData topology,double now,Func<TopologyDevice,bool>? consoleAttached=null)
    {
        var runtime=States.GetValue(topology,t=>new(t));
        if(runtime._busy||now<runtime._nextTick)return false;
        runtime._busy=true;runtime._nextTick=now+.25;
        try {runtime.Step(now,consoleAttached);return true;}
        finally {runtime._busy=false;}
    }
    internal static void SetCaptureEnabled(NetworkTopologyData topology, bool enabled)
    {
        if (TopologyCapture.Enabled(topology) == enabled) return;
        TopologyCapture.SetEnabled(topology, enabled);
        TopologyOspfLsaObservation.ResetCapture(topology);
        if (!States.TryGetValue(topology, out var runtime)) return;
        runtime._tunnelLinks.Clear();
        runtime._ospfv3Observations.ResetCapture();
        runtime._bgpBaselineReady = runtime._policyObservationReady = false;
        runtime._bgpRedistributed.Clear();
        runtime._policyObservations.Clear();
        runtime._nextControl = double.NegativeInfinity;
    }

    private void Step(double now,Func<TopologyDevice,bool>? consoleAttached)
    {
        TopologyEigrpRouting.SetSimulationActive(_topology,_topology.Devices.Any(d=>d.PoweredOn&&!d.Cli.IsBooting&&d.Cli.EigrpEnabled));
        TopologyBfd.Tick(_topology);
        bool capture = TopologyCapture.Enabled(_topology);
        if (capture) SampleTunnelLinks();
        TopologySyslog.Tick(_topology);
        TopologyDiscovery.Tick(_topology, now);
        TopologyWireless.Prune(_topology);
        using var discovery=TopologyOspfBroadcast.BeginDiscoveryPass(_topology);
        foreach(var d in _topology.Devices.ToArray())
        {
            if(d.Kind is not ("Router" or "Switch" or "Layer3Switch" or "Firewall")||!d.PoweredOn||d.Cli.IsBooting)continue;
            if(consoleAttached?.Invoke(d)==true)continue;
            if(!_offline.TryGetValue(d.Id,out var observer)||!ReferenceEquals(observer.Device,d)||!ReferenceEquals(observer.State,d.Cli))
                _offline[d.Id]=observer=(d,d.Cli,new TopologyCliEngine(d,_topology));
            // Device observations continue without an attached terminal. Discard
            // terminal-specific syslog, retaining the topology event journals.
            observer.Engine.DrainSyslog();
        }
        foreach(var id in _offline.Keys.Where(id=>!_topology.Devices.Any(d=>d.Id==id)).ToArray())_offline.Remove(id);
        TopologyCloudBridge.Poll(_topology);
        TickEigrpObserver();
        TopologyEigrpReliable.Poll(_topology);
        TopologyRipRouting.Poll(_topology);
        TopologyRipRouting.PollVrfs(_topology);
        TopologyBgpVrf.Poll(_topology);
        TopologyIsisRouting.Observe(_topology);
        TopologyOspfLsdb.Poll(_topology);
        TopologyOspfVrf.Poll(_topology);
        TopologyOspfv3.TickPackets(_topology, now);
        TopologyEigrpVrf.Poll(_topology);
        // Keep automatic client startup cooperative with the dispatcher.
        TopologyDhcpServer.Tick(_topology, requestBudget: TimeSpan.FromMilliseconds(40));
        if(now<_nextSample)return;
        _nextSample=now+1;
        TopologySpanningTree.Observe(_topology);
        if (SimulatedSpanJournal.Observing(_topology) && now >= _nextDtp)
        {
            _nextDtp = now + 30;
            TopologySpanningTree.ObserveDtp(_topology);
        }
        TopologyTimeSync.Tick(_topology, now);
        if (now >= _nextMailRelay)
        {
            _nextMailRelay = now + 5;
            foreach (var device in _topology.Devices.Where(TopologyMailServer.Supported))
                TopologyMailServer.RetryQueued(_topology, device);
        }
        TickIpv6Clients();
        _ospfv3Observations.Sample(_topology, now);
        TopologyBgpIpv6.Tick(_topology);
        TopologyIpsec.ObserveSessions(_topology);
        TopologyRipng.Tick(_topology, now);
        TopologyEigrpIpv6.Tick(_topology, now);
        TopologyMulticast.Tick(_topology);
        TopologyFirstHopRedundancy.Tick(_topology);
        Dictionary<string, TopologyOspfLsaObservation.State>? ospfSnapshot = null;
        Dictionary<string, TopologyOspfLsaObservation.State> CaptureOspf() =>
            ospfSnapshot ??= TopologyOspfLsaObservation.Capture(_topology);
        if (capture) TopologyOspfLsaObservation.Poll(_topology, capture: CaptureOspf);
        TopologyOspfDatabase.Poll(_topology, capture: CaptureOspf);
        if (capture)
        {
            ObserveRedistribution();
            if (now >= _nextControl)
            {
                _nextControl = now + 10;
                ObserveProtocolControlMessages();
            }
        }
    }
    private void SampleTunnelLinks()
    {
        var current = new Dictionary<(TopologyDevice Device, string Port, int PowerGeneration), (string Mode, bool Up)>();
        foreach (var device in _topology.Devices)
        {
            if (!TopologyDevicePower.Ready(device)) continue;
            foreach (var (port, config) in device.Cli.Running)
            {
                // Protected tunnel transitions are already observed by the IPsec session journal.
                if (!TopologyGre.IsTunnel(port) || TopologyIpsec.Protected(config)) continue;
                var key = (device, port, device.PowerGeneration);
                var state = (Mode: TopologyGre.Mode(config), Up: TopologyLinkRuntime.IsOperational(_topology, device, port));
                current[key] = state;
                string status = state.Up ? "up" : "down";
                if (!_tunnelLinks.TryGetValue(key, out var previous))
                    ProtocolEventJournal.Record(_topology, device, "TUNNEL", $"Interface {port} ({state.Mode}), line protocol is {status}");
                else
                {
                    if (previous.Mode != state.Mode)
                        ProtocolEventJournal.Record(_topology, device, "TUNNEL", $"Interface {port}, encapsulation changed from {previous.Mode} to {state.Mode}");
                    if (previous.Up != state.Up)
                        ProtocolEventJournal.Record(_topology, device, "TUNNEL", $"Interface {port} ({state.Mode}), line protocol changed state to {status}");
                }
            }
        }
        _tunnelLinks = current;
    }

    private void TickIpv6Clients()
    {
        var current = new Dictionary<(TopologyDevice Device, string Port), TopologyIpv6StaticForwarding.SlaacState>();
        foreach (var device in _topology.Devices)
        {
            if (!TopologyDevicePower.Ready(device) || !TopologyEndDevice.Supported(device)) continue;

            foreach (var (port, config) in device.Cli.Running)
            {
                if (!config.Ipv6Autoconfig || !TopologyLinkRuntime.AdministrativeUp(device, port)) continue;

                var key = (device, port);
                var state = TopologyIpv6StaticForwarding.Discover(_topology, device, port);
                // Record exchanges on state changes so recurring retries do not flood SPAN.
                if (state != _ipv6Clients.GetValueOrDefault(key))
                    state = TopologyIpv6StaticForwarding.Discover(_topology, device, port, observe: true);
                current[key] = state;
            }
        }
        _ipv6Clients = current;
    }

    private string EigrpSignature()
    {
        var lines = new List<string>();
        foreach(var device in _topology.Devices.OrderBy(d => d.Id))
        {
            var cli = device.Cli;
            if(cli == null) continue;
            lines.Add(device.Id + "|POWER="+device.PoweredOn+"|BOOT="+cli.IsBooting+"|EIGRP=" + cli.EigrpEnabled + "|AS=" + cli.EigrpAs +
                "|NET=" + string.Join(",",cli.EigrpNetworks.OrderBy(x=>x))+
                "|PASSIVE=" + string.Join(",",cli.EigrpPassiveInterfaces.OrderBy(x=>x)));
            foreach(var port in cli.Running.OrderBy(x=>x.Key))
            {
                var cfg = port.Value;
                bool operational = cfg.AdminUp &&
                    (port.Key.StartsWith("Loopback",StringComparison.OrdinalIgnoreCase) ||
                     TopologyLinkRuntime.IsOperational(_topology,device,port.Key));
                lines.Add(device.Id+"|"+port.Key+"|"+cfg.AdminUp+"|"+operational+
                    "|"+cfg.Address+"|"+cfg.Mask+"|"+cfg.EigrpBandwidthKbps+
                    "|"+cfg.EigrpDelayTensUsec);
            }
        }
        foreach(var link in _topology.Links.OrderBy(l=>l.Id))
            lines.Add("LINK|"+link.FromId+"|"+link.FromInterface+"|"+
                link.ToId+"|"+link.ToInterface);
        return string.Join("\\n",lines);
    }
    private void TickEigrpObserver()
    {
        string current = EigrpSignature();
        if (string.Equals(current,_lastEigrpSignature,StringComparison.Ordinal)) return;
        _lastEigrpSignature = current;
        // Baseline on first observation. On subsequent link/config changes
        // record DUAL state transitions before the capture window refreshes.
        foreach(var device in _topology.Devices.ToArray())
            if(device.PoweredOn&&!device.Cli.IsBooting&&device.Cli.EigrpEnabled)
                TopologyEigrpRouting.Topology(device,_topology);
    }

    // Compare actual converged EIGRP external routes, never just CLI command strings.
    // Initial observation establishes a baseline; subsequent additions/withdrawals are journaled.
    private void ObserveRedistribution()
    {
        ObserveEigrpToBgp();
        ObserveOspfToBgp();
    }

    private void ObserveEigrpToBgp()
    {
        var current=new System.Collections.Generic.HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach(var boundary in _topology.Devices.Where(d=>d.Cli?.BgpEnabled==true &&
            d.Cli.EigrpEnabled && d.Cli.BgpRedistributeEigrpAs>0 &&
            d.Cli.BgpRedistributeEigrpAs==d.Cli.EigrpAs))
        {
            // Use actual BGP best-path state, including locally connected
            // EIGRP participating interfaces (not only learned successors).
            var eligible=TopologyEigrpRouting.Learned(boundary,_topology)
                .Select(e=>TopologyStaticRouting.Format(e.Network)+"/"+
                    System.Numerics.BitOperations.PopCount(e.Mask))
                .ToHashSet(StringComparer.OrdinalIgnoreCase);
            foreach(var iface in boundary.Cli.Running)
            {
                if(!iface.Value.AdminUp ||
                   !TopologyStaticRouting.ParseIp(iface.Value.Address,out uint ip) ||
                   !TopologyStaticRouting.ParseIp(iface.Value.Mask,out uint mask))
                    continue;
                if(!iface.Key.StartsWith("Loopback",StringComparison.OrdinalIgnoreCase) &&
                   !TopologyLinkRuntime.IsOperational(_topology,boundary,iface.Key))
                    continue;
                bool matched=false;
                foreach(var expr in boundary.Cli.EigrpNetworks)
                {
                    var words=expr.Split(' ',StringSplitOptions.RemoveEmptyEntries);
                    if(words.Length==0 || !TopologyStaticRouting.ParseIp(words[0],out uint net))continue;
                    if(words.Length==2 && TopologyStaticRouting.ParseIp(words[1],out uint wild))
                        matched=(ip & ~wild)==(net & ~wild);
                    else if(words.Length==1)
                    {
                        uint classMask=(net & 0x80000000u)==0 ? 0xFF000000u :
                            (net & 0xC0000000u)==0x80000000u ? 0xFFFF0000u : 0xFFFFFF00u;
                        matched=(ip & classMask)==(net & classMask);
                    }
                    if(matched)break;
                }
                if(matched)eligible.Add(TopologyStaticRouting.Format(ip & mask)+"/"+
                    System.Numerics.BitOperations.PopCount(mask));
            }
            foreach(var receiver in _topology.Devices.Where(d=>d.Id!=boundary.Id && d.Cli?.BgpEnabled==true))
                foreach(var route in BgpRoutingR82.Best(receiver,_topology).Values)
                    if(!route.Local && route.SourceId==boundary.Id && eligible.Contains(route.Prefix))
                        current.Add(receiver.Id+"|"+route.Prefix);
        }
        if(_bgpBaselineReady)
        {
            foreach(var key in _bgpRedistributed.Except(current))
            {
                var parts=key.Split('|');
                var receiver=_topology.Devices.FirstOrDefault(d=>d.Id==parts[0]);
                if(receiver!=null)ProtocolEventJournal.Record(_topology,receiver,"REDIST",
                    "EIGRP -> BGP "+parts[1]+" withdrawn");
            }
            foreach(var key in current.Except(_bgpRedistributed))
            {
                var parts=key.Split('|');
                var receiver=_topology.Devices.FirstOrDefault(d=>d.Id==parts[0]);
                if(receiver!=null)ProtocolEventJournal.Record(_topology,receiver,"REDIST",
                    "EIGRP -> BGP "+parts[1]+" installed");
            }
        }
        _bgpRedistributed=current;
        _bgpBaselineReady=true;
    }

    // Use the same snapshot builder as headless regression checks.
    private Dictionary<string,TopologyRedistributionObservation.State> _policyObservations=new();
    private bool _policyObservationReady;
    private void ObserveOspfToBgp()
    {
        var current=TopologyRedistributionObservation.Capture(_topology);
        if(_policyObservationReady)
        {
            foreach(var pair in _policyObservations)
                if(!current.ContainsKey(pair.Key))
                    ProtocolEventJournal.Record(_topology,pair.Value.Device,"REDIST",pair.Value.Absent);
            foreach(var pair in current)
                if(!_policyObservations.ContainsKey(pair.Key))
                    ProtocolEventJournal.Record(_topology,pair.Value.Device,"REDIST",pair.Value.Present);
        }
        _policyObservations=current;
        _policyObservationReady=true;
    }

    private void ObserveProtocolControlMessages()
    {
        // Synthetic protocol examples for teaching. No IOS packets, sockets, or LSAs.
        TopologyAnalyzerEvents.ObserveEigrpHellos(_topology);
        foreach(var source in _topology.Devices)
        {
            if(source.Cli?.Running==null)continue;
            TopologyAnalyzerEvents.ObserveOspfHellos(source,_topology);
            TopologyIsisRouting.ObserveHellos(source,_topology);
            if(source.Cli.BgpEnabled)
            foreach(var peer in BgpRoutingR82.Peers(source,_topology))
            {
                if(source.Id.CompareTo(peer.peer.Id)>=0)continue;
                var link=_topology.Links.FirstOrDefault(l=>
                    (l.FromId==source.Id && l.ToId==peer.peer.Id) ||
                    (l.ToId==source.Id && l.FromId==peer.peer.Id));
                if(link==null)continue;
                string localPort=link.FromId==source.Id?link.FromInterface:link.ToInterface;
                string remotePort=link.FromId==source.Id?link.ToInterface:link.FromInterface;
                if(TopologyBgpTimers.CanObserve(_topology,source,peer.remoteIp))
                SimulatedSpanJournal.Observe(_topology,source,localPort,peer.peer,remotePort,
                    "BGP",peer.localIp,peer.remoteIp,
                    "synthetic KEEPALIVE observation; established peer, no TCP segment");
                if(TopologyBgpTimers.CanObserve(_topology,peer.peer,peer.localIp))
                SimulatedSpanJournal.Observe(_topology,peer.peer,remotePort,source,localPort,
                    "BGP",peer.remoteIp,peer.localIp,
                    "synthetic KEEPALIVE observation; established peer, no TCP segment");
            }
        }
    }
}

