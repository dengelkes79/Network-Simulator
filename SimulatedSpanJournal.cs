using System;
using System.Linq;

namespace CertExamStudio_V2._0
{
    // A passive journal of simulated interface transmissions, scoped to a topology.
    // These records are not packets from a NIC and do not have real Ethernet payloads.
    internal static class SimulatedSpanJournal
    {
        internal sealed record EthernetHeader(string SourceMac, string DestinationMac,
            string Llc, string ProtocolName, (string Label, string Value)[] Fields);

        internal sealed class Frame
        {
            internal DateTime Time;
            internal long ObservationId;
            internal string DestinationId = "";
            internal string SourceDevice="",SourcePort="",DestinationDevice="",DestinationPort="";
            internal string Protocol="",SourceIp="",DestinationIp="",Description="";
            internal long ProbeId;
            internal EthernetHeader? Ethernet;
        }
        private sealed class CaptureState
        {
            internal long NextId, Version;
            internal readonly System.Collections.Generic.List<Frame> Items=new();
        }
        private static readonly System.Runtime.CompilerServices.ConditionalWeakTable<
            NetworkTopologyData,CaptureState> Records=new();
        private static readonly System.Runtime.CompilerServices.ConditionalWeakTable<
            NetworkTopologyData, System.Collections.Generic.HashSet<string>> PcCaptures = new();

        internal static void SetPcCapture(NetworkTopologyData topology, string deviceId, bool enabled)
        {
            if (enabled) PcCaptures.GetOrCreateValue(topology).Add(deviceId);
            else if (PcCaptures.TryGetValue(topology, out var devices)) devices.Remove(deviceId);
        }

        internal static bool Observing(NetworkTopologyData topology) =>
            TopologyCapture.Enabled(topology) ||
            PcCaptures.TryGetValue(topology, out var devices) && devices.Count > 0;

        internal static long Version(NetworkTopologyData t)=>Records.TryGetValue(t,out var state)?state.Version:0;
        internal static void Clear(NetworkTopologyData topology)
        {
            // Keep monotonically increasing IDs so other open analyzer windows
            // cannot mistake new rows for their previous selection.
            if (Records.TryGetValue(topology, out var state)) {state.Items.Clear();state.Version++;}
        }
        internal static void Observe(NetworkTopologyData topology,TopologyDevice source,string sourcePort,
            TopologyDevice destination,string destinationPort,string protocol,string sourceIp,string destinationIp,string description,long probeId=0, EthernetHeader? ethernet=null)
        {
            if (!Observing(topology) || !TopologyLocalSpan.ForwardingPorts(source, sourcePort, destination, destinationPort)) return;
            Record(topology, source, sourcePort, destination, destinationPort, protocol, sourceIp, destinationIp, description, probeId, ethernet);
            TopologyLocalSpan.Mirror(topology, source, sourcePort, false, protocol, sourceIp, destinationIp, description, probeId, ethernet);
            TopologyLocalSpan.Mirror(topology, destination, destinationPort, true, protocol, sourceIp, destinationIp, description, probeId, ethernet);
        }
        internal static void Record(NetworkTopologyData topology, TopologyDevice source, string sourcePort,
            TopologyDevice destination, string destinationPort, string protocol, string sourceIp, string destinationIp, string description, long probeId, EthernetHeader? ethernet=null)
        {
            if (!TopologyCapture.Enabled(topology) &&
                (!PcCaptures.TryGetValue(topology, out var devices) || !devices.Contains(destination.Id))) return;
            var state=Records.GetValue(topology,_=>new CaptureState());
            state.Version++;
            var list=state.Items;
            list.Add(new Frame{Time=DateTime.Now,ObservationId=++state.NextId,SourceDevice=source.DisplayHostname,SourcePort=sourcePort,
                DestinationId=destination.Id,DestinationDevice=destination.DisplayHostname,DestinationPort=destinationPort,
                Protocol=protocol,SourceIp=sourceIp,DestinationIp=destinationIp,Description=description,ProbeId=probeId,Ethernet=ethernet});
            if(list.Count>5000)list.RemoveRange(0,list.Count-5000);
        }
        internal static System.Collections.Generic.List<Frame> Snapshot(NetworkTopologyData topology,
            string device,string port,string direction,string search)
        {
            if(string.IsNullOrWhiteSpace(device)||string.IsNullOrWhiteSpace(port)||
               !Records.TryGetValue(topology,out var state))return new();
            return state.Items.Where(f=>
                (device=="*"&&port=="*")||
                (direction!="RX"&&f.SourceDevice==device&&(f.SourcePort==port||f.SourcePort=="VirtualLink via "+port))||
                (direction!="TX"&&f.DestinationDevice==device&&(f.DestinationPort==port||f.DestinationPort=="VirtualLink via "+port)))
                .Where(f=>string.IsNullOrWhiteSpace(search) ||
                    (f.SourceIp+" "+f.DestinationIp+" "+f.Protocol+" "+f.Description+" "+f.SourceDevice+" "+f.DestinationDevice)
                        .Contains(search,StringComparison.OrdinalIgnoreCase)).ToList();
        }
        internal static long LatestId(NetworkTopologyData topology) =>
            Records.TryGetValue(topology, out var state) ? state.NextId : 0;

        internal static System.Collections.Generic.IEnumerable<Frame> ReceiveSince(NetworkTopologyData topology, string deviceId, long after) =>
            Records.TryGetValue(topology, out var state)
                ? state.Items.Where(frame => frame.ObservationId > after && frame.DestinationId == deviceId)
                : Enumerable.Empty<Frame>();

        internal static System.Collections.Generic.IEnumerable<string> LogAnalysisTsv(
            System.Collections.Generic.IEnumerable<Frame> frames)
        {
            static string Cell(string value) => value.Replace('\t', ' ').Replace('\r', ' ').Replace('\n', ' ');
            yield return "Time\tSource\tAccount\tEvent\tRaw";
            foreach (var frame in frames)
            {
                string source = string.IsNullOrWhiteSpace(frame.SourceDevice) ? "Packet Sniffer" : frame.SourceDevice;
                string from = string.IsNullOrWhiteSpace(frame.SourceIp) ? source : frame.SourceIp;
                string to = string.IsNullOrWhiteSpace(frame.DestinationIp) ? frame.DestinationDevice : frame.DestinationIp;
                string raw = $"observed={source}/{frame.SourcePort} → {frame.DestinationDevice}/{frame.DestinationPort}";
                if (frame.ProbeId > 0) raw += $" | probe={frame.ProbeId}";
                if (frame.Ethernet is { } ethernet)
                    raw += $" | source MAC={ethernet.SourceMac} | destination MAC={ethernet.DestinationMac} | {ethernet.Llc} | " +
                        string.Join(" | ", ethernet.Fields.Select(field => $"{field.Label}={field.Value}"));
                yield return string.Join("\t", frame.Time.ToUniversalTime().ToString("yyyy-MM-dd HH:mm:ss.fff'Z'",
                    System.Globalization.CultureInfo.InvariantCulture), Cell(source), "",
                    Cell($"{frame.Protocol} {from} → {to} · {frame.Description}"), Cell(raw));
            }
        }

        internal static string View(NetworkTopologyData topology,string monitorDevice,string monitorPort,string direction,string search)
        {
            if(string.IsNullOrWhiteSpace(monitorDevice)||string.IsNullOrWhiteSpace(monitorPort))
                return "Select a simulated switch/router interface as the monitor source.\n"+
                       "Only explicitly simulated link transmissions appear here; routing-state events are not packets.";
            var frames=Snapshot(topology,monitorDevice,monitorPort,direction,search);
            if(frames.Count==0)
                return "No matching simulated interface transmissions. Run ping for ICMP or traceroute for UDP probes; check the selected interface and filter.";
            var rows=frames.Select(f=>$"{f.Time:HH:mm:ss.fff} | {f.Protocol,-8} | {f.SourceDevice}/{f.SourcePort} -> {f.DestinationDevice}/{f.DestinationPort} | {f.SourceIp} -> {f.DestinationIp} | {f.Description}");
            return "SIMULATED SPAN-STYLE LINK OBSERVATIONS (not actual captured packets)\n"+
                $"Monitored interface: {(monitorDevice=="*"?"All interfaces":monitorDevice+"/"+monitorPort)}  Direction: {direction}\n"+
                string.Join("\n",rows);
        }
    }
}


