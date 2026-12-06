using System.Text;

namespace CertExamStudio_V2._0;

public sealed class TopologySpanSession
{
    public string Source { get; set; } = "";
    public string Direction { get; set; } = "both";
    public string Destination { get; set; } = "";

    internal bool Complete => Source.Length > 0 && Destination.Length > 0;
}

internal static class TopologyLocalSpan
{
    internal static bool Monitors(TopologyDevice device, string port) =>
        device.Cli.RoutingFeatures.SpanSessions.Values.Any(session =>
            session.Complete && string.Equals(session.Source, port, StringComparison.OrdinalIgnoreCase));

    internal static bool MonitorOnly(TopologyDevice device, string port) =>
        device.Cli.RoutingFeatures.SpanSessions.Values.Any(s =>
            s.Complete && string.Equals(s.Destination, port, StringComparison.OrdinalIgnoreCase));

    internal static void Append(StringBuilder output, Dictionary<int, TopologySpanSession> sessions)
    {
        foreach (var (id, session) in sessions.OrderBy(pair => pair.Key))
        {
            if (session.Source.Length > 0)
                output.Append($"\nmonitor session {id} source interface {session.Source} {session.Direction}");
            if (session.Destination.Length > 0)
                output.Append($"\nmonitor session {id} destination interface {session.Destination}");
        }
    }

    internal static bool ForwardingPorts(TopologyDevice source, string sourcePort, TopologyDevice target, string targetPort) =>
        !MonitorOnly(source, sourcePort) && !MonitorOnly(target, targetPort);

    internal static void Mirror(NetworkTopologyData topology, TopologyDevice sw, string port, bool receive,
        string protocol, string sourceIp, string destinationIp, string description, long probe, SimulatedSpanJournal.EthernetHeader? ethernet)
    {
        var sessions = sw.Cli.RoutingFeatures.SpanSessions;
        if (sessions.Count == 0 || !TopologyDevicePower.Ready(sw)) return;
        foreach (var (id, session) in sessions)
        {
            if (!session.Complete || !session.Source.Equals(port, StringComparison.OrdinalIgnoreCase) ||
                session.Direction != "both" && session.Direction != (receive ? "rx" : "tx")) continue;
            foreach (var cable in topology.Links)
            {
                bool from = cable.FromId == sw.Id && cable.FromInterface == session.Destination;
                if (!from && (cable.ToId != sw.Id || cable.ToInterface != session.Destination)) continue;
                string peerId = from ? cable.ToId : cable.FromId;
                string peerPort = from ? cable.ToInterface : cable.FromInterface;
                var peer = topology.Devices.FirstOrDefault(device => device.Id == peerId);
                if (peer == null || !TopologyDevicePower.Ready(peer) ||
                    !TopologyLinkRuntime.IsCableOperational(cable, sw, session.Destination, peer, peerPort)) continue;
                SimulatedSpanJournal.Record(topology, sw, session.Destination, peer, peerPort,
                    protocol, sourceIp, destinationIp,
                    $"Local SPAN session {id}, {(receive ? "RX" : "TX")} on {session.Source}: {description}", probe, ethernet);
            }
        }
    }
}

public sealed partial class TopologyCliEngine
{
    private IEnumerable<string[]> LocalSpanGrammar(int mode)
    {
        if (!IsSwitch || IsNxos) yield break;
        if (mode == 1)
        {
            yield return ["show", "monitor", "session", "<value>"];
            yield return ["show", "monitor", "session", "all"];
        }
        if (mode != 2) yield break;
        yield return ["monitor", "session", "<value>", "source", "interface", "<interface>"];
        foreach (string direction in new[] { "both", "rx", "tx" })
            yield return ["monitor", "session", "<value>", "source", "interface", "<interface>", direction];
        yield return ["monitor", "session", "<value>", "destination", "interface", "<interface>"];
        yield return ["no", "monitor", "session", "<value>"];
    }

    private bool TryLocalSpan(string[] tokens, out string result)
    {
        result = "";
        var words = tokens[0] == "do" ? tokens[1..] : tokens;
        bool show = words is ["show", "monitor", "session", _];
        bool remove = words is ["no", "monitor", "session", _];
        bool source = words is ["monitor", "session", _, "source", "interface", _]
            or ["monitor", "session", _, "source", "interface", _, _];
        bool destination = words is ["monitor", "session", _, "destination", "interface", _];
        if (!show && (_mode != 2 || !remove && !source && !destination)) return false;
        var sessions = _state.RoutingFeatures.SpanSessions;
        if (show && words[3] == "all")
        {
            result = sessions.Count == 0 ? "No local SPAN sessions configured." :
                string.Join("\n\n", sessions.OrderBy(pair => pair.Key).Select(pair => ShowSpan(pair.Key, pair.Value)));
            return true;
        }
        if (!int.TryParse(words[show || remove ? 3 : 2], out int id) || id is < 1 or > 66)
        { result = "% Specify a SPAN session number from 1 to 66."; return true; }
        if (show)
        {
            result = sessions.TryGetValue(id, out var configured) ? ShowSpan(id, configured) : $"Session {id} is not configured.";
            return true;
        }
        if (remove) sessions.Remove(id);
        else
        {

            if (InterfaceOptions(words[5]) is not [var port] ||
                !_device.Interfaces.Contains(port) || !port.Contains("Ethernet", StringComparison.OrdinalIgnoreCase) || port.Contains('.') ||
                _state.Running.GetValueOrDefault(port)?.RoutedPort == true)
            { result = "% Choose a physical Layer 2 Ethernet port."; return true; }
            var session = sessions.GetValueOrDefault(id) ?? new();
            if (source ? session.Destination == port || TopologyLocalSpan.MonitorOnly(_device, port) :
                session.Source == port || sessions.Any(pair => pair.Key != id &&
                    (pair.Value.Source == port || pair.Value.Destination == port)))
            { result = "% A SPAN destination cannot also be a source or belong to another session."; return true; }
            if (source)
            {
                session.Source = port;
                session.Direction = words.Length > 6 ? words[6] : "both";
            }
            else session.Destination = port;
            sessions[id] = session;
        }
        ConfigurationChanged?.Invoke();
        return true;
    }

    private string ShowSpan(int id, TopologySpanSession session)
    {
        bool active = session.Complete && _topology != null &&
            TopologyDevicePower.Ready(_device) &&
            TopologyLinkRuntime.IsOperational(_topology, _device, session.Source) &&
            TopologyLinkRuntime.IsOperational(_topology, _device, session.Destination);
        return $"Session {id}\nType: Local SPAN\nState: {(active ? "Active" : "Inactive")}\n" +
            $"Source interface: {(session.Source.Length == 0 ? "(unset)" : session.Source)} ({session.Direction})\n" +
            $"Destination interface: {(session.Destination.Length == 0 ? "(unset)" : session.Destination)}";
    }
}

