using System.Runtime.CompilerServices;

namespace CertExamStudio_V2._0;

internal static class TopologyDot1x
{
    internal const string Usage = "dot1x authenticate <user> <password> | dot1x logoff";
    private sealed record Session(TopologyDevice Switch, string Port, TopologyDevice Host, int SwitchBoot, int HostBoot, string User);
    private static readonly ConditionalWeakTable<TopologyLink, Session> Sessions = new();
    internal static bool Sensitive(string input) => input.Split((char[]?)null, 2, StringSplitOptions.RemoveEmptyEntries).FirstOrDefault()?.Equals("dot1x", StringComparison.OrdinalIgnoreCase) == true;

    internal static bool Allows(TopologyLink cable, TopologyDevice left, string leftPort, TopologyDevice right, string rightPort)
    {
        return AllowsPort(cable, left, leftPort, right) && AllowsPort(cable, right, rightPort, left);
    }

    private static bool AllowsPort(TopologyLink cable, TopologyDevice sw, string port, TopologyDevice host)
    {
        if (!TopologyVlans.Switch(sw) || sw.Cli.Running.GetValueOrDefault(port) is not { Dot1xAuto: true } nic ||
            nic.RoutedPort || nic.Trunk) return true;
        return sw.Cli.Dot1xEnabled && Sessions.TryGetValue(cable, out var session) && session.Switch == sw &&
            session.Port == port && session.Host == host && session.SwitchBoot == sw.PowerGeneration &&
            session.HostBoot == host.PowerGeneration && TopologyDevicePower.Ready(sw) && TopologyDevicePower.Ready(host);
    }

    internal static string Execute(NetworkTopologyData topology, TopologyDevice host, IReadOnlyList<string> args)
    {
        bool logoff = args.Count == 1 && args[0].Equals("logoff", StringComparison.OrdinalIgnoreCase);
        if (!logoff && (args.Count != 3 || !args[0].Equals("authenticate", StringComparison.OrdinalIgnoreCase))) return Usage;
        if (!TopologyDevicePower.Ready(host)) return "The endpoint is powered off.";
        foreach (var cable in topology.Links)
        {
            bool from = cable.FromId == host.Id;
            if (!from && cable.ToId != host.Id) continue;
            var sw = topology.Devices.FirstOrDefault(d => d.Id == (from ? cable.ToId : cable.FromId));
            string switchPort = from ? cable.ToInterface : cable.FromInterface;
            string hostPort = from ? cable.FromInterface : cable.ToInterface;
            if (sw == null || !TopologyVlans.Switch(sw) ||
                sw.Cli.Running.GetValueOrDefault(switchPort) is not { Dot1xAuto: true, Trunk: false, RoutedPort: false } ||
                !TopologyLinkRuntime.IsCableOperational(cable, sw, switchPort, host, hostPort)) continue;
            Sessions.Remove(cable);
            if (logoff) return "802.1X logged off.";
            if (!sw.Cli.Dot1xEnabled || !TopologyDevicePower.Ready(sw)) return "802.1X authenticator is unavailable.";
            foreach (var radius in sw.Cli.Management.AaaServers.Where(server => server.Protocol == "radius"))
            {
                if (TopologyAaa.Server(topology, sw, radius) is not { } server) continue;
                if (!TopologyAaa.VerifyServerUser(server.Cli.AaaServer, args[1], args[2], out _)) return "802.1X authentication rejected.";
                Sessions.AddOrUpdate(cable, new(sw, switchPort, host, sw.PowerGeneration, host.PowerGeneration, args[1]));
                return "802.1X authorized.";
            }
            return "No reachable RADIUS server accepted the authenticator.";
        }
        return "Connect this endpoint to an 802.1X access port.";
    }

    internal static void Clear(NetworkTopologyData? topology, TopologyDevice sw, string? port = null)
    {
        if (topology == null) return;
        foreach (var cable in topology.Links.Where(cable =>
            cable.FromId == sw.Id && (port == null || cable.FromInterface == port) ||
            cable.ToId == sw.Id && (port == null || cable.ToInterface == port)))
            Sessions.Remove(cable);
    }
    internal static string Show(NetworkTopologyData? topology, TopologyDevice sw)
    {
        var rows = sw.Cli.Running.Where(x => x.Value.Dot1xAuto).Select(item =>
        {
            var session = topology?.Links.Where(cable =>
                cable.FromId == sw.Id && cable.FromInterface == item.Key || cable.ToId == sw.Id && cable.ToInterface == item.Key)
                .Select(cable => Sessions.TryGetValue(cable, out var state) && state.Switch == sw &&
                    AllowsPort(cable, sw, item.Key, state.Host) && TopologyLinkRuntime.IsCableOperational(cable, sw, item.Key,
                        state.Host, cable.FromId == sw.Id ? cable.ToInterface : cable.FromInterface) ? state : null)
                .FirstOrDefault(state => state != null);
            return $"{item.Key,-24} {(session == null ? "Unauthorized" : "Authorized  " + session.User)}";
        });
        return $"802.1X system authentication: {(sw.Cli.Dot1xEnabled ? "enabled" : "disabled")}\n" + string.Join("\n", rows);
    }
}

