using System;

namespace CertExamStudio_V2._0
{
    // Report duplicate interface addresses within the simulated Layer 2 forwarding domain.
    internal static class TopologyDuplicateIpDetector
    {
        internal static string? Conflict(NetworkTopologyData? topology, TopologyDevice source, string sourcePort)
        {
            if (topology == null || source.Cli?.Running == null ||
                !source.Cli.Running.TryGetValue(sourcePort, out var local) || !local.AdminUp ||
                string.IsNullOrEmpty(local.Address) || local.Address == "unassigned") return null;
            foreach (var device in topology.Devices)
            {
                if (device.Cli?.Running == null) continue;
                foreach (var item in device.Cli.Running)
                {
                    if (device.Id == source.Id && item.Key.Equals(sourcePort, StringComparison.OrdinalIgnoreCase)) continue;
                    if (!item.Value.AdminUp || !TopologyIpv4Canonical.Equal(item.Value.Address, local.Address)) continue;
                    if (TopologyVlans.Path(topology, source, sourcePort, device, item.Key) != null)
                        return $"%IP-4-DUPADDR: Duplicate address {local.Address} on {sourcePort}, detected on {device.Name}/{item.Key} (simulated)";
                }
            }
            return null;
        }
    }
}
