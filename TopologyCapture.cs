using System.Runtime.CompilerServices;

namespace CertExamStudio_V2._0;

internal static class TopologyCapture
{
    private static readonly ConditionalWeakTable<NetworkTopologyData, object> Disabled = new();

    // Headless clients keep their existing capture behavior. Designer explicitly
    // starts its topology in Realtime before booting devices or acquiring timers.
    internal static bool Enabled(NetworkTopologyData topology) => !Disabled.TryGetValue(topology, out _);

    internal static void SetEnabled(NetworkTopologyData topology, bool enabled)
    {
        if (enabled) Disabled.Remove(topology);
        else Disabled.GetValue(topology, _ => new object());
    }
}
