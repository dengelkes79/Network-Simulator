using System;
namespace CertExamStudio_V2._0;

internal static class TopologyDevicePower
{
    internal static bool Supported(TopologyDevice d) => d.Kind is "Router" or "Switch" or "Layer3Switch" or "Firewall";
    internal static bool Ready(TopologyDevice d) => d.PoweredOn && !d.Cli.IsBooting;
    internal static void Off(TopologyDevice d, NetworkTopologyData? topology)
    {
        if (!Supported(d)) return;
        d.PowerGeneration++;
        d.PoweredOn = false;
        d.Cli.IsBooting = true; // Shared operational gate, including loopbacks and services.
        d.Cli.OspfRuntime = new();
        d.Cli.EigrpNeighborsSeen.Clear();
        d.Cli.EigrpSnapshotInitialized = false;
        if (topology != null) { TopologyBgpTimers.Reset(topology,d); TopologyRipRouting.Reset(topology,d); TopologyIpSla.Reset(topology,d); }
        if (d.Kind == "Firewall") { TopologyAsaPolicy.Clear(d); TopologyAsaNat.Clear(d); TopologyAsaDiagnostics.Clear(d); }
    }
}
public sealed partial class TopologyCliEngine
{
    internal void BeginPowerOn()
    {
        _device.PowerGeneration++;_device.PoweredOn=true;
        BootInProgress=true;_state.IsBooting=true;
        AwaitingBootReturn=false;AwaitingPassword=false;AwaitingMotdBanner=false;
        AwaitingEraseConfirmation=false;AwaitingReloadConfirmation=false;
        _mode=0;_iface="";_pendingSyslog.Clear();
        if(_topology!=null){TopologyBgpTimers.Reset(_topology,_device);TopologyRipRouting.Reset(_topology,_device);TopologyIpSla.Reset(_topology,_device);}
        ConfigurationChanged?.Invoke();
    }
    internal void PowerOff()
    {
        TopologyDevicePower.Off(_device,_topology);
        BootInProgress=false;AwaitingBootReturn=false;AwaitingPassword=false;
        AwaitingMotdBanner=false;AwaitingEraseConfirmation=false;AwaitingReloadConfirmation=false;
        _mode=0;_iface="";_pendingSyslog.Clear();
        ConfigurationChanged?.Invoke();
    }
}

