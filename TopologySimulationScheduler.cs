using System;
using System.Diagnostics;
using System.Runtime.CompilerServices;
using System.Windows.Threading;

namespace CertExamStudio_V2._0;

// WPF lifetime adapter for the window-independent topology runtime. Lab/device
// windows own leases; analyzers deliberately do not own or start a simulation.
internal static class TopologySimulationScheduler
{
    private sealed class Host
    {
        internal readonly DispatcherTimer Timer=new(DispatcherPriority.Background)
        { Interval=TimeSpan.FromMilliseconds(250) };
        internal readonly DispatcherTimer PacketTimer=new(DispatcherPriority.Background)
        { Interval=TimeSpan.FromMilliseconds(20) };
        internal int Owners, InteractiveOwners, DesignerOwners;
        internal readonly TopologyRealtimeWorker Worker = new();
        private bool _workerActive;
        internal readonly NetworkTopologyData Topology;
        private bool _reportedError;
        internal Host(NetworkTopologyData topology)
        {
            Topology=topology;
            PacketTimer.Tick+=(_,_)=>
            {
                if(InteractiveOwners==0&&(Owners==0||!TopologyCloudBridge.RoutingConfigured(topology)))return;
                try { TopologyCloudBridge.Poll(topology,controlPlane:false); }
                catch(Exception ex)
                { if(!_reportedError){_reportedError=true;AppDiagnostics.Record("Interactive bridge packet pump",ex);} }
            };
            Timer.Tick+=(_,_)=>
            {
                if(Owners==0)return;
                try
                {
                    double now = Stopwatch.GetTimestamp() / (double)Stopwatch.Frequency;
                    bool useWorker = DesignerOwners == 1 && Owners == 1 && !TopologyCapture.Enabled(topology) &&
                        TopologyRealtimeWorker.Supports(topology);
                    if (_workerActive != useWorker)
                    {
                        Worker.Invalidate();
                        _workerActive = useWorker;
                    }
                    if (useWorker)
                        Worker.Tick(topology, now);
                    else
                    {
                        Worker.ObserveAbandonedResult();
                        TopologySimulationRuntime.Advance(topology, now,
                            device => TopologyConsoleWindow.FindOpen(topology, device.Id) != null);
                    }
                    if(InteractiveOwners>0||TopologyCloudBridge.RoutingConfigured(topology))PacketTimer.Start();else PacketTimer.Stop();
                    _reportedError=false;
                }
                catch(Exception ex)
                {
                    // Keep the scheduler available after a recoverable mutation.
                    // Avoid flooding diagnostics each tick for one persistent error.
                    if(!_reportedError){_reportedError=true;AppDiagnostics.Record("Topology simulation scheduler",ex);}
                }
            };
        }
    }
    private sealed class Lease : IDisposable
    {
        private Host? _host;
        private readonly bool _designer;
        internal Lease(Host host, bool designer) { _host = host; _designer = designer; }
        public void Dispose()
        {
            if(_host is not Host host)return;
            _host=null;
            if (_designer) host.DesignerOwners--;
            host.Worker.Invalidate();
            if(--host.Owners==0){host.Timer.Stop();host.PacketTimer.Stop();TopologyEigrpRouting.SetSimulationActive(host.Topology,false); TopologyEigrpVrf.SetSimulationActive(host.Topology,false); }
        }
    }
    private sealed class InteractiveLease(Host host,IDisposable simulation):IDisposable
    {
        private bool _disposed;
        public void Dispose()
        {
            if(_disposed)return;_disposed=true;
            if(--host.InteractiveOwners==0&&!TopologyCloudBridge.RoutingConfigured(host.Topology))host.PacketTimer.Stop();
            simulation.Dispose();
        }
    }
    internal static IDisposable AcquireInteractive(NetworkTopologyData topology)
    {
        var simulation=Acquire(topology);var host=Hosts.GetValue(topology,t=>new(t));
        host.InteractiveOwners++;host.PacketTimer.Start();
        return new InteractiveLease(host,simulation);
    }
    private static readonly ConditionalWeakTable<NetworkTopologyData,Host> Hosts=new();
    internal static IDisposable AcquireDesigner(NetworkTopologyData topology) => Acquire(topology, designer: true);

    internal static void InvalidateDesignerState(NetworkTopologyData topology)
    {
        if (Hosts.TryGetValue(topology, out var host)) host.Worker.Invalidate();
    }

    internal static IDisposable Acquire(NetworkTopologyData topology) => Acquire(topology, designer: false);

    private static IDisposable Acquire(NetworkTopologyData topology, bool designer)
    {
        var host=Hosts.GetValue(topology,t=>new(t));
        if (designer) host.DesignerOwners++;
        host.Worker.Invalidate();
        if (host.Owners++ == 0)
        {
            TopologyEigrpRouting.SetSimulationActive(topology, true);
            TopologyEigrpVrf.SetSimulationActive(topology, true);
        }
        host.Timer.Start();
        return new Lease(host, designer);
    }
}

