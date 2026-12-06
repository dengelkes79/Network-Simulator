using System;
using System.Linq;
using System.Collections.Generic;
using System.Runtime.CompilerServices;
using System.Diagnostics;
namespace CertExamStudio_V2._0;

// Stateful lifecycle of the graph-derived database projections. Not wire LSAs.
internal static class TopologyOspfDatabase
{
    internal sealed class Entry
    {
        internal TopologyOspfLsaObservation.State State=null!;
        internal int Sequence=unchecked((int)0x80000001);
        internal double Born,LastSend;
        internal int Retries;
        internal bool Pending, Flushing;
        internal string FlushReason="";
    }
    private sealed class Runtime
    {
        internal Dictionary<string,Entry> Entries=new();
        internal HashSet<string> AckLoss=new(),FloodLoss=new();
        internal Dictionary<string,double> SyncRetries=new();
        internal Func<double> Now=()=>Stopwatch.GetTimestamp()/(double)Stopwatch.Frequency;
        internal int Refresh=1800,MaxAge=3600,Retry=5;
        internal bool Busy;internal double Next;
    }
    private static readonly ConditionalWeakTable<NetworkTopologyData,Runtime> States=new();
    internal static void SetClock(NetworkTopologyData t,Func<double> clock,int refresh=1800,int maxAge=3600,int retry=5)
    {var r=States.GetOrCreateValue(t);r.Entries.Clear();r.Next=0;r.Now=clock;r.Refresh=refresh;r.MaxAge=maxAge;r.Retry=retry;}
    internal static void Reset(NetworkTopologyData t,TopologyDevice d)
    {
        var r=States.GetOrCreateValue(t);r.AckLoss.Remove(d.Id);r.FloodLoss.Remove(d.Id);TopologyOspfLsdb.Reset(t,d);
        foreach(var k in r.Entries.Where(p=>p.Value.State.Observer.Id==d.Id).Select(p=>p.Key).ToArray())r.Entries.Remove(k);
    }
    internal static bool Synchronized(NetworkTopologyData t,TopologyDevice d,string key)
    {
        var r=States.GetOrCreateValue(t);
        if(d.Cli.OspfRuntime.FormationStage.GetValueOrDefault(key)==5)return true;
        if(!r.AckLoss.Contains(d.Id)&&!r.FloodLoss.Contains(d.Id)&&TopologyOspfLsdb.Ready(t,d,key))return true;
        if(!r.SyncRetries.TryGetValue(d.Id,out double last)||r.Now()-last>=r.Retry)
        {r.SyncRetries[d.Id]=r.Now();ProtocolEventJournal.Record(t,d,"OSPF-LSA","database synchronization request retry; adjacency held in EXCHANGE by simulator fault");}
        return false;
    }
    internal static string Timers(NetworkTopologyData t,int refresh,int maxAge,int retry)
    {
        if(refresh<5||maxAge<=refresh||maxAge>3600||retry<1||retry>65535)return "% Use refresh >= 5, MaxAge > refresh and <= 3600, and retry 1 through 65535.";
        var r=States.GetOrCreateValue(t);r.Refresh=refresh;r.MaxAge=maxAge;r.Retry=retry;TopologyOspfLsdb.Timers(t,refresh,maxAge,retry);
        return "Simulator lifecycle timers updated; runtime only.";
    }
    internal static bool Suppressed(NetworkTopologyData t,TopologyDevice d,string kind)
    {var r=States.GetOrCreateValue(t);return (kind=="ack"?r.AckLoss:r.FloodLoss).Contains(d.Id);}
    internal static void Fault(NetworkTopologyData t,TopologyDevice d,string kind,bool on)
    {
        Poll(t,true);var r=States.GetOrCreateValue(t);TopologyOspfLsdb.Invalidate(t);var set=kind=="ack"?r.AckLoss:r.FloodLoss;if(on)set.Add(d.Id);else set.Remove(d.Id);
        ProtocolEventJournal.Record(t,d,"OSPF-LSA",$"database {kind} suppression {(on?"ON":"OFF")}; simulator fault");Poll(t,true);
    }
    private static bool Self(Entry e)=>e.State.Detail.Contains("advertising router "+TopologyOspfRouting.RouterId(e.State.Observer)+";",StringComparison.Ordinal);
    private static void Flush(NetworkTopologyData t,Runtime r,Entry e,double now,string reason)
    {
        e.Flushing=true;e.FlushReason=reason;e.Pending=true;e.Retries=0;e.LastSend=now;
        ProtocolEventJournal.Record(t,e.State.Observer,"OSPF-LSA",e.State.Detail+$"; MaxAge {r.MaxAge} flush; sequence 0x{unchecked((uint)e.Sequence):X8}; {reason}; awaiting acknowledgment");
    }
    internal static string ForceMaxSequence(NetworkTopologyData t,TopologyDevice d)
    {
        Poll(t,true);TopologyOspfLsdb.ForceMaxSequence(t,d);var r=States.GetOrCreateValue(t);
        var entries=r.Entries.Values.Where(e=>e.State.Observer.Id==d.Id&&Self(e)&&!e.Flushing).ToArray();
        foreach(var e in entries){e.Sequence=int.MaxValue;Flush(t,r,e,r.Now(),"MaxSequence rollover");}
        return $"Simulator MaxSequence flush started for {entries.Length} self-originated lifecycle entries; runtime only, not a Cisco IOS command.";
    }
    internal static void Poll(NetworkTopologyData t, bool force = false,
        Func<Dictionary<string, TopologyOspfLsaObservation.State>>? capture = null)
    {
        var r=States.GetOrCreateValue(t);if(r.Busy||(!force&&r.Now()<r.Next))return;r.Next=r.Now()+0.5;r.Busy=true;
        try
        {
            double now = r.Now();
            var desired = capture?.Invoke() ?? TopologyOspfLsaObservation.Capture(t);
            foreach(var p in desired)
            {
                var state=p.Value;
                bool self=state.Detail.Contains("advertising router "+TopologyOspfRouting.RouterId(state.Observer)+";",StringComparison.Ordinal);
                if(r.FloodLoss.Contains(state.Observer.Id)&&!self)continue;
                bool fresh=!r.Entries.TryGetValue(p.Key,out var e);
                if(fresh){e=new(){State=state,Born=now};r.Entries[p.Key]=e;}
                if(!fresh&&e!.Flushing)continue; // Never replace a flush before its ACK.
                bool change=!fresh&&e!.State.Value!=state.Value,refresh=!fresh&&now-e!.Born>=r.Refresh;
                if(fresh||((change||refresh)&&now-e!.Born>=Math.Min(5,r.Refresh)))
                {
                    if(!fresh){if(e!.Sequence==int.MaxValue){Flush(t,r,e,now,"MaxSequence rollover");continue;}else e.Sequence++;}
                    e!.State=state;e.Born=now;e.Pending=true;e.Retries=0;e.LastSend=now;
                    ProtocolEventJournal.Record(t,state.Observer,"OSPF-LSA",state.Detail+$"; database {(fresh?"installed":change?"updated":"refreshed")} sequence 0x{unchecked((uint)e.Sequence):X8}; age 0");
                }
            }
            foreach(var p in r.Entries.ToArray())
            {
                var e=p.Value;bool unavailable=!desired.ContainsKey(p.Key);
                if(!e.Flushing&&((unavailable&&!r.FloodLoss.Contains(e.State.Observer.Id))||now-e.Born>=r.MaxAge))
                    Flush(t,r,e,now,unavailable?"withdrawn projection":"expired projection");
                if(!e.Pending)continue;
                if(!r.AckLoss.Contains(e.State.Observer.Id))
                {
                    e.Pending=false;ProtocolEventJournal.Record(t,e.State.Observer,"OSPF-LSA",e.State.Detail+"; database acknowledgment received"+(e.Flushing?"; MaxAge flush acknowledged":""));
                    if(e.Flushing)
                    {
                        r.Entries.Remove(p.Key);
                        if(e.FlushReason=="MaxSequence rollover"&&desired.TryGetValue(p.Key,out var current)&&!r.FloodLoss.Contains(e.State.Observer.Id))
                        {
                            var restarted=new Entry{State=current,Born=now,LastSend=now};r.Entries[p.Key]=restarted;
                            ProtocolEventJournal.Record(t,current.Observer,"OSPF-LSA",current.Detail+"; database sequence restarted 0x80000001 after acknowledged MaxSequence flush; age 0");
                        }
                    }
                }
                else if(now-e.LastSend>=r.Retry)
                {e.Retries+=(int)((now-e.LastSend)/r.Retry);e.LastSend=now;ProtocolEventJournal.Record(t,e.State.Observer,"OSPF-LSA",e.State.Detail+$"; database retransmission {e.Retries}; awaiting acknowledgment");}
            }
        }
        finally{r.Busy=false;}
    }
    internal static string Show(NetworkTopologyData t,TopologyDevice d,bool pending=false)
    {
        Poll(t,true);var r=States.GetOrCreateValue(t);var entries=r.Entries.Values.Where(e=>e.State.Observer.Id==d.Id&&(!pending||e.Pending)).OrderBy(e=>e.State.Type).ThenBy(e=>e.State.Identity);
        return string.Join("\n",entries.Select(e=>$"{e.State.Detail}; sequence 0x{unchecked((uint)e.Sequence):X8}; age {(e.Flushing?r.MaxAge:(int)Math.Max(0,r.Now()-e.Born))}; {(e.Flushing?"MaxAge flush ("+e.FlushReason+"); ":"")} {(e.Pending?"pending ACK":"acknowledged")}; retries {e.Retries}")) is var text&&text!=""?text:"No matching lifecycle entries.";
    }
}

internal static class TopologyOspfNbma
{
    private sealed class Runtime {internal Dictionary<string,double> Next=new();}
    private static readonly ConditionalWeakTable<NetworkTopologyData,Runtime> States=new();
    internal static IEnumerable<(string Ip,string Port)> Attempts(TopologyDevice d,NetworkTopologyData t)
    {
        if(!d.Cli.OspfEnabled||d.Cli.IsBooting)yield break;
        foreach(var n in d.Cli.RoutingFeatures.OspfExtensions.NbmaNeighbors)
        foreach(var p in d.Cli.Running.Where(p=>p.Value.AdminUp&&TopologyOspfBroadcast.Type(d,p.Key)=="non-broadcast"&&TopologyOspfRouting.Active(d,p.Key,p.Value.Address,out _)))
        {
            if(!TopologyStaticRouting.ParseIp(n.Key,out uint ip)||!TopologyStaticRouting.ParseIp(p.Value.Address,out uint local)||!TopologyStaticRouting.ParseMask(p.Value.Mask,out uint mask)||(ip&mask)!=(local&mask))continue;
            if(!TopologyOspfBroadcast.Peers(d,p.Key,t).Any(e=>e.Device.Cli.Running[e.Port].Address==n.Key))yield return(n.Key,p.Key);
        }
    }
    internal static void Poll(TopologyDevice d,NetworkTopologyData t)
    {
        var r=States.GetOrCreateValue(t);double now=Stopwatch.GetTimestamp()/(double)Stopwatch.Frequency;
        foreach(var a in Attempts(d,t))
        {
            string key=d.Id+"|"+a.Ip; if(r.Next.TryGetValue(key,out double next)&&now<next)continue;
            r.Next[key]=now+d.Cli.RoutingFeatures.OspfExtensions.NbmaNeighbors[a.Ip];
            ProtocolEventJournal.Record(t,d,"OSPF",$"adjacency {a.Ip} on {a.Port} DOWN -> ATTEMPT; configured NBMA neighbor poll");
            var peer=t.Devices.FirstOrDefault(x=>x.Cli.Running.Values.Any(p=>p.Address==a.Ip));
            if(peer!=null)SimulatedSpanJournal.Observe(t,d,a.Port,peer,"NBMA configured endpoint","OSPF",d.Cli.Running[a.Port].Address,a.Ip,"synthetic unicast NBMA poll attempt; no Hello-compatible response");
        }
    }
}
