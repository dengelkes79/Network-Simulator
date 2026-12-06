using System;
using System.Linq;
using System.Collections.Generic;
using System.Runtime.CompilerServices;
using System.Diagnostics;
namespace CertExamStudio_V2._0;

// Logical native IPv4 UPDATE snapshots. This is not encoded RTP or a wire DUAL engine.
internal static class TopologyEigrpReliable
{
    private sealed class Stream
    {
        internal int Asn;internal string Receiver="",Sender="",Port="",Remote="";internal uint Hop;
        internal string Accepted="",Pending="";internal long Sequence;internal double Sent=double.NegativeInfinity;internal int Retries;internal bool Delivered,Failed;
        internal List<TopologyEigrpRouting.Candidate> Installed=new(),Snapshot=new();
    }
    private sealed class Runtime
    {
        internal Dictionary<string,bool> AuthStates=new();internal Dictionary<string,Stream> Streams=new();internal HashSet<string> AckLoss=new(),UpdateLoss=new();internal long Sequence;internal int RetrySeconds=5,MaxRetries=3;
        internal Func<double> Now=()=>Stopwatch.GetTimestamp()/(double)Stopwatch.Frequency;
    }
    private static readonly ConditionalWeakTable<NetworkTopologyData,Runtime> States=new();
    internal static void Timers(NetworkTopologyData t,int seconds,int retries){var r=States.GetOrCreateValue(t);r.RetrySeconds=seconds;r.MaxRetries=retries;}
    internal static void SetClock(NetworkTopologyData t,Func<double> clock){States.Remove(t);States.GetOrCreateValue(t).Now=clock;}
    internal static void Reset(NetworkTopologyData t,TopologyDevice d)
    {
        ClearStreams(t,d);
        var r=States.GetOrCreateValue(t);
        r.AckLoss.Remove(d.Id);
        r.UpdateLoss.Remove(d.Id);
    }
    internal static void ClearStreams(NetworkTopologyData topology, TopologyDevice device)
    {
        if (!States.TryGetValue(topology, out var runtime)) return;
        foreach (var key in runtime.Streams.Where(entry => entry.Value.Receiver == device.Id ||
                     entry.Value.Sender == device.Id).Select(entry => entry.Key).ToArray())
            runtime.Streams.Remove(key);
    }
    internal static bool Blocked(NetworkTopologyData t,TopologyDevice a,TopologyDevice b)=>States.TryGetValue(t,out var r)&&r.Streams.Values.Any(s=>s.Failed&&s.Asn==a.Cli.EigrpAs&&(s.Receiver==a.Id&&s.Sender==b.Id||s.Receiver==b.Id&&s.Sender==a.Id));
    internal static void Authentication(NetworkTopologyData t,TopologyDevice a,string port,TopologyDevice b,bool match)
    {
        var r=States.GetOrCreateValue(t);string key=a.Id+"|"+port+"|"+b.Id;
        if(r.AuthStates.TryGetValue(key,out bool old)&&old==match)return;r.AuthStates[key]=match;
        ProtocolEventJournal.Record(t,a,"EIGRP-UPDATE",$"authentication {(match?"eligible":"rejected")} peer {b.DisplayHostname} on {port}; mode/key/lifetime compatibility");
    }
    internal static void Fault(NetworkTopologyData t,TopologyDevice d,string kind,bool suppress)
    {
        var r=States.GetOrCreateValue(t);
        if(kind is "ack" or "all"){if(suppress)r.AckLoss.Add(d.Id);else r.AckLoss.Remove(d.Id);}
        if(kind is "update" or "all"){if(suppress)r.UpdateLoss.Add(d.Id);else r.UpdateLoss.Remove(d.Id);}
        // A fault change rearms failed sessions; healthy in-flight streams remain
        // so restoration can demonstrate the acknowledgment of the retained sequence.
        foreach(var k in r.Streams.Where(x=>x.Value.Failed&&(x.Value.Sender==d.Id||x.Value.Receiver==d.Id)).Select(x=>x.Key).ToArray())r.Streams.Remove(k);
        ProtocolEventJournal.Record(t,d,"EIGRP-UPDATE","transport "+kind+" suppression "+(suppress?"enabled":"disabled"));
    }
    private static TopologyEigrpRouting.Candidate Copy(TopologyEigrpRouting.Candidate x)=>new(){Network=x.Network,Mask=x.Mask,NextHop=x.NextHop,Port=x.Port,Neighbor=x.Neighbor,TotalDistance=x.TotalDistance,ReportedDistance=x.ReportedDistance};
    private static void Message(NetworkTopologyData t,TopologyDevice receiver,TopologyDevice sender,Stream s,string kind,bool ack=false)
    {
        if(!receiver.Cli.Running.TryGetValue(s.Port,out var local)||!sender.Cli.Running.TryGetValue(s.Remote,out var remote))return;
        SimulatedSpanJournal.Observe(t,ack?receiver:sender,ack?s.Port:s.Remote,ack?sender:receiver,ack?s.Remote:s.Port,"EIGRP",ack?local.Address:remote.Address,ack?remote.Address:local.Address,$"synthetic reliable {kind} seq {s.Sequence}; native IPv4 snapshot; not a wire packet");
    }
    internal static List<TopologyEigrpRouting.Candidate> Apply(NetworkTopologyData t,TopologyDevice receiver,List<TopologyEigrpRouting.Candidate> desired)
    {
        var r=States.GetOrCreateValue(t);var output=new List<TopologyEigrpRouting.Candidate>();var seen=new HashSet<string>();
        foreach(var neighbor in TopologyEigrpRouting.Neighbors(receiver,t).ToArray())
        {
            var sender=neighbor.Peer;string key=receiver.Id+"|"+receiver.Cli.EigrpAs+"|"+sender.Id+"|"+neighbor.Local+"|"+neighbor.NextHop;seen.Add(key);
            if(!r.Streams.TryGetValue(key,out var s))
            {
                string remote=sender.Cli.Running.FirstOrDefault(x=>TopologyStaticRouting.ParseIp(x.Value.Address,out uint ip)&&ip==neighbor.NextHop).Key??"";
                r.Streams[key]=s=new(){Asn=receiver.Cli.EigrpAs,Receiver=receiver.Id,Sender=sender.Id,Port=neighbor.Local,Remote=remote,Hop=neighbor.NextHop};
            }
            var routes=desired.Where(x=>x.NextHop==neighbor.NextHop&&x.Port==neighbor.Local).OrderBy(x=>x.Network).ThenBy(x=>x.Mask).ThenBy(x=>x.TotalDistance).ToList();
            string signature=string.Join(";",routes.Select(x=>$"{x.Network}/{x.Mask}:{x.TotalDistance}:{x.ReportedDistance}"));
            // Empty initial snapshot is still an exchange; retained withdrawals
            // use the same reliable path as additions and metric changes.
            if(s.Pending==""&&(s.Sequence==0||s.Accepted!=signature))
            {s.Pending=signature+"#";s.Snapshot=routes.Select(Copy).ToList();s.Sequence=++r.Sequence;s.Delivered=false;s.Retries=0;s.Sent=double.NegativeInfinity;}
            if(s.Pending!="")
            {
                if(r.Now()-s.Sent>=r.RetrySeconds)
                {
                    if(!double.IsNegativeInfinity(s.Sent))s.Retries++;
                    if(s.Retries>=r.MaxRetries)
                    {s.Failed=true;s.Installed.Clear();ProtocolEventJournal.Record(t,sender,"EIGRP-UPDATE",$"transport retry limit peer {receiver.DisplayHostname}; adjacency reset; seq {s.Sequence}");continue;}
                    s.Sent=r.Now();Message(t,receiver,sender,s,"UPDATE"+(s.Retries>0?" retransmission":""));
                    ProtocolEventJournal.Record(t,sender,"EIGRP-UPDATE",$"transport UPDATE{(s.Retries>0?" retransmission":"")} to {receiver.DisplayHostname} on {s.Remote}; seq {s.Sequence}; retries {s.Retries}; {s.Snapshot.Count} native prefixes");
                    if(!r.UpdateLoss.Contains(receiver.Id))
                    {s.Installed=s.Snapshot.Select(Copy).ToList();s.Delivered=true;ProtocolEventJournal.Record(t,receiver,"EIGRP-UPDATE",$"transport UPDATE accepted from {sender.DisplayHostname}; seq {s.Sequence}");}
                }
                if(s.Delivered&&!r.AckLoss.Contains(receiver.Id)&&!r.UpdateLoss.Contains(receiver.Id))
                {Message(t,receiver,sender,s,"ACK",true);ProtocolEventJournal.Record(t,sender,"EIGRP-UPDATE",$"transport ACK from {receiver.DisplayHostname}; seq {s.Sequence}");s.Accepted=s.Pending[..^1];s.Pending="";}
            }
            output.AddRange(s.Installed.Select(Copy));
        }
        foreach(var key in r.Streams.Where(x=>x.Value.Receiver==receiver.Id&&!seen.Contains(x.Key)&&(!x.Value.Failed||x.Value.Asn!=receiver.Cli.EigrpAs)).Select(x=>x.Key).ToArray())r.Streams.Remove(key);
        // Receiver policy is effective immediately, including previously accepted data.
        return output.Where(x=>TopologyEigrpControls.Permits(receiver,x.Port,"in",x.Network,x.Mask)).ToList();
    }
    internal static void Poll(NetworkTopologyData t)
    {foreach(var d in t.Devices.Where(d=>d.Cli.EigrpEnabled&&d.PoweredOn&&!d.Cli.IsBooting).ToArray())TopologyEigrpRouting.Topology(d,t);}
    internal static string Show(NetworkTopologyData t,TopologyDevice d)
    {
        Poll(t);var r=States.GetOrCreateValue(t);
        var lines=r.Streams.Values.Where(s=>s.Sender==d.Id&&(s.Pending!=""||s.Failed)).Select(s=>$"peer {t.Devices.First(x=>x.Id==s.Receiver).DisplayHostname} on {s.Remote}; sequence {s.Sequence}; retries {s.Retries}; {(s.Failed?"retry limit; adjacency reset":"pending ACK")}").ToArray();
        return lines.Length==0?"No pending reliable native IPv4 UPDATEs.":string.Join("\n",lines);
    }
}
