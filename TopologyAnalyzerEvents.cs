using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Text;

namespace CertExamStudio_V2._0
{
    // Shared by the WPF display, exports (which consume that display), and tests.
    internal static class TopologyAnalyzerEvents
    {
        internal static void ObserveOspfHellos(TopologyDevice source,NetworkTopologyData topology)
        {
            if(!source.Cli.OspfEnabled)return;
            foreach(var edge in TopologyOspfRouting.Nearest(source,topology,null,true))
            {
                bool logical=TopologyOspfRouting.IsVirtual(source,edge.Local,edge.Area);
                if(logical)continue; // Virtual Hellos use their own elapsed scheduler.
                bool nbma=TopologyOspfBroadcast.Type(source,edge.Local)=="non-broadcast";
                string sourceIp=source.Cli.Running[edge.Local].Address;
                string destination=nbma?edge.Peer.Cli.Running[edge.Remote].Address:"224.0.0.5";
                string info=nbma?"synthetic NBMA unicast Hello observation; FULL neighbor, not a wire packet":"synthetic Hello observation; FULL neighbor, not a wire packet";
                SimulatedSpanJournal.Observe(topology,source,edge.Local,edge.Peer,edge.Remote,"OSPF",sourceIp,destination,info);
            }
        }
        internal static IEnumerable<(string Source, string Destination)> RedistributionDirections()
        {
            string[] protocols = { "OSPF", "EIGRP", "BGP", "IS-IS", "RIP" };
            foreach (string source in protocols)
                foreach (string destination in protocols)
                    if (source != destination) yield return (source, destination);
        }

        internal const string RipAdvertised="prefix advertised";
        internal const string RipSuppressed="prefix suppressed";
        internal sealed record Row(string Router,DateTime Time,string Code,string Age,string Detail);
        internal static IEnumerable<Row> Parse(string trace)
        {
            string router="";
            foreach(var line in trace.Split('\n'))
            {
                if(line.StartsWith("=== ",StringComparison.Ordinal)) { router=line.Trim().Trim('=').Trim();continue; }
                var parts=line.TrimEnd('\r').Split(" | ",4,StringSplitOptions.None);
                if(parts.Length==4 && DateTime.TryParseExact(parts[0],"yyyy-MM-dd HH:mm:ss.fff",
                    CultureInfo.InvariantCulture,DateTimeStyles.None,out var time))
                    yield return new(router,time,parts[1].Trim(),parts[2].Trim(),parts[3].Trim());
            }
        }
        internal static readonly string[] OspfStates={"DOWN","ATTEMPT","INIT","2-WAY","EXSTART","EXCHANGE","LOADING","FULL"};
        internal static bool DestinationState(string detail,string state)
        {
            int arrow=detail.IndexOf(" -> ",StringComparison.Ordinal);
            if(arrow<0)return false;
            string destination=detail.Substring(arrow+4).Split(new[]{';',' ','/'},StringSplitOptions.RemoveEmptyEntries).FirstOrDefault()??"";
            return destination.Equals(state,StringComparison.OrdinalIgnoreCase);
        }
        internal static bool Matches(Row row,string filter,string direction,string state,string query)
        {
            string code=filter switch {
                "EIGRP IPv6 (E6)"=>"E6", "EIGRP WIRE (J)"=>"J", "EIGRP UPDATE (U)"=>"U", "MOSPF (M)"=>"M", "RIPng (R6)"=>"R6", "RIP (V)"=>"V", "OSPF LSA (L)"=>"L", "OSPF WIRE (F)"=>"F", "OSPF ADJACENCY (O)"=>"O", "OSPFv3 (O3)"=>"O3", "EIGRP ADJACENCY (E)"=>"E", "QUERY (Q)"=>"Q", "REPLY (R)"=>"R", "ACK (K)"=>"K",
                "RETRY (T)"=>"T", "ACTIVE (A)"=>"A", "PASSIVE (P)"=>"P", "SIA (S)"=>"S",
                "SIA-QUERY (q)"=>"q", "SIA-REPLY (r)"=>"r", "WITHDRAW (W)"=>"W",
                "IS-IS (I)" or "IS-IS IPv6 LSP"=>"I", "REDISTRIBUTION (X)"=>"X", "OSPF (O)"=>"O", "BGP (B)"=>"B", "DHCP (D)"=>"D",
                "VLAN (Z)"=>"Z", "PHYSICAL (H)"=>"H", "Tunnel interfaces (TL)"=>"TL", "TRACKING (G)"=>"G", "IPv4 multicast (C)"=>"C", "BFD (Y)"=>"Y", "First-hop redundancy (N)"=>"N", _=>"" };
            return (filter=="OSPF (O)" ? row.Code is "O" or "L" or "M" or "F" : filter=="EIGRP" ? (row.Code=="E6"||"JUEQRKTAPSqrW".Contains(row.Code,StringComparison.Ordinal)) : code.Length==0||row.Code==code)
                && (filter!="IS-IS IPv6 LSP"||row.Detail.EndsWith("; IPv6 reachability",StringComparison.Ordinal))
                && (code!="X"||direction.Length==0||row.Detail.Contains(direction,StringComparison.OrdinalIgnoreCase))
                && (state.Length==0||(row.Code=="O"&&OspfStates.Contains(state,StringComparer.OrdinalIgnoreCase)
                    ?DestinationState(row.Detail,state):row.Detail.Contains(state,StringComparison.OrdinalIgnoreCase)))
                && (query.Length==0||(row.Router+" "+row.Detail).Contains(query,StringComparison.OrdinalIgnoreCase));
        }
        internal static string Compose(IEnumerable<Row> rows,string filter,string direction,string state,string query,bool newestFirst=false,string hostname="")
        {
            var text=new StringBuilder("NETWORK EVENT SUMMARIES — simulated state and labeled physical operations; not a packet capture\n");
            text.AppendLine("J=EIGRP wire discovery  Z=VLAN  U=EIGRP UPDATE  M=MOSPF  V=RIP  R6=RIPng  E=EIGRP adjacency  E6=EIGRP IPv6  O=OSPFv2 adjacency  O3=OSPFv3 adjacency  L=OSPF LSA  F=OSPF wire  B=BGP  X=Redistribution  D=DHCP  H=Physical  TL=Tunnel interfaces  G=Tracking  Y=BFD  C=IPv4 multicast  N=First-hop redundancy");
            text.AppendLine("Q=Query  R=Reply  K=Ack  T=Retry  S=SIA  A=Active  P=Passive  q=SIA-QUERY  r=SIA-REPLY  W=Withdraw");
            text.AppendLine("Timestamp       | Type | ACTIVE age | Event details");
            string? router=null;
            foreach(var row in Order(rows.Where(r=>Matches(r,filter,direction,state,query)&&HostMatches(r.Router,hostname)),newestFirst))
            {
                if(router!=row.Router) { router=row.Router;text.AppendLine("=== "+router+" ==="); }
                text.AppendLine(row.Time.ToString("HH:mm:ss.fff",CultureInfo.InvariantCulture)+" | "+row.Code+" | "+row.Age.PadRight(9)+" | "+row.Detail);
            }
            return text.ToString();
        }
        internal static bool HostMatches(string router,string hostname)=>hostname.Length==0||router.Contains(hostname,StringComparison.OrdinalIgnoreCase);
        internal static IEnumerable<Row> Order(IEnumerable<Row> rows,bool newestFirst)=>newestFirst?rows.OrderByDescending(r=>r.Time):rows.OrderBy(r=>r.Time);
        internal static string Display(NetworkTopologyData topology,string filter,string direction,string state,string query,bool newestFirst=false,string hostname="")=>
            Compose(Parse(TopologyEigrpRouting.VirtualPacketTrace(topology,true)).Concat(Parse(ProtocolEventJournal.Trace(topology,true))),
                filter,direction,state,query,newestFirst,hostname);
        internal static void ObserveEigrpHellos(NetworkTopologyData topology)
        {
            foreach(var source in topology.Devices.Where(d=>!d.Cli.IsBooting&&d.Cli.EigrpEnabled))
            foreach(var edge in TopologyEigrpRouting.Neighbors(source,topology))
            {
                var reverse=TopologyEigrpRouting.Neighbors(edge.Peer,topology)
                    .FirstOrDefault(n=>n.Peer.Id==source.Id && n.NextHop!=0 && source.Cli.Running.TryGetValue(edge.Local,out var local)&&
                        TopologyStaticRouting.ParseIp(local.Address,out uint ip)&&n.NextHop==ip);
                if(reverse.Peer==null||!source.Cli.Running.TryGetValue(edge.Local,out var iface))continue;
                SimulatedSpanJournal.Observe(topology,source,edge.Local,edge.Peer,reverse.Local,
                    "EIGRP",iface.Address,"224.0.0.10","synthetic Hello observation; eligible adjacency, not a wire packet");
            }
        }
    }
}



