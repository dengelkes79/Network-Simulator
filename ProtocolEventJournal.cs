using System;
using System.Linq;
namespace CertExamStudio_V2._0
{
    internal static class ProtocolEventJournal
    {
        private sealed class Journal : System.Collections.Generic.List<string> { internal long Version; }
        private static readonly System.Runtime.CompilerServices.ConditionalWeakTable<NetworkTopologyData,Journal> Events=new();
        internal static long Version(NetworkTopologyData t)=>Events.TryGetValue(t,out var journal)?journal.Version:0;
        // Track the last recorded adjacency state across independently opened console engines.
        // Deduplicate repeated Up/Down observations without hiding real transitions.
        private static readonly System.Runtime.CompilerServices.ConditionalWeakTable<
            NetworkTopologyData,System.Collections.Generic.Dictionary<string,string>> AdjacencyStates=new();
        internal static void Record(NetworkTopologyData? topology,TopologyDevice source,
            string protocol,string detail,bool emitOspfSyslog=true)
        {
            if(topology==null)return;
            if(emitOspfSyslog && protocol=="OSPF" && source.Cli.OspfLogAdjacency &&
                (source.Cli.OspfLogDetail || System.Text.RegularExpressions.Regex.IsMatch(detail,@"\bFULL\b")))
                TopologySyslog.Emit(topology,source,"%OSPF-5-ADJCHG: "+detail);
            if(protocol == "EIGRP" || (protocol == "BGP" && detail.Contains("neighbor ", StringComparison.OrdinalIgnoreCase)))
            {
                int separator=detail.IndexOf(';');
                string transition=separator>=0?detail.Substring(0,separator):detail;
                int stateAt=transition.LastIndexOf(' ');
                if(stateAt>0)
                {
                    string state=transition.Substring(stateAt+1);
                    string key=protocol+"|"+source.Id+"|"+transition.Substring(0,stateAt);
                    var states=AdjacencyStates.GetValue(topology,_=>new System.Collections.Generic.Dictionary<string,string>());
                    if(states.TryGetValue(key,out string? previous) && previous==state)return;
                    states[key]=state;
                }
            }
            if(protocol=="BGP" && source.Cli.BgpLogNeighborChanges && System.Text.RegularExpressions.Regex.IsMatch(detail,@"^neighbor \S+ (Up|Down)\b"))
                TopologySyslog.Emit(topology,source,"%BGP-5-ADJCHANGE: "+detail);
            if(protocol=="EIGRP" && System.Text.RegularExpressions.Regex.IsMatch(detail,@"^AS \d+ neighbor \S+ (UP|DOWN);"))
            {
                var match=System.Text.RegularExpressions.Regex.Match(detail,@"^AS (\d+) neighbor (\S+) (UP|DOWN);(.*)$");
                TopologySyslog.Emit(topology,source,$"%DUAL-5-NBRCHANGE: EIGRP-IPv4 {match.Groups[1].Value}: Neighbor {match.Groups[2].Value} is {match.Groups[3].Value.ToLowerInvariant()}:{match.Groups[4].Value}");
            }
            if (!TopologyCapture.Enabled(topology)) return;
            var items=Events.GetValue(topology,_=>new Journal());
            string code=protocol=="EIGRP-IPv6"?"E6":protocol=="EIGRP-WIRE"?"J":protocol=="IS-IS"?"I":protocol=="VLAN"?"Z":protocol=="EIGRP-UPDATE"?"U":protocol=="MULTICAST"?"C":protocol=="MOSPF"?"M":protocol=="RIPng"?"R6":protocol=="RIP"?"V":protocol=="OSPF-LSA"?"L":protocol=="OSPF-WIRE"?"F":protocol=="EIGRP"?"E":protocol=="OSPF"?"O":protocol=="OSPFv3"?"O3":protocol=="REDIST"?"X":protocol=="DHCP"?"D":protocol=="PHYSICAL"?"H":protocol=="TUNNEL"?"TL":protocol=="TRACK"?"G":protocol=="BFD"?"Y":protocol=="FHRP"?"N":"B";
            items.Version++;
            items.Add("=== "+source.DisplayHostname+" ===\n"+
                DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss.fff",System.Globalization.CultureInfo.InvariantCulture)+" | "+code+
                " | —         | "+protocol+" "+detail);
            if(items.Count>2000)items.RemoveRange(0,items.Count-2000);
        }
        internal static void Clear(NetworkTopologyData topology)
        { if (Events.TryGetValue(topology, out var items)) {items.Clear();items.Version++;} }
        internal static string Trace(NetworkTopologyData topology,bool includeDates=false) =>
            Events.TryGetValue(topology,out var items)?
                string.Join(Environment.NewLine,includeDates?items:items.Select(item=>System.Text.RegularExpressions.Regex.Replace(item,@"(?m)^\d{4}-\d{2}-\d{2} ",""))):"";
    }
}



