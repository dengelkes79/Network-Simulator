using System;
using System.Collections.Generic;
using System.Linq;
using System.Runtime.CompilerServices;
using System.Text;

namespace CertExamStudio_V2._0;

internal static class TopologyAsaDiagnostics
{
    private sealed class Runtime {internal Dictionary<string,long> Drops=new();}
    private static readonly ConditionalWeakTable<TopologyCliState,Runtime> States=new();
    internal sealed class Probe
    {
        private readonly List<string> _phases=new();
        internal bool Allowed;
        internal void Phase(string type,string result,string detail)=>_phases.Add($"Phase: {_phases.Count+1}\nType: {type}\nResult: {result}\n{detail}");
        public override string ToString()=>"CertExam Studio simulated ASA packet-tracer\n"+string.Join("\n\n",_phases)+$"\n\nAction: {(Allowed?"ALLOW":"DROP")}\nScope: ASA forwarding path only; remote service, authentication and return path are not proven. No live traffic or state was changed.";
    }
    internal static bool Drop(TopologyDevice d,bool count,string reason,string detail,Probe? probe=null)
    {
        if(d.Kind=="Firewall"&&count){var r=States.GetOrCreateValue(d.Cli);r.Drops[reason]=r.Drops.GetValueOrDefault(reason)+1;}
        probe?.Phase("DROP","DROP",reason+": "+detail);return false;
    }
    internal static string Show(TopologyDevice d)
    {
        var r=States.GetOrCreateValue(d.Cli);return "Simulated ASA forwarding drops (not hardware ASP counters)\n"+(r.Drops.Count==0?"No recorded drops.":string.Join("\n",r.Drops.OrderBy(x=>x.Key).Select(x=>$"{x.Key}: {x.Value}")));
    }
    internal static void Clear(TopologyDevice d)=>States.Remove(d.Cli);
    internal static string Packet(TopologyAccessLists.Packet p)=>p.Protocol.ToUpperInvariant()+" "+TopologyStaticRouting.Format(p.Source)+(p.Protocol=="icmp"?" id="+p.SourcePort+" "+p.IcmpType:":"+p.SourcePort)+" -> "+TopologyStaticRouting.Format(p.Destination)+(p.Protocol=="icmp"?"":":"+p.DestinationPort);
    internal static string Description(TopologyAccessLists.Packet p)=>p.Protocol+" "+(p.Protocol=="icmp"?p.IcmpType:p.IcmpType=="echo-reply"?"response":"request")+"; ports "+p.SourcePort+" -> "+p.DestinationPort;
}

public sealed partial class TopologyCliEngine
{
    private IEnumerable<string[]> AsaDiagnosticRules()
    {
        foreach(var text in new[]{"show asp drop","clear asp drop","show service-policy","show route <address>","packet-tracer input <nameif> tcp <source> <source-port> <destination> <destination-port>","packet-tracer input <nameif> udp <source> <source-port> <destination> <destination-port>","packet-tracer input <nameif> icmp <source> <type> <code> <destination>"})
        {yield return text.Split(' ');if(text.StartsWith("packet-tracer"))yield return (text+" detailed").Split(' ');}
    }
    private bool ExecuteAsaDiagnostic(string[] words,out string result)
    {
        result="";var matches=AsaDiagnosticRules().Where(r=>r.Length==words.Length&&r.Select((v,i)=>Parameter(v)||v.StartsWith(words[i],StringComparison.OrdinalIgnoreCase)).All(x=>x)).ToArray();
        var w=matches.Length==1?matches[0].Select((v,i)=>Parameter(v)?words[i]:v).ToArray():words;string c=string.Join(" ",w);
        bool relevant=w[0]=="packet-tracer"||c is "show asp drop" or "clear asp drop" or "show service-policy"||w.Length==3&&w[0]=="show"&&w[1]=="route";
        if(!relevant)return false;
        if(_mode==0){result="% Privileged mode required. Enter enable.";return true;}
        if(c=="show asp drop"){result=TopologyAsaDiagnostics.Show(_device);return true;}
        if(c=="clear asp drop"){TopologyAsaDiagnostics.Clear(_device);return true;}
        if(c=="show service-policy"){result="Global policy: "+(_state.Asa.GlobalPolicy?"global_policy (active)":"not applied")+"\nClass: inspection_default\nICMP inspection: "+(_state.Asa.GlobalPolicy&&_state.Asa.InspectIcmp?"active":"inactive")+"\nEducational subset; full MPF service counters are not modeled.";return true;}
        if(_topology==null){result="% No attached topology.";return true;}
        if(w[0]=="show")
        {result=TopologyStaticRouting.AsaRoute(_device,_topology,w[2]);return true;}
        if(matches.Length!=1||!TopologyDhcpServer.Unicast(w[4],out uint src)){result="% Usage: packet-tracer input NAMEIF tcp|udp SOURCE SPORT DESTINATION DPORT [detailed]; or icmp SOURCE 8|0 0 DESTINATION [detailed].";return true;}
        string input=TopologyAsaNat.Port(_device,w[2]);
        if(input.Length==0){result="% Unknown input nameif.";return true;}
        TopologyAccessLists.Packet packet;
        if(w[3]=="icmp")
        {
            if(w[5] is not ("8" or "0")||w[6]!="0"||!TopologyDhcpServer.Unicast(w[7],out uint dst)){result="% ICMP tracer supports type 8 or 0, code 0, and a valid IPv4 destination.";return true;}
            packet=new(src,dst,"icmp",w[5]=="8"?1:0,w[5]=="0"?1:0,w[5]=="8"?"echo":"echo-reply");
        }
        else
        {
            if(!int.TryParse(w[5],out int sp)||sp<1||sp>65535||!int.TryParse(w[7],out int dp)||dp<1||dp>65535||!TopologyDhcpServer.Unicast(w[6],out uint dst)){result="% Enter IPv4 addresses and ports 1 through 65535.";return true;}
            packet=new(src,dst,w[3],sp,dp);
        }
        result=TopologyStaticRouting.TraceAsa(_device,_topology,input,packet);return true;
    }
}
