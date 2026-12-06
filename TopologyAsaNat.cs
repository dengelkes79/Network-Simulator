using System;
using System.Collections.Generic;
using System.Linq;
using System.Runtime.CompilerServices;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace CertExamStudio_V2._0;

public sealed class TopologyAsaObject
{
    public string Address {get;set;}="";
    public string Mask {get;set;}="255.255.255.255";
    public string RealInterface {get;set;}="";
    public string MappedInterface {get;set;}="";
    public string Translation {get;set;}=""; // static or dynamic interface PAT
    public string MappedAddress {get;set;}="";
    public string Protocol {get;set;}="";
    public int RealPort {get;set;}
    public int MappedPort {get;set;}
}

internal static class TopologyAsaNat
{
    internal static Func<DateTime> Clock=()=>DateTime.UtcNow;
    private sealed record Xlate(string Object,string Inside,string Outside,TopologyAccessLists.Packet Real,uint Mapped,int Port,DateTime Expires);
    private sealed class Runtime
    {
        internal string Config="";
        internal List<Xlate> Xlates=new();
        internal Dictionary<string,long> Translate=new(),Untranslate=new();
    }
    private static readonly ConditionalWeakTable<TopologyCliState,Runtime> States=new();
    private static Runtime State(TopologyDevice d)
    {
        var r=States.GetOrCreateValue(d.Cli);string config=JsonSerializer.Serialize(d.Cli.Asa)+JsonSerializer.Serialize(d.Cli.Running);
        if(config!=r.Config){r.Config=config;r.Xlates.Clear();r.Translate.Clear();r.Untranslate.Clear();}
        r.Xlates.RemoveAll(x=>x.Expires<=Clock());return r;
    }
    private sealed class Scope:IDisposable
    {
        private readonly List<(TopologyCliState,Runtime)> _saved=new();
        internal Scope(NetworkTopologyData t){foreach(var d in t.Devices.Where(d=>d.Kind=="Firewall")){var r=State(d);_saved.Add((d.Cli,r));States.Remove(d.Cli);States.Add(d.Cli,new Runtime{Config=r.Config,Xlates=new(r.Xlates),Translate=new(r.Translate),Untranslate=new(r.Untranslate)});}}
        public void Dispose(){foreach(var (key,value) in _saved){States.Remove(key);States.Add(key,value);}}
    }
    internal static IDisposable Query(NetworkTopologyData t)=>new Scope(t);
    internal static void Clear(TopologyDevice d)=>States.Remove(d.Cli);
    internal static string Port(TopologyDevice d,string name)=>d.Cli.Asa.Interfaces.FirstOrDefault(x=>x.Value.Name==name).Key ?? "";
    private static uint Ip(string s)=>TopologyStaticRouting.ParseIp(s,out uint value)?value:0;
    private static uint Mask(TopologyAsaObject o)=>Ip(o.Mask);
    internal static uint Mapped(TopologyDevice d,TopologyAsaObject o)=>o.MappedAddress=="interface"?Ip(d.Cli.Running.GetValueOrDefault(Port(d,o.MappedInterface))?.Address??""):Ip(o.MappedAddress);
    private static bool Active(TopologyDevice d,TopologyAsaObject o)=>o.Translation.Length>0&&o.Address.Length>0&&Port(d,o.RealInterface).Length>0&&Port(d,o.MappedInterface).Length>0&&Mapped(d,o)!=0;
    private static IEnumerable<KeyValuePair<string,TopologyAsaObject>> Rules(TopologyDevice d)=>d.Cli.Asa.Objects.Where(x=>Active(d,x.Value))
        .OrderBy(x=>x.Value.Translation=="static"?0:1).ThenBy(x=>(ulong)uint.MaxValue-Mask(x.Value)+1).ThenBy(x=>Ip(x.Value.Address)).ThenBy(x=>x.Key,StringComparer.Ordinal);
    internal static bool Owns(TopologyDevice d,string port,uint address)=>d.Kind=="Firewall"&&Rules(d).Any(x=>Port(d,x.Value.MappedInterface)==port&&Mapped(d,x.Value)==address);
    internal static TopologyAccessLists.Packet Incoming(TopologyDevice d,string ingress,TopologyAccessLists.Packet p,bool count,out string requiredExit)
    {
        requiredExit="";if(d.Kind!="Firewall"||ingress.Length==0)return p;var r=State(d);
        foreach(var x in r.Xlates)
            if(x.Outside==ingress&&x.Mapped==p.Destination&&x.Real.Protocol==p.Protocol&&x.Real.Destination==p.Source&&
                (p.Protocol=="icmp"?p.IcmpType=="echo-reply"&&p.DestinationPort==x.Port:p.DestinationPort==x.Port&&p.SourcePort==x.Real.DestinationPort))
            {requiredExit=x.Inside;if(count)r.Untranslate[x.Object]=r.Untranslate.GetValueOrDefault(x.Object)+1;return p with{Destination=x.Real.Source,DestinationPort=x.Real.SourcePort};}
        foreach(var pair in Rules(d).Where(x=>x.Value.Translation=="static"))
        {
            var o=pair.Value;if(Port(d,o.MappedInterface)!=ingress||Mapped(d,o)!=p.Destination||o.Protocol.Length>0&&(o.Protocol!=p.Protocol||o.MappedPort!=p.DestinationPort))continue;
            requiredExit=Port(d,o.RealInterface);if(count)r.Untranslate[pair.Key]=r.Untranslate.GetValueOrDefault(pair.Key)+1;
            return p with{Destination=Ip(o.Address),DestinationPort=o.Protocol.Length>0?o.RealPort:p.DestinationPort};
        }
        return p;
    }
    internal static bool Outgoing(TopologyDevice d,string ingress,string egress,ref TopologyAccessLists.Packet p,bool count)
    {
        if(d.Kind!="Firewall"||ingress.Length==0)return true;var r=State(d);
        // An established PAT tuple retains its allocated wire address and port.
        var original=p;
        var old=r.Xlates.FirstOrDefault(x=>x.Inside==ingress&&x.Outside==egress&&x.Real.Source==original.Source&&x.Real.Destination==original.Destination&&x.Real.Protocol==original.Protocol&&x.Real.SourcePort==original.SourcePort&&x.Real.DestinationPort==original.DestinationPort);
        if(old!=null){if(count)r.Translate[old.Object]=r.Translate.GetValueOrDefault(old.Object)+1;p=p with{Source=old.Mapped,SourcePort=old.Port};return true;}
        foreach(var pair in Rules(d))
        {
            var o=pair.Value;
            if(Port(d,o.RealInterface)!=ingress||Port(d,o.MappedInterface)!=egress||(p.Source&Mask(o))!=Ip(o.Address)||o.Protocol.Length>0&&(o.Protocol!=p.Protocol||o.RealPort!=p.SourcePort))continue;
            uint mapped=Mapped(d,o);int port=p.SourcePort;
            if(o.Translation=="dynamic")
            {
                if(p.Protocol is not ("icmp" or "tcp" or "udp"))return false;
                if(p.Protocol=="icmp"&&p.IcmpType!="echo")return false;
                if(r.Xlates.Count>=4096)return false;
                string protocol=p.Protocol;
                bool Used(int n)=>r.Xlates.Any(x=>x.Mapped==mapped&&x.Real.Protocol==protocol&&x.Port==n)||Rules(d).Any(x=>x.Value.Translation=="static"&&Mapped(d,x.Value)==mapped&&(x.Value.Protocol.Length==0||x.Value.Protocol==protocol&&x.Value.MappedPort==n));
                if(port<=0||Used(port)){port=1024;while(port<=65535&&Used(port))port++;if(port>65535)return false;}
                r.Xlates.Add(new(pair.Key,ingress,egress,p,mapped,port,Clock().AddSeconds(p.Protocol=="icmp"?60:p.Protocol=="udp"?120:300)));
            }
            else if(o.Protocol.Length>0)port=o.MappedPort;
            if(count)r.Translate[pair.Key]=r.Translate.GetValueOrDefault(pair.Key)+1;p=p with{Source=mapped,SourcePort=port};return true;
        }
        return true; // ASA NAT is optional when the original addresses have a valid return route.
    }
    internal static IEnumerable<(string Address,int Port)> Published(NetworkTopologyData t,string address,int port)
    {
        foreach(var d in t.Devices.Where(d=>d.Kind=="Firewall"))foreach(var pair in Rules(d).Where(x=>x.Value.Translation=="static"))
        {var o=pair.Value;if(Mapped(d,o)==Ip(address)&&(o.Protocol.Length==0||o.Protocol=="tcp"&&o.MappedPort==port))yield return (o.Address,o.Protocol.Length>0?o.RealPort:port);}
    }
    internal static Func<string?> PinSession(NetworkTopologyData t,string source,string remote,int port)
    {
        var pins=t.Devices.Where(d=>d.Kind=="Firewall").Select(d=>(Device:d,Runtime:State(d))).Select(x=>(x.Device,x.Runtime,Config:x.Runtime.Config)).Where(x=>
            x.Runtime.Xlates.Any(e=>e.Real.Source==Ip(source)&&e.Real.Destination==Ip(remote)&&e.Real.Protocol=="tcp"&&e.Real.SourcePort==49152&&e.Real.DestinationPort==port)||
            Rules(x.Device).Any(e=>e.Value.Translation=="static"&&(Ip(e.Value.Address)==Ip(source)||Mapped(x.Device,e.Value)==Ip(remote)))).ToArray();
        var entries=pins.SelectMany(x=>x.Runtime.Xlates.Where(e=>e.Real.Source==Ip(source)&&e.Real.Destination==Ip(remote)&&e.Real.Protocol=="tcp"&&e.Real.SourcePort==49152&&e.Real.DestinationPort==port).Select(e=>(x.Device,x.Runtime,Entry:e))).ToArray();
        return ()=>
        {
            foreach(var pin in pins)if(!t.Devices.Contains(pin.Device)||(!ReferenceEquals(State(pin.Device),pin.Runtime)||pin.Runtime.Config!=pin.Config))return "ASA NAT state cleared, reloaded or reconfigured; connection closed.";
            foreach(var pin in entries)if(!State(pin.Device).Xlates.Contains(pin.Entry))return "ASA PAT translation expired; connection closed.";
            return null;
        };
    }
    internal static string ShowNat(TopologyDevice d)
    {
        var r=State(d);return "Auto NAT Policies (Section 2, simulated)\n"+string.Join("\n",Rules(d).Select(x=>$"{x.Key}: {Rule(x.Value)}; translate_hits={r.Translate.GetValueOrDefault(x.Key)} untranslate_hits={r.Untranslate.GetValueOrDefault(x.Key)}"));
    }
    internal static string ShowXlate(TopologyDevice d)
    {
        var r=State(d);var rows=Rules(d).Where(x=>x.Value.Translation=="static").Select(x=>$"static {x.Value.Protocol} {x.Value.RealInterface}:{x.Value.Address}{(x.Value.Protocol.Length>0?":"+x.Value.RealPort:"")} -> {x.Value.MappedInterface}:{TopologyStaticRouting.Format(Mapped(d,x.Value))}{(x.Value.Protocol.Length>0?":"+x.Value.MappedPort:"")}").ToList();
        rows.AddRange(r.Xlates.Select(x=>$"dynamic {x.Real.Protocol} {TopologyStaticRouting.Format(x.Real.Source)}:{x.Real.SourcePort} -> {TopologyStaticRouting.Format(x.Mapped)}:{x.Port}"));
        return $"{rows.Count} simulated translations ({r.Xlates.Count} dynamic)\n"+string.Join("\n",rows);
    }
    internal static string Rule(TopologyAsaObject o)=>$"nat ({o.RealInterface},{o.MappedInterface}) {o.Translation} {o.MappedAddress}"+(o.Protocol.Length>0?$" service {o.Protocol} {o.RealPort} {o.MappedPort}":"");
    internal static void Append(StringBuilder sb,TopologyAsaSettings a)
    {
        foreach(var pair in a.Objects.OrderBy(x=>x.Key,StringComparer.Ordinal))
        {
            sb.Append("\nobject network ").Append(pair.Key);var o=pair.Value;
            if(o.Address.Length>0)sb.Append(o.Mask=="255.255.255.255"?"\n host ":"\n subnet ").Append(o.Address).Append(o.Mask=="255.255.255.255"?"":" "+o.Mask);
            if(o.Translation.Length>0)sb.Append("\n ").Append(Rule(o));
        }
    }
}

public sealed partial class TopologyCliEngine
{
    private string _asaObject="";
    private IEnumerable<string[]> AsaNatRules()
    {
        foreach(var s in new[]{"show nat","show xlate","show running-config object","clear xlate"})yield return s.Split(' ');
        if(_mode>=2)foreach(var s in new[]{"object network <name>","no object network <name>"})yield return s.Split(' ');
        if(_mode==16)foreach(var s in new[]{"host <address>","subnet <network> <mask>","no nat <interfaces> <kind> <mapped>","nat <interfaces> dynamic interface","nat <interfaces> static <address>","nat <interfaces> static <address> service <protocol> <real-port> <mapped-port>"})yield return s.Split(' ');
    }
    private bool ExecuteAsaNat(string[] w,out string result)
    {
        result="";var matches=AsaNatRules().Where(r=>r.Length==w.Length&&r.Select((v,i)=>Parameter(v)||v.StartsWith(w[i],StringComparison.OrdinalIgnoreCase)).All(x=>x)).ToArray();
        if(matches.Length==1)w=matches[0].Select((v,i)=>Parameter(v)?w[i]:v).ToArray();
        string c=string.Join(" ",w);bool no=w[0]=="no";int off=no?1:0;if(w.Length<=off)return false;
        if(c=="exit"&&_mode==16){_mode=2;return true;}
        bool relevant=w[off] is "object" or "nat" ||_mode==16&&w[off] is "host" or "subnet"||c is "show nat" or "show xlate" or "clear xlate" or "show running-config object";
        if(!relevant)return false;
        if(_mode==0){result="% Privileged mode required. Enter enable.";return true;}
        if(c=="show nat"){result=TopologyAsaNat.ShowNat(_device);return true;}
        if(c=="show xlate"){result=TopologyAsaNat.ShowXlate(_device);return true;}
        if(c=="show running-config object"){var sb=new StringBuilder();TopologyAsaNat.Append(sb,_state.Asa);result=sb.ToString().TrimStart();return true;}
        if(c=="clear xlate"){TopologyAsaNat.Clear(_device);TopologyAsaPolicy.Clear(_device);return true;}
        if(_mode<2){result="% Enter configure terminal first.";return true;}
        bool valid=false;var objects=_state.Asa.Objects;
        if(w.Length==off+3&&w[off]=="object"&&w[off+1]=="network")
        {
            string name=w[off+2];if(!Regex.IsMatch(name,"^[A-Za-z][A-Za-z0-9_-]{0,47}$")){result="% Invalid object name.";return true;}
            if(no&&TopologyAsaGroups.ObjectUsed(_state.Asa,name)){result="% Object is referenced by an ACL or network object-group.";return true;}
            if(no){objects.Remove(name);if(_asaObject==name){_asaObject="";_mode=2;}}
            else {if(!objects.ContainsKey(name))objects[name]=new();_asaObject=name;_mode=16;}valid=true;
        }
        else if(_mode==16&&objects.TryGetValue(_asaObject,out var current))
        {
            var proposed=JsonSerializer.Deserialize<TopologyAsaObject>(JsonSerializer.Serialize(current))!;
            if(w.Length==2&&w[0]=="host"&&TopologyDhcpServer.Unicast(w[1],out _)){proposed.Address=w[1];proposed.Mask="255.255.255.255";valid=true;}
            else if(w.Length==3&&w[0]=="subnet"&&TopologyStaticRouting.ParseIp(w[1],out uint network)&&TopologyStaticRouting.ParseMask(w[2],out uint mask)&&mask>0&&(network&mask)==network){proposed.Address=w[1];proposed.Mask=w[2];valid=true;}
            else if(w[off]=="nat"&&(w.Length==off+4||w.Length==off+8))
            {
                var pair=Regex.Match(w[off+1],"^\\(([A-Za-z][A-Za-z0-9_-]*),([A-Za-z][A-Za-z0-9_-]*)\\)$");
                if(pair.Success&&TopologyAsaNat.Port(_device,pair.Groups[1].Value).Length>0&&TopologyAsaNat.Port(_device,pair.Groups[2].Value).Length>0&&pair.Groups[1].Value!=pair.Groups[2].Value)
                {
                    proposed.RealInterface=pair.Groups[1].Value;proposed.MappedInterface=pair.Groups[2].Value;proposed.Translation=w[off+2];proposed.MappedAddress=w[off+3];proposed.Protocol="";proposed.RealPort=proposed.MappedPort=0;
                    bool service=w.Length==off+8;
                    if(service&&w[off+4]=="service"&&w[off+5] is "tcp" or "udp"&&int.TryParse(w[off+6],out int real)&&real>0&&real<=65535&&int.TryParse(w[off+7],out int mapped)&&mapped>0&&mapped<=65535){proposed.Protocol=w[off+5];proposed.RealPort=real;proposed.MappedPort=mapped;}
                    valid=proposed.Address.Length>0&&(!service||proposed.Protocol.Length>0)&&
                        (proposed.Translation=="dynamic"&&proposed.MappedAddress=="interface"&&!service||proposed.Translation=="static"&&proposed.Mask=="255.255.255.255"&&(TopologyDhcpServer.Unicast(proposed.MappedAddress,out _)||proposed.MappedAddress=="interface"&&service));
                    if(valid&&no){if(TopologyAsaNat.Rule(current)==TopologyAsaNat.Rule(proposed))proposed=new(){Address=current.Address,Mask=current.Mask};else proposed=current;}
                }
            }
            if(valid)
            {
                if(proposed.Translation=="static"&&proposed.Mask!="255.255.255.255")valid=false;
                uint mapped=proposed.MappedAddress=="interface"&&_state.Running.TryGetValue(TopologyAsaNat.Port(_device,proposed.MappedInterface),out var port)?(TopologyStaticRouting.ParseIp(port.Address,out var parsed)?parsed:0):(TopologyStaticRouting.ParseIp(proposed.MappedAddress,out var parsed2)?parsed2:0);
                if(proposed.Translation=="static"&&(!proposed.Protocol.Any()&&_state.Running.Values.Any(i=>TopologyStaticRouting.ParseIp(i.Address,out uint own)&&own==mapped)||mapped==0))valid=false;
                if(proposed.Translation=="static"&&objects.Any(x=>x.Key!=_asaObject&&x.Value.Translation=="static"&&x.Value.MappedInterface==proposed.MappedInterface&&TopologyAsaNat.Mapped(_device,x.Value)==mapped&&(x.Value.Protocol.Length==0||proposed.Protocol.Length==0||x.Value.Protocol==proposed.Protocol&&x.Value.MappedPort==proposed.MappedPort)))valid=false;
                if(valid)objects[_asaObject]=proposed;
            }
        }
        if(valid){TopologyAsaNat.Clear(_device);TopologyAsaPolicy.Clear(_device);ConfigurationChanged?.Invoke();}
        else result="% Invalid or conflicting ASA object NAT. Supported: host/subnet with dynamic interface PAT; host static address, optionally service tcp/udp real-port mapped-port.";
        return true;
    }
}
