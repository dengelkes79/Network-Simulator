using System;
using System.Collections.Generic;
using System.Linq;

namespace CertExamStudio_V2._0;

public sealed partial class TopologyCliEngine
{
    private IEnumerable<string[]> NatGrammar(int mode)
    {
        if(_device.Kind!="Router")yield break;
        string[] commands=mode switch
        {
            1=>new[]{"show ip nat translations","show ip nat statistics","clear ip nat translation *"},
            3=>new[]{"ip nat inside","ip nat outside","no ip nat inside","no ip nat outside"},
            2=>new[]{"ip nat inside source static <ip> <ip>","no ip nat inside source static <ip> <ip>",
                "ip nat pool <name> <ip> <ip> netmask <mask>","no ip nat pool <name>",
                "ip nat inside source list <name> pool <name>","ip nat inside source list <name> pool <name> overload",
                "ip nat inside source list <name> interface <interface> overload",
                "no ip nat inside source list <name> pool <name>","no ip nat inside source list <name> pool <name> overload",
                "no ip nat inside source list <name> interface <interface> overload",
                "ip nat translation timeout <seconds>","ip nat translation icmp-timeout <seconds>",
                "ip nat translation udp-timeout <seconds>","ip nat translation tcp-timeout <seconds>",
                "no ip nat translation timeout","no ip nat translation icmp-timeout", "no ip nat translation udp-timeout","no ip nat translation tcp-timeout"},
            _=>Array.Empty<string>()
        };
        foreach(var c in commands)yield return c.Split(' ');
        if(mode!=2)yield break;
        foreach(string protocol in new[]{"tcp","udp"})
        foreach(string prefix in new[]{"","no "})
            yield return (prefix+$"ip nat inside source static {protocol} <ip> <port> <ip> <port>").Split(' ');
    }
    private bool ExecuteNat(string[] tokens,out string response)
    {
        response="";
        string command=string.Join(" ",tokens);var n=_state.RoutingFeatures.Nat;
        if(command=="show ip nat translations"){response=TopologyNat.Show(n);return true;}
        if(command=="show ip nat statistics"){response=TopologyNat.Statistics(n);return true;}
        if(command=="clear ip nat translation *"){n.State.Entries.Clear();return true;}
        bool no=tokens[0]=="no";var t=no?tokens.Skip(1).ToArray():tokens;
        if(t.Length<3||t[0]!="ip"||t[1]!="nat")return false;
        if(_device.Kind!="Router"){response="% This NAT implementation requires a router.";return true;}
        bool Host(string text,out uint ip)=>TopologyStaticRouting.ParseIp(text,out ip)&&ip!=0&&(ip>>24) is not (0 or 127 or >=224);
        string? Port(string text)=>_device.Interfaces.FirstOrDefault(p=>p.Equals(text,StringComparison.OrdinalIgnoreCase)||
            p.Replace("GigabitEthernet","g",StringComparison.OrdinalIgnoreCase).Equals(text,StringComparison.OrdinalIgnoreCase)||
            p.Replace("FastEthernet","f",StringComparison.OrdinalIgnoreCase).Equals(text,StringComparison.OrdinalIgnoreCase));
        if(_mode==3&&t.Length==3&&t[2] is "inside" or "outside")
        {
            if(_iface.StartsWith("Loopback",StringComparison.OrdinalIgnoreCase)||_iface=="Null0")
            {response="% Assign NAT roles to routed physical interfaces.";return true;}
            if(no){if(n.Interfaces.GetValueOrDefault(_iface)==t[2])n.Interfaces.Remove(_iface);}
            else n.Interfaces[_iface]=t[2];
        }
        else if(_mode==2 && t.Length is 7 or 10 && t[2]=="inside" && t[3]=="source" && t[4]=="static")
        {
            bool transport=t.Length==10;
            string protocol=transport?t[5]:"";
            int localPort=0,globalPort=0;
            if(transport && (protocol is not ("tcp" or "udp") ||
                !int.TryParse(t[7],out localPort) || localPort is <1 or >65535 ||
                !int.TryParse(t[9],out globalPort) || globalPort is <1 or >65535))
            {response="% Use TCP or UDP and ports from 1 to 65535.";return true;}
            if(!Host(t[transport?6:5],out uint local) || !Host(t[transport?8:6],out uint global) || local==global)
            {response="% Specify distinct unicast inside-local and inside-global IPv4 addresses.";return true;}
            string localAddress=TopologyStaticRouting.Format(local),globalAddress=TopologyStaticRouting.Format(global);
            bool Same(TopologyNatStatic s)=>s.Local==localAddress && s.Global==globalAddress &&
                s.Protocol==protocol && s.LocalPort==localPort && s.GlobalPort==globalPort;
            if(no) { if(n.Statics.RemoveAll(s=>Same(s))==0)return true; }
            else
            {
                if(n.Statics.Any(Same))return true;
                if(n.Statics.Any(s=>(s.Local==localAddress || s.Global==globalAddress) &&
                        (s.Protocol.Length==0 || !transport || s.Protocol==protocol &&
                            (s.Local==localAddress && s.LocalPort==localPort || s.Global==globalAddress && s.GlobalPort==globalPort))) ||
                    n.Pools.Any(p=>TopologyStaticRouting.ParseIp(p.Start,out uint a)&&TopologyStaticRouting.ParseIp(p.End,out uint b)&&global>=a&&global<=b) ||
                    _device.Cli.Running.Any(i=>i.Value.Address==globalAddress && (!transport || n.Interfaces.GetValueOrDefault(i.Key)=="inside")))
                {response="% NAT mapping conflicts with an existing mapping, pool or router address.";return true;}
                n.Statics.Add(new(){Local=localAddress,Global=globalAddress,Protocol=protocol,LocalPort=localPort,GlobalPort=globalPort});
            }
        }
        else if(_mode==2&&t[2]=="pool")
        {
            if(no){if(t.Length!=4)return false;if(n.Rules.Any(r=>r.Pool.Equals(t[3],StringComparison.OrdinalIgnoreCase))){response="% Remove the NAT source rule before removing its pool.";return true;}n.Pools.RemoveAll(p=>p.Name.Equals(t[3],StringComparison.OrdinalIgnoreCase));}
            else
            {
                if(t.Length!=8||t[6]!="netmask"||!Host(t[4],out uint first)||!Host(t[5],out uint last)||
                    !TopologyStaticRouting.ParseMask(t[7],out uint mask)||mask==0||first>last||last-first>=4096||(first&mask)!=(last&mask)||
                    mask<0xfffffffe&&((first&~mask)==0||(last&~mask)==~mask))
                {response="% Use a unicast pool of 1 to 4096 usable addresses within one subnet and a contiguous netmask.";return true;}
                if(n.Pools.Any(p=>!p.Name.Equals(t[3],StringComparison.OrdinalIgnoreCase)&&TopologyStaticRouting.ParseIp(p.Start,out uint a)&&TopologyStaticRouting.ParseIp(p.End,out uint b)&&first<=b&&last>=a)||
                    n.Statics.Any(s=>TopologyStaticRouting.ParseIp(s.Global,out uint g)&&g>=first&&g<=last)||
                    _device.Cli.Running.Values.Any(i=>TopologyStaticRouting.ParseIp(i.Address,out uint g)&&g>=first&&g<=last))
                {response="% NAT pool overlaps an existing pool, static mapping or router address.";return true;}
                n.Pools.RemoveAll(p=>p.Name.Equals(t[3],StringComparison.OrdinalIgnoreCase));n.Pools.Add(new(){Name=t[3],Start=t[4],End=t[5],Mask=t[7]});
            }
        }
        else if(_mode==2&&t.Length>=8&&t[2]=="inside"&&t[3]=="source"&&t[4]=="list")
        {
            bool overload=t.Length==9&&t[8]=="overload";
            if(t.Length!=8&&!overload)return false;
            string pool=t[6]=="pool"?t[7]:"",port=t[6]=="interface"?Port(t[7])??"":"";
            if(t[6] is not ("pool" or "interface")||t[6]=="interface"&&(port.Length==0||!overload))
            {response="% Use a configured pool or an existing routed interface with overload.";return true;}
            n.Rules.RemoveAll(r=>r.AccessList.Equals(t[5],StringComparison.OrdinalIgnoreCase)&&r.Pool.Equals(pool,StringComparison.OrdinalIgnoreCase)&&r.Interface==port&&r.Overload==overload);
            if(!no)n.Rules.Add(new(){AccessList=t[5],Pool=pool,Interface=port,Overload=overload});
        }
        else if(_mode==2&&t[2]=="translation")
        {
            int seconds=0;
            if(!no&&(t.Length!=5||!int.TryParse(t[4],out seconds)||seconds<1||seconds>604800))
            {response="% NAT timeout must be 1 to 604800 seconds.";return true;}
            switch(t[3])
            {case "timeout":n.TimeoutSeconds=no?86400:seconds;break;case "icmp-timeout":n.IcmpTimeoutSeconds=no?60:seconds;break;
                case "udp-timeout":n.UdpTimeoutSeconds=no?300:seconds;break;case "tcp-timeout":n.TcpTimeoutSeconds=no?86400:seconds;break;default:return false;}
            ConfigurationChanged?.Invoke();return true;
        }
        else return false;
        // Existing mappings cannot outlive edited roles, selectors, pools or rules.
        n.State.Entries.Clear();ConfigurationChanged?.Invoke();return true;
    }
}
