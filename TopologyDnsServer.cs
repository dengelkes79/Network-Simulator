using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Sockets;

namespace CertExamStudio_V2._0;

// A bounded Linux/BIND service profile, not an embedded Linux VM. No host DNS or sockets.
public sealed class TopologyDnsSettings
{
    public string OperatingSystem { get; set; } = "Linux (Debian-style BIND profile)";
    public bool Enabled { get; set; }
    public bool LearnDhcpRecords { get; set; }
    public Dictionary<string,string> Records { get; set; } = new(StringComparer.OrdinalIgnoreCase);
    public Dictionary<string,string> AaaaRecords { get; set; } = new(StringComparer.OrdinalIgnoreCase);
    public Dictionary<string,string> MxRecords { get; set; } = new(StringComparer.OrdinalIgnoreCase);
    public Dictionary<string,string> PtrRecords { get; set; } = new(StringComparer.OrdinalIgnoreCase);
}
internal static class TopologyDnsServer
{
    internal static bool Supported(TopologyDevice device) => device.Kind=="DNSServer";
    internal static string SetRecord(TopologyDevice device,string name,string address,bool remove=false,bool aaaa=false)
    {
        if(!Supported(device))return "This device does not provide DNS service.";
        if(!TopologyHostResolver.Name(name,out var key))return "Enter a valid hostname, such as r1 or r1.lab.example.";
        if(!remove)
        {
            if(aaaa)
            {
                if(address.Contains('%') || !IPAddress.TryParse(address,out var ipv6) ||
                   ipv6.AddressFamily!=AddressFamily.InterNetworkV6 || ipv6.IsIPv4MappedToIPv6 ||
                   ipv6.IsIPv6Multicast || ipv6.Equals(IPAddress.IPv6Any))
                    return "Enter an IPv6 unicast address without a prefix length or zone ID.";
                address=ipv6.ToString();
            }
            else if(!TopologyDhcpServer.Unicast(address,out _))return "Enter a unicast IPv4 address.";
        }
        var records=aaaa?device.Cli.DnsServer.AaaaRecords:device.Cli.DnsServer.Records;
        if(remove)records.Remove(key);
        else { if(records.Count>=4096&&!records.ContainsKey(key))return "DNS record limit reached (4096)."; records[key]=address; }
        return "";
    }
    internal static string SetMxRecord(TopologyDevice device, string name, string value, bool remove = false)
    {
        if (!Supported(device)) return "This device does not provide DNS service.";
        if (!TopologyHostResolver.Name(name, out var key)) return "Invalid mail domain.";
        var records = device.Cli.DnsServer.MxRecords;
        if (remove)
        {
            records.Remove(key);
            return "";
        }

        var fields = value.Split(' ', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        if (fields.Length != 2 || !ushort.TryParse(fields[0], out var preference) ||
            !TopologyHostResolver.Name(fields[1], out var exchange))
            return "Enter an MX preference and exchange hostname, such as 10 mail.lab.example.";
        if (records.Count >= 4096 && !records.ContainsKey(key)) return "DNS record limit reached (4096).";
        records[key] = $"{preference} {exchange}";
        return "";
    }

    internal static bool ReverseName(string name,out string key)
    {
        key="";string candidate=name.Trim().TrimEnd('.').ToLowerInvariant();
        if(candidate.EndsWith(".in-addr.arpa",StringComparison.Ordinal))
        {
            var octets=candidate[..^13].Split('.');
            if(octets.Length!=4)return false;
            candidate=string.Join(".",octets.Reverse());
        }
        if(!TopologyDhcpServer.Unicast(candidate,out _))return false;
        key=string.Join(".",candidate.Split('.').Reverse())+".in-addr.arpa";return true;
    }
    internal static string SetPtrRecord(TopologyDevice device,string name,string target,bool remove=false)
    {
        if(!Supported(device))return "This device does not provide DNS service.";
        if(!ReverseName(name,out var key))return "Enter a unicast IPv4 address or full IPv4 in-addr.arpa name.";
        if(!remove && !TopologyHostResolver.Name(target,out _))
            return "Enter a valid target hostname, such as r1 or r1.lab.example.";
        var records=device.Cli.DnsServer.PtrRecords;
        if(remove)records.Remove(key);
        else
        {
            if(records.Count>=4096&&!records.ContainsKey(key))return "PTR record limit reached (4096).";
            TopologyHostResolver.Name(target,out var normalized);records[key]=normalized;
        }
        return "";
    }
    // Resolve against live leases without modifying the manually configured zone.
    private static IEnumerable<(string Name,string Address)> DhcpRecords(NetworkTopologyData topology,string serverAddress)
    {
        var now=DateTime.UtcNow;
        var servers=topology.Devices.Where(device=>device.Cli.DhcpBindings.Count>0)
            .ToLookup(device=>device.Id,StringComparer.Ordinal);
        foreach(var client in topology.Devices)
        foreach(var (port,lease) in client.Cli.HostDhcpLeases)
        {
            if(lease.Released||lease.ExpiresUtc<=now||lease.Dns!=serverAddress||
                !client.Cli.Running.TryGetValue(port,out var nic)||!nic.DhcpEnabled||nic.Address!=lease.Address||
                !TopologyDhcpServer.Unicast(lease.Address,out _))continue;
            var clientId=TopologyDhcpServer.ClientId(client,port);
            if(!servers[lease.ServerId].Any(server=>server.Cli.DhcpBindings.Any(binding=>
                binding.ClientId==clientId&&binding.Address==lease.Address&&
                (!binding.ExpiresUtc.HasValue||binding.ExpiresUtc>now))))continue;
            var hostname=client.DisplayHostname.TrimEnd('.');
            var suffix=lease.DomainName.TrimEnd('.');
            var candidate=hostname.Contains('.')||suffix.Length==0?hostname:hostname+"."+suffix;
            if(TopologyHostResolver.Name(candidate,out var name))yield return (name,lease.Address);
        }
    }

    internal static IEnumerable<(string Name, string Value)> LearnedRecords(
        NetworkTopologyData topology, TopologyDevice device, string type)
    {
        var settings = device.Cli.DnsServer;
        if (!settings.Enabled || !settings.LearnDhcpRecords || !TopologyDevicePower.Ready(device) ||
            type is not ("A" or "PTR")) yield break;

        bool reverse = type == "PTR";
        var manual = reverse ? settings.PtrRecords : settings.Records;
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var (port, nic) in device.Cli.Running)
        {
            if (!TopologyDhcpServer.Unicast(nic.Address, out _) ||
                !TopologyLinkRuntime.IsOperational(topology, device, port)) continue;
            foreach (var record in DhcpRecords(topology, nic.Address))
            {
                string name = record.Name;
                if (reverse && !ReverseName(record.Address, out name)) continue;
                if (!manual.ContainsKey(name) && seen.Add(name))
                    yield return (name, reverse ? record.Name : record.Address);
            }
        }
    }

    internal static bool Query(NetworkTopologyData? topology,TopologyDevice client,string name,string serverAddress,bool tcp,
        out string address,out string status,bool ptr=false,bool aaaa=false,bool mx=false)
    {
        address="";status="";
        ptr=!mx && !aaaa && (ptr || TopologyStaticRouting.ParseIp(name,out _) || name.TrimEnd('.').EndsWith(".in-addr.arpa",StringComparison.OrdinalIgnoreCase));
        string key;
        if(!(ptr?ReverseName(name,out key):TopologyHostResolver.Name(name,out key))){status="Invalid DNS name.";return false;}
        bool ipv6 = TopologyIpv6StaticForwarding.Unicast(serverAddress, out var ipv6Address);
        if (topology == null || (!ipv6 && !TopologyDhcpServer.Unicast(serverAddress, out _)))
        { status = "No valid DNS server configured."; return false; }
        TopologyDevice? serverDevice;
        bool reachable = ipv6
            ? TopologyIpv6StaticForwarding.DnsFlow(topology, client, ipv6Address, tcp, out serverDevice)
            : TopologyStaticRouting.ServiceFlow(client, topology, serverAddress, tcp ? "tcp" : "udp", 53000, 53,
                server => Supported(server) && server.Cli.DnsServer.Enabled, out serverDevice,
                mx ? "DNS MX query (simulated)" : "DNS");
        if (!reachable)
        {status="DNS request timed out (service, route, return path or ACL unavailable).";return false;}
        var settings=serverDevice!.Cli.DnsServer;
        var records=mx?settings.MxRecords:ptr?settings.PtrRecords:aaaa?settings.AaaaRecords:settings.Records;
        if(records.TryGetValue(key,out var value))
        {address=value;status="NOERROR";return true;}
        bool dynamicNameExists=false;
        if(settings.LearnDhcpRecords)
        {
            foreach(var record in DhcpRecords(topology,serverAddress))
            {
                if(ptr)
                {
                    if(!ReverseName(record.Address,out var reverse)||reverse!=key)continue;
                    address=record.Name;status="NOERROR";return true;
                }
                if (!ExistsAtOrBelow(record.Name, key)) continue;
                dynamicNameExists = true;
                if (!mx && !aaaa && record.Name.Equals(key, StringComparison.OrdinalIgnoreCase))
                {address=record.Address;status="NOERROR";return true;}
            }
        }
        // A name that has descendants exists even if it has no records of its own.
        bool nameExists = dynamicNameExists || settings.Records.Keys.Concat(settings.AaaaRecords.Keys)
            .Concat(settings.PtrRecords.Keys).Concat(settings.MxRecords.Keys).Any(recordOwner => ExistsAtOrBelow(recordOwner, key));
        status = nameExists ? "NOERROR" : "NXDOMAIN";
        return false;
    }

    private static bool ExistsAtOrBelow(string name, string owner) =>
        name.Equals(owner, StringComparison.OrdinalIgnoreCase) ||
        name.EndsWith("." + owner, StringComparison.OrdinalIgnoreCase);

    internal static string Lookup(NetworkTopologyData topology,TopologyDevice client,string name,string? server=null,bool tcp=false,bool shortOutput=false,bool ptr=false,bool aaaa=false,bool mx=false)
    {
        ptr=!mx && !aaaa && (ptr || TopologyStaticRouting.ParseIp(name,out _) || name.TrimEnd('.').EndsWith(".in-addr.arpa",StringComparison.OrdinalIgnoreCase));
        if (string.IsNullOrEmpty(server))
        {
            server = client.Cli.HostDnsServer;
            if (string.IsNullOrEmpty(server))
            {
                foreach (string port in client.Interfaces)
                {
                    if (client.Cli.Running.GetValueOrDefault(port)?.Ipv6Autoconfig != true) continue;
                    var options = TopologyIpv6StaticForwarding.Discover(topology, client, port);
                    if (options.DnsServer.Length == 0) continue;
                    server = options.DnsServer;
                    if (!ptr && !name.Contains('.') && options.Domain.Length != 0) name += "." + options.Domain;
                    break;
                }
            }
        }
        bool ok=Query(topology,client,name,server??"",tcp,out var address,out var status,ptr,aaaa,mx);
        if(shortOutput)return ok?address:status is "NXDOMAIN" or "NOERROR"?"":";; "+status;
        return "Server: "+(string.IsNullOrEmpty(server)?"(not configured)":server)+"\nTransport: "+(tcp?"TCP":"UDP")+"/53\nStatus: "+status+
            (ok?(mx?"\nName: "+name+"\nMX: "+address:ptr?"\nName: "+address+"\nAddress: "+(ReverseName(name,out var reverse)?string.Join(".",reverse[..^13].Split('.').Reverse()):name):"\nName: "+name+"\nAddress: "+address):"");
    }
    internal static TopologyHostCommandResult Execute(NetworkTopologyData topology,TopologyDevice device,string command)
    {
        var result=new TopologyHostCommandResult();
        var words=command.Trim().Split(' ',StringSplitOptions.RemoveEmptyEntries).ToList();
        if(words.Count==0)return result;
        if(words[0]=="sudo")words.RemoveAt(0);
        string line=string.Join(" ",words);
        if(line=="help" || line=="?")result.Output="Linux DNS service profile (simulated)\nConfigure persistent IPv4 and A/AAAA/PTR/MX records in the device tabs.\nSupported commands:\n  hostname\n  uname -a\n  ip address show\n  ip route show\n  cat /etc/resolv.conf\n  systemctl start|stop|restart|status bind9\n  dig [@server] <name> [A|AAAA|PTR|MX] [+tcp] [+short]\n  dig [@server] -x <IPv4> [+tcp] [+short]\n  host <name> [server]\n  nslookup [-type=AAAA] <name> [server]\n  ping <destination>\n  traceroute <destination>\n  clear\n  exit";
        else if(line=="hostname")result.Output=device.DisplayHostname;
        else if(line=="uname -a")result.Output="Linux "+device.DisplayHostname+" CertExam simulated DNS service profile";
        else if(line is "ip address show" or "ip addr" or "ip a")result.Output=string.Join("\n",device.Cli.Running.Select(i=>i.Key+": "+(i.Value.AdminUp?"UP":"DOWN")+"\n    inet "+i.Value.Address+" netmask "+i.Value.Mask));
        else if(line is "ip route" or "ip route show")result.Output=TopologyStaticRouting.Show(device,topology);
        else if(line=="cat /etc/resolv.conf")result.Output="nameserver "+device.Cli.HostDnsServer;
        else if(words.Count==3&&words[0]=="systemctl"&&words[2] is "bind9" or "bind9.service" or "named" or "named.service")
        {
            if(words[1]=="status")result.Output="bind9.service - simulated BIND DNS\nActive: "+(device.Cli.DnsServer.Enabled?"active (running)":"inactive (dead)");
            else if(words[1] is "start" or "stop" or "restart")
            {device.Cli.DnsServer.Enabled=words[1]!="stop";result.Changed=true;result.Output="";}
            else result.Output="Supported systemctl actions: start, stop, restart, status.";
        }
        else if(words[0]=="dig")
        {
            string? server=null,name=null;bool invalid=false,ptr=false,aaaa=false,mx=false;
            foreach(string word in words.Skip(1))
                if(word.StartsWith('@')){if(server!=null)invalid=true;server=word[1..];}
                else if(word is "-x" || word.Equals("PTR",StringComparison.OrdinalIgnoreCase)){ptr=true;}
                else if(word.Equals("AAAA",StringComparison.OrdinalIgnoreCase)){aaaa=true;}
                else if(word.Equals("MX",StringComparison.OrdinalIgnoreCase)){mx=true;}
                else if(word is "+tcp" or "+short" || word.Equals("A",StringComparison.OrdinalIgnoreCase)){}
                else if(name==null&&!word.StartsWith('+'))name=word;
                else invalid=true;
            result.Output=invalid||name==null||(ptr&&aaaa||mx&&(ptr||aaaa))?"Usage: dig [@server] <name> [A|AAAA|PTR|MX] [+tcp] [+short]":Lookup(topology,device,name,server,words.Contains("+tcp"),words.Contains("+short"),ptr,aaaa,mx);
        }
        else if(words[0]=="nslookup" && words.Count is 3 or 4 && words[1].Equals("-type=AAAA",StringComparison.OrdinalIgnoreCase))
            result.Output=Lookup(topology,device,words[2],words.Count==4?words[3]:null,aaaa:true);
        else if(words[0] is "host" or "nslookup")
            result.Output=words.Count is 2 or 3?Lookup(topology,device,words[1],words.Count==3?words[2]:null):"Usage: "+words[0]+" <name> [server]";
        else if(words.Count==2&&words[0]=="ping")
        { if(TopologyHostResolver.TryResolve(device,words[1],out var ip,out var error,topology))result.Ping=new(ip,4);else result.Output=error; }
        else if(words.Count==2&&words[0]=="traceroute")result.Output=TopologyStaticRouting.Trace(device,topology,words[1]);
        else if(line=="clear")result.Clear=true;
        else if(line=="exit")result.Close=true;
        else result.Output="Command is not supported by the simulated Linux DNS profile. Type help.";
        return result;
    }
}
