using System;
using System.Collections.Generic;
using System.Linq;
using System.Globalization;
using System.Net;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace CertExamStudio_V2._0;

public sealed class TopologyHostFileSystem
{
    public TopologyHostFileSystem? Linux { get; set; }
    public List<string> Directories { get; set; } = new() { "C:\\" };
    public Dictionary<string, string> Files { get; set; } = new(StringComparer.OrdinalIgnoreCase);
}

internal sealed record TopologyHostPing(string Address, int Count, int PayloadBytes = 32,
    int TimeoutMilliseconds = 4000, int IntervalMilliseconds = 1000, int? DeadlineMilliseconds = null,
    int? HopLimit = null, bool DontFragment = false, string Source = "", bool ReverseLookup = false,
    bool Quiet = false, bool Timestamp = false)
{
    internal bool IsIpv6 => Address.Contains(':');
}
internal sealed record WindowsTrace(string Target, int MaximumHops, int Timeout, bool Numeric, string Family)
{
    internal const string Usage = "tracert [-d] [-h maximum_hops] [-w timeout] [-4 | -6] target_name";

    internal static WindowsTrace? Parse(IReadOnlyList<string> args)
    {
        string? target = null;
        string family = "";
        int maximumHops = 30, timeout = 4000;
        bool numeric = false;
        for (int i = 0; i < args.Count; i++)
        {
            string arg = args[i];
            if (arg.StartsWith('-') || arg.StartsWith('/'))
            {
                switch (arg[1..].ToLowerInvariant())
                {
                    case "d": numeric = true; break;
                    case "4":
                    case "6":
                        if (family.Length > 0 && family != arg[1..]) return null;
                        family = arg[1..];
                        break;
                    case "h":
                        if (++i == args.Count || !int.TryParse(args[i], out maximumHops) ||
                            maximumHops is < 1 or > 255) return null;
                        break;
                    case "w":
                        if (++i == args.Count || !int.TryParse(args[i], out timeout) || timeout < 1) return null;
                        break;
                    default: return null;
                }
            }
            else
            {
                if (target != null || arg.Length == 0) return null;
                target = arg;
            }
        }
        return target == null ? null : new(target, maximumHops, timeout, numeric, family);
    }

    internal string Header(string address) =>
        $"Tracing route to {(string.Equals(Target, address, StringComparison.OrdinalIgnoreCase) ? address : $"{Target} [{address}]")}\nover a maximum of {MaximumHops} hops:\n\n";

    internal static string Timing(double milliseconds) =>
        milliseconds < 1 ? "<1 ms" : $"{(long)milliseconds} ms";

    internal static string Row(int hop, IReadOnlyList<string> times, string? responder) =>
        $"{hop,3}  {times[0],7}  {times[1],7}  {times[2],7}  {responder ?? "Request timed out."}";

    internal string HopName(NetworkTopologyData topology, TopologyDevice source, string address)
    {
        if (!Numeric && !address.Contains(':') && TopologyDnsServer.Query(topology, source, address,
            TopologyDhcpServer.Dns(source), false, out var name, out _, ptr: true))
            return $"{name} [{address}]";
        return address;
    }
}

internal sealed class TopologyHostCommandResult
{
    internal string Output = "";
    internal bool Clear, Close, Changed;
    internal string? RemoteCommand;
    internal TopologyHostPing? Ping;
}

// The same command parser is used by the desktop and portable production tests.
// File operations are confined to the simulated PC's saved virtual C: drive.
internal sealed class TopologyHostShell
{
    private readonly NetworkTopologyData _topology;
    private readonly TopologyDevice _device;
    private readonly bool _bash;
    internal bool IsBash => _bash;
    private string _directory = "C:\\";
    private string LinuxDirectory => _directory == "C:\\" ? "/" : _directory[2..].Replace('\\', '/');
    internal string Prompt => _bash ? "student@" + _device.DisplayHostname + ":" + LinuxDirectory + "$ " : TopologyDnsServer.Supported(_device)?"root@"+_device.DisplayHostname+":~# ":_directory + ">";
    private TopologyHostFileSystem Disk => _bash ? (_device.Cli.HostFileSystem.Linux ??= new()) : _device.Cli.HostFileSystem;
    internal TopologyHostShell(NetworkTopologyData topology, TopologyDevice device, bool bash = false)
    { _bash = bash; _topology = topology; _device = device; _device.Cli.HostFileSystem ??= new(); if(!Disk.Directories.Contains("C:\\")) Disk.Directories.Insert(0,"C:\\"); if(_bash){Disk.Files=new Dictionary<string,string>(Disk.Files,StringComparer.Ordinal);foreach(var dir in new[]{"C:\\home", "C:\\home\\student"})if(!Disk.Directories.Contains(dir))Disk.Directories.Add(dir);_directory="C:\\home\\student";} }
    internal async Task<TopologyHostCommandResult> ExecuteAsync(string command,CancellationToken token, Action<string>? write = null)
    {
        var words=command.Trim().Split(' ',StringSplitOptions.RemoveEmptyEntries);
        if(words.Length==2&&words[0].Equals("ipconfig",StringComparison.OrdinalIgnoreCase)&&words[1].ToLowerInvariant() is "/renew" or "/release"&&TopologyCloudPhysicalDhcp.Configured(_topology))
        {
            var ports=_device.Interfaces.Where(p=>_device.Cli.Running.GetValueOrDefault(p)?.DhcpEnabled==true).ToArray();
            var output=new List<string>();
            foreach(var port in ports)
            {
                var error=await TopologyDhcpServer.ClientActionAsync(_topology,_device,port,words[1].Equals("/renew",StringComparison.OrdinalIgnoreCase),token);
                if(error!=null)output.Add(port+": "+error);
            }
            if(ports.Length==0)output.Add("Select DHCP in the PC IP Configuration first.");
            output.Add(TopologyDhcpServer.IpConfig(_topology,_device,"/all"));return new(){Output=string.Join("\n",output),Changed=true};
        }
        if (!_bash && !TopologyDnsServer.Supported(_device) && _topology.Devices.Contains(_device) &&
            Words(command, out var traceWords) && traceWords.Count > 0 &&
            traceWords[0].ToLowerInvariant() is "tracert" or "traceroute")
        {
            var trace = WindowsTrace.Parse(traceWords.Skip(1).ToArray());
            if (trace == null) return new() { Output = WindowsTrace.Usage };
            if (!ResolveTrace(trace, out var address)) return new() { Output = TraceResolutionError(trace) };
            if (!address.Contains(':') && TopologyCloudHost.External(_topology, address))
            {
                if (TopologyCloudBridge.RoutingConfigured(_topology))
                    return new() { Output = await TopologyCloudBridge.RoutedTraceAsync(
                        _topology, _device, address, true, token, windows: trace) };
                if (TopologyCloudHost.Configured(_topology) || TopologyCloudPhysicalDhcp.Configured(_topology))
                    return new() { Output = "External tracert requires a routed Ethernet bridge." };
            }
            if (address.Contains(':')) return new() { Output = await TopologyIpv6StaticForwarding.TraceAsync(
                _topology, _device, address, trace, write, token) };
            return new() { Output = RunTrace(trace, address) };
        }
        if(words.Length==2&&words[0].ToLowerInvariant() is "tracert" or "traceroute"&&words[1].Contains(':')) return Execute(command);
        if(words.Length==2&&words[0].ToLowerInvariant() is "tracert" or "traceroute"&&TopologyCloudBridge.RoutingConfigured(_topology))
            return new(){Output=await TopologyCloudBridge.RoutedTraceAsync(_topology,_device,words[1],true,token)};
        if(words.Length==2&&words[0].ToLowerInvariant() is "tracert" or "traceroute"&&(TopologyCloudHost.Configured(_topology)||TopologyCloudPhysicalDhcp.Configured(_topology))&&TopologyCloudHost.External(_topology,words[1]))return new(){Output="External traceroute is not supported by the current Cloud connection. Use ping or nslookup."};
        if(words.Length is 2 or 3&&words[0].Equals("nslookup",StringComparison.OrdinalIgnoreCase)&&!words[1].StartsWith("-",StringComparison.Ordinal))
        {
            string server=words.Length==3?words[2]:_device.Cli.HostDnsServer;
            var lookup=await TopologyCloudHost.LookupAsync(_topology,_device,words[1],server,token);
            if(lookup.Handled)return new(){Output=TopologyCloudHost.LookupOutput(server,words[1],lookup)};
        }
        var result=ParseCommand(command);
        if(result.Ping is { IsIpv6: false } && !TopologyStaticRouting.ParseIp(result.Ping.Address,out _))
        {
            string name=result.Ping.Address,server=_device.Cli.HostDnsServer;
            var lookup=await TopologyCloudHost.LookupAsync(_topology,_device,name,server,token);
            if(lookup.Success&&lookup.Values?.Length>0)result.Ping=result.Ping with { Address = lookup.Values[0] };
            else {result.Ping=null;result.Output=lookup.Handled?TopologyCloudHost.LookupOutput(server,name,lookup):"Could not resolve the host using the configured DNS server.";}
        }
        return result;
    }
    private const string WindowsPingUsage = "ping [-4 | -6] [-n count] [-t] [-a] [-v TOS] [-l size] [-f] [-i TTL] [-w timeout_ms] [-S source] <IPv4|IPv6|host>";
    private const string BashPingUsage = "ping [-4 | -6] [-c count] [-s size] [-i interval_s] [-W timeout_s] [-w deadline_s] [-t TTL] [-I source] [-M do|dont] [-n|-H] [-q] [-D] <IPv4|IPv6|host>";

    private const string WindowsPingHelp = "Usage: " + WindowsPingUsage + "\n\n" + """
        Send ICMP echo requests to an IPv4 address, IPv6 address, or host name.

        Options
          -4              Use IPv4.
          -6              Use IPv6.
          -n count        Send 1–1000 requests. The default is 4.
          -t              Ping continuously. Press Ctrl+C to stop and see statistics.
          -a              Try to resolve an IPv4 destination to a host name.
          -l size         Set the echo payload size in bytes. The default is 32.
          -f              Set Don't Fragment for IPv4.
          -i TTL          Set the outgoing IPv4 TTL or IPv6 hop limit (1–255).
          -w timeout_ms   Wait this many milliseconds for each reply. The default is 4000.
          -S source       Use an IP address configured on this PC as the source.
          -v TOS          Accepted for Windows compatibility. This option has no effect.
          /?              Show this help.

        Example
          ping -6 -t 2001:db8:158:1::1

        Custom packet options require a simulated destination. Windows record-route,
        timestamp, source-route, reverse routing header, routing compartment,
        and Hyper-V options (-r, -s, -j, -k, -R, -c, -p) are unavailable.
        """;

    private const string BashPingHelp = "Usage: " + BashPingUsage + "\n\n" + """
        Send ICMP echo requests. Without a count or deadline, ping runs until Ctrl+C.

        Options
          -4, -6          Use IPv4 or IPv6, respectively.
          -c count        Send 1–1000 requests, then stop.
          -s size         Set the echo payload size in bytes. The default is 32.
          -i interval_s   Set the interval between requests in seconds. The default is 1.
          -W timeout_s    Set the per-reply timeout in seconds. The default is 4.
          -w deadline_s   Stop after this many seconds, even if probes are pending.
          -t TTL          Set the outgoing IPv4 TTL or IPv6 hop limit (1–255).
          -I source       Select the source by local IP address or interface name.
          -M do|dont      Set or clear Don't Fragment for IPv4.
          -n              Use numeric output. -H attempts IPv4 reverse lookup.
          -q              Show the header and summary without individual results.
          -D              Prefix individual results with Unix timestamps.
          -h, --help      Show this help.

        Timing options accept fractional seconds.
        Custom packet options require a simulated destination.

        Example
          ping -6 -c 2 -i 0.5 2001:db8:158:1::1
        """;

    private static readonly (string Command, string Description, string Usage)[] Commands = {
        ("?", "Display the list of available commands", "?"),
        ("arp", "Display or clear learned ARP entries", "arp -a | arp -d <IPv4|*>"),
        ("cd", "Display or change the current directory", "cd [path]"),
        ("delete", "Delete a file from the simulated PC", "delete <file>"),
        ("dir", "List files and directories on the simulated PC", "dir [path]"),
        ("exit", "Close this command prompt", "exit"),
        ("ftp", "[pending] FTP client and server services", "ftp <server>"),
        ("hostname", "Display or change the saved PC hostname", "hostname [new-name]"),
        ("help", "Display commands or help for a command", "help [command]"),
        ("ide", "[pending] IOx development environment", "ide"),
        ("ioxclient", "[pending] IOx application development client", "ioxclient"),
        ("ipconfig", "Display IPv4 settings or renew/release DHCP", "ipconfig [/all | /renew | /release]"),
        ("ipv6config", "Show or set static IPv6 addressing", "ipv6config [<interface> <address/prefix> [gateway] | auto <interface> | clear <interface>]"),
        ("js", "[pending] JavaScript interpreter", "js"),
        ("mkdir", "Create a directory on the simulated PC", "mkdir <path>"),
        ("netsh", "Display or configure simulated IPv4 interfaces", "netsh interface [ipv4|ip] show config\nnetsh interface show interface\nnetsh interface ipv4 set address [name=]<interface> [source=]dhcp\nnetsh interface ipv4 set address [name=]<interface> [source=]static <IPv4> <mask> [gateway]\nnetsh interface ipv4 set dnsservers [name=]<interface> static <IPv4>\nnetsh interface ipv4 delete arpcache"),
        ("netstat", "Display active simulated sessions, routes or ICMP counters", "netstat [-a | -n | -an | -r | -s]"),
        ("nslookup", "Query simulated DNS or an explicitly connected host-backed Cloud", "nslookup [-type=AAAA] <name> [server]"),
        ("netconf", "Query or edit a simulated NETCONF endpoint", TopologyYangManagement.NetconfUsage),
        ("restconf", "Query or edit a simulated RESTCONF endpoint", TopologyYangManagement.RestconfUsage),
        ("dot1x", "Authenticate to a wired 802.1X access port", TopologyDot1x.Usage),
        ("httpget", "Request a simulated HTTP test page on TCP port 80", TopologyWebServer.Usage),
        ("ping", "Send simulated or connected host-backed ICMP echo requests", WindowsPingUsage),
        ("python", "[pending] Python interpreter", "python"),
        ("quit", "Close this command prompt", "quit"),
        ("rmdir", "Remove an empty directory", "rmdir <path>"),
        ("snmpgetbulk", "[pending] SNMP GET BULK and device agents", "snmpgetbulk"),
        ("snmpset", "[pending] SNMP SET and device agents", "snmpset"),
        ("ssh", "Open an SSH client session", "ssh -l <username> <destination> | ssh <username>@<destination>"),
        ("telnet", "Open a simulated Telnet client session", "telnet <IPv4|local-name>"),
        ("snmpget", "Query the simulated SNMPv3 uptime object", TopologySnmp.Usage),
        ("tracert", "Trace the simulated route to a destination", WindowsTrace.Usage),
        ("cls", "Clear the terminal screen", "cls"),
        ("echo", "Display text or save it to a simulated file", "echo <text> [> file | >> file]"),
        ("type", "Display a simulated text file", "type <file>")
    };
    internal static string Help(string? name = null)
    {
        if (name == null) return "Available Commands:\n" + string.Join("\n", Commands.Select(c => $"  {c.Command,-13} {c.Description}")) +
            "\n\nFiles belong to this simulated PC. [pending] commands require services not yet implemented.";
        if (name.Equals("ping", StringComparison.OrdinalIgnoreCase)) return WindowsPingHelp;
        if (name == "del") name = "delete"; if (name == "md") name = "mkdir"; if (name == "rd") name = "rmdir"; if (name == "traceroute") name = "tracert";
        var found = Commands.FirstOrDefault(c => c.Command.Equals(name, StringComparison.OrdinalIgnoreCase));
        return found.Command == null ? "No help available for " + name + "." : found.Usage + "\n" + found.Description;
    }
    internal static bool TrySshCommand(string command,out string username,out string address)
    {
        username=address="";var words=command.Split((char[]?)null,StringSplitOptions.RemoveEmptyEntries);
        if(words.Length==0||!words[0].Equals("ssh",StringComparison.OrdinalIgnoreCase))return false;
        if(words.Length==4&&words[1].Equals("-l",StringComparison.OrdinalIgnoreCase)){username=words[2];address=words[3];}
        else if(words.Length==2)
        {
            int at=words[1].IndexOf('@');
            if(at<=0||at==words[1].Length-1||words[1].LastIndexOf('@')!=at)return false;
            username=words[1][..at];address=words[1][(at+1)..];
        }
        return username.Length>0&&address.Length>0&&!username.Contains('@')&&!address.Contains('@')&&!username.StartsWith('-')&&!address.StartsWith('-');
    }
    internal string[] TerminalCompletions(string prefix) => _bash ? new[]{"help","hostname","hostnamectl","whoami","pwd","ls","cd","mkdir","rmdir","cat","rm","echo","clear","ip","ifconfig","ping","httpget","traceroute","nslookup","ssh","telnet","exit"}.Where(c=>c.StartsWith(prefix,StringComparison.Ordinal)).ToArray() : Completions(prefix);
    internal static string[] Completions(string prefix) => Commands.Select(c => c.Command).Where(c => c.StartsWith(prefix, StringComparison.OrdinalIgnoreCase)).OrderBy(c => c).ToArray();
    private static bool Words(string line, out List<string> words)
    {
        words = new(); var word = new StringBuilder(); bool quote = false;
        foreach (char c in line)
        {
            if (c == '"') quote = !quote;
            else if (char.IsWhiteSpace(c) && !quote) { if (word.Length > 0) { words.Add(word.ToString()); word.Clear(); } }
            else word.Append(c);
        }
        if (word.Length > 0) words.Add(word.ToString());
        return !quote;
    }
    private string? Path(string input)
    {
        if(_bash)
        {
            if(input=="~"||input.StartsWith("~/",StringComparison.Ordinal))input="/home/student"+input[1..];
            if(input.Contains(':')||input.Contains('\\'))return null;
        }
        input = input.Replace('/', '\\');
        if (input.StartsWith("\\\\",StringComparison.Ordinal)) return null;
        if (input.Length == 0) return _directory;
        if (input.StartsWith("C:", StringComparison.OrdinalIgnoreCase)) input = input[2..];
        else if (input.Contains(':')) return null;
        string full = input.StartsWith('\\') ? input : _directory[2..].TrimEnd('\\') + "\\" + input;
        var parts = new List<string>();
        foreach (string part in full.Split('\\', StringSplitOptions.RemoveEmptyEntries))
        {
            if (part == ".") continue;
            if (part == "..") { if (parts.Count > 0) parts.RemoveAt(parts.Count - 1); continue; }
            if (part.IndexOfAny(new[]{':','*','?','"','<','>','|'}) >= 0 || part.Any(char.IsControl) || part.EndsWith('.') || part.EndsWith(' ')) return null;
            parts.Add(part);
        }
        string result = "C:\\" + string.Join("\\", parts);
        return result.Length > 240 ? null : result;
    }
    private static string Parent(string path) { int slash = path.LastIndexOf('\\'); return slash <= 2 ? "C:\\" : path[..slash]; }
    private StringComparison PathComparison => _bash ? StringComparison.Ordinal : StringComparison.OrdinalIgnoreCase;
    private string? DirectoryKey(string path) => Disk.Directories.FirstOrDefault(d => d.Equals(path, PathComparison));
    private string? FileKey(string path) => Disk.Files.Keys.FirstOrDefault(f => f.Equals(path, PathComparison));
    private string FileCommand(string command, List<string> args, ref bool changed)
    {
        if (args.Count > 1) return "Use quotes around a path containing spaces.";
        string? path = Path(args.FirstOrDefault() ?? "");
        if (path == null) return "The path is invalid. Only the simulated C: drive is available.";
        if (command == "cd")
        {
            if (args.Count == 0) return _directory;
            var existing = DirectoryKey(path); if (existing == null) return "The system cannot find the path specified.";
            _directory = existing; return "";
        }
        if (command == "dir")
        {
            if (FileKey(path) is string file) return $"Directory of {Parent(file)}\n{Encoding.UTF8.GetByteCount(Disk.Files[file]),10}  {file[(file.LastIndexOf('\\') + 1)..]}";
            if (DirectoryKey(path) == null) return "The system cannot find the path specified.";
            var lines = new List<string> { "Directory of " + path };
            foreach (var dir in Disk.Directories.Where(d => !d.Equals(path,PathComparison) && Parent(d).Equals(path,PathComparison)).OrderBy(d => d)) lines.Add("     <DIR>  " + dir[(dir.LastIndexOf('\\') + 1)..]);
            foreach (var item in Disk.Files.Where(f => Parent(f.Key).Equals(path,PathComparison)).OrderBy(f => f.Key)) lines.Add($"{Encoding.UTF8.GetByteCount(item.Value),10}  {item.Key[(item.Key.LastIndexOf('\\') + 1)..]}");
            return lines.Count == 1 ? lines[0] + "\nDirectory is empty." : string.Join("\n",lines);
        }
        if (args.Count != 1) return Help(command);
        if (command == "mkdir")
        {
            if (DirectoryKey(path) != null || FileKey(path) != null) return "A file or directory with that name already exists.";
            var parents = new Stack<string>(); string at = path;
            while (DirectoryKey(at) == null)
            { if (FileKey(at) != null) return "A file already occupies part of that path."; parents.Push(at); at = Parent(at); }
            if (Disk.Directories.Count + parents.Count > 256) return "The simulated directory limit is 256.";
            while (parents.Count > 0) Disk.Directories.Add(parents.Pop()); changed = true; return "";
        }
        if (command == "rmdir")
        {
            if (DirectoryKey(path) is not string dir) return "The system cannot find the path specified.";
            if (dir == "C:\\" || _directory.Equals(dir,PathComparison) || _directory.StartsWith(dir+"\\",PathComparison)) return "Cannot remove the root or a directory in use by this prompt.";
            if (Disk.Directories.Any(d => d.StartsWith(dir+"\\",PathComparison)) || Disk.Files.Keys.Any(f => f.StartsWith(dir+"\\",PathComparison))) return "The directory is not empty.";
            Disk.Directories.Remove(dir); changed = true; return "";
        }
        string? key = FileKey(path);
        if (key == null) return "The system cannot find the file specified.";
        if (command == "type") return Disk.Files[key];
        Disk.Files.Remove(key); changed = true; return "";
    }
    private string Echo(string raw, ref bool changed)
    {
        bool quote = false; int arrow = -1;
        for (int i=0;i<raw.Length;i++) { if(raw[i]=='"')quote=!quote; else if(raw[i]=='>'&&!quote){arrow=i;break;} }
        if (arrow < 0) return raw;
        bool append = arrow+1 < raw.Length && raw[arrow+1]=='>';
        string target = raw[(arrow+(append?2:1))..].Trim();
        if (!Words(target,out var paths) || paths.Count != 1) return "Use echo <text> > <file> or echo <text> >> <file>.";
        string? path = Path(paths[0]);
        if(path==null || DirectoryKey(path)!=null || DirectoryKey(Parent(path))==null) return "The target file path is invalid or its directory does not exist.";
        string text=raw[..arrow].TrimEnd()+"\n"; string? key=FileKey(path);
        if(append && key!=null)text=Disk.Files[key]+text;
        if(Encoding.UTF8.GetByteCount(text)>131072 || Disk.Files.Sum(f=>Encoding.UTF8.GetByteCount(f.Value))-(key==null?0:Encoding.UTF8.GetByteCount(Disk.Files[key]))+Encoding.UTF8.GetByteCount(text)>1048576) return "The simulated file capacity is 128 KiB per file and 1 MiB per PC.";
        if(key!=null)Disk.Files.Remove(key);Disk.Files[path]=text;changed=true;return "";
    }
    internal TopologyHostCommandResult Execute(string command)
    {
        var result = ParseCommand(command);
        // Keep the synchronous IPv6 command entry point for noninteractive callers.
        if (result.Ping is { IsIpv6: true, Count: > 0 } ping)
        {
            var address = IPAddress.Parse(ping.Address);
            var output = new List<string> { Ipv6PingHeader(address, ping.PayloadBytes) };
            int received = 0;
            for (int probe = 0; probe < ping.Count; probe++)
            {
                string line = ProbeIpv6(address, ping, out bool success, out _);
                if (!ping.Quiet) output.Add(line);
                if (success) received++;
            }
            output.Add(PingSummary(ping.Address, ping.Count, received));
            result.Output = string.Join("\n", output);
            result.Ping = null;
        }
        return result;
    }

    private bool ResolveTrace(WindowsTrace trace, out string address)
    {
        if (trace.Target.Equals("localhost", StringComparison.OrdinalIgnoreCase))
        {
            address = trace.Family == "4" ? "127.0.0.1" : "::1";
            return true;
        }
        address = trace.Target;
        if (IPAddress.TryParse(address, out var literal) && literal.AddressFamily ==
            System.Net.Sockets.AddressFamily.InterNetworkV6)
        {
            address = literal.ToString();
            return trace.Family != "4";
        }

        if (trace.Family != "6" && TopologyHostResolver.TryResolve(_device, trace.Target,
            out address, out _, _topology)) return true;
        return trace.Family != "4" && TopologyDnsServer.Query(_topology, _device, trace.Target,
            TopologyDhcpServer.Dns(_device), false, out address, out _, aaaa: true);
    }

    private static string TraceResolutionError(WindowsTrace trace) =>
        $"Unable to resolve target system name {trace.Target}.";

    private string RunTrace(WindowsTrace trace, string address) => address.Contains(':')
        ? TopologyIpv6StaticForwarding.Trace(_topology, _device, address, trace)
        : TopologyStaticRouting.Trace(_device, _topology, address, icmp: true, windows: trace);

    private TopologyHostCommandResult ParseCommand(string command) => _bash ? ExecuteBash(command) : ExecuteCore(command);
    private TopologyHostCommandResult ExecuteCore(string command)
    {
        var result=new TopologyHostCommandResult();
        if(!_topology.Devices.Contains(_device)){result.Output="Device state changed. Reopen its desktop.";return result;}
        if(command.Trim().Split(' ',StringSplitOptions.RemoveEmptyEntries).FirstOrDefault()?.Equals("hostname",StringComparison.OrdinalIgnoreCase)==true)return HostnameCommand(command);
        if(TopologyDnsServer.Supported(_device))return TopologyDnsServer.Execute(_topology,_device,command);
        if(!Words(command,out var words)){result.Output="The quoted string is not terminated.";return result;}
        if(words.Count==0)return result;
        string verb=words[0].ToLowerInvariant(); var args=words.Skip(1).ToList();
        if(args.Count==1 && args[0] is "/?" or "--help"){result.Output=Help(verb);return result;}
        if(verb is "?" or "help"){result.Output=args.Count<=1?Help(args.FirstOrDefault()?.ToLowerInvariant()):"Use help [command].";return result;}
        if(verb is "quit" or "exit"){if(args.Count>0)result.Output=Help(verb);else result.Close=true;return result;}
        if(verb=="cls"){if(args.Count>0)result.Output=Help(verb);else result.Clear=true;return result;}
        if(verb is "del" or "delete")verb="delete";if(verb=="md")verb="mkdir";if(verb=="rd")verb="rmdir";
        if(verb is "cd" or "dir" or "delete" or "mkdir" or "rmdir" or "type")result.Output=FileCommand(verb,args,ref result.Changed);
        else if(verb=="echo")result.Output=Echo(command.Length>4?command[4..].TrimStart():"",ref result.Changed);
        else if(verb=="ipconfig")
        {result.Output=TopologyDhcpServer.IpConfig(_topology,_device,args.Count==0?"":args.Count==1?args[0].ToLowerInvariant():"invalid");result.Changed=args.Count==1 && args[0].ToLowerInvariant() is "/release" or "/renew";}
        else if (verb is "netconf" or "restconf")
        {
            result.Output = TopologyYangManagement.Request(_topology, _device, args, verb == "restconf", out bool changed);
            result.Changed = changed;
        }
        else if (verb == "dot1x") result.Output = TopologyDot1x.Execute(_topology, _device, args);
        else if (verb == "snmpget") result.Output = TopologySnmp.Poll(_topology, _device, args);
        else if (verb == "httpget") result.Output = args.Count == 1
            ? TopologyWebServer.Get(_topology, _device, args[0]) : Help(verb);
        else if (verb == "ipv6config") result.Output = ConfigureIpv6(args, ref result.Changed);
        else if(verb is "ssh" or "telnet")
        {
            if(verb=="ssh" && TrySshCommand(command,out _,out _) || verb=="telnet" && words.Count==2)result.RemoteCommand=command;
            else result.Output=Help(verb);
        }
        else if (!_bash && verb is ("tracert" or "traceroute"))
        {
            var trace = WindowsTrace.Parse(args);
            result.Output = trace == null ? WindowsTrace.Usage : ResolveTrace(trace, out var address)
                ? RunTrace(trace, address) : TraceResolutionError(trace);
        }
        else if (verb is "tracert" or "traceroute")
            result.Output = args.Count != 1 ? Help("tracert") : args[0].Contains(':')
                ? TopologyIpv6StaticForwarding.Trace(_topology, _device, args[0])
                : TopologyStaticRouting.Trace(_device, _topology, args[0], icmp: true);
        else if(verb=="ping")
        {
            return ParsePing(args, bash: false);
        }
        else if(verb=="nslookup" && args.Count is 2 or 3 && args[0].Equals("-type=AAAA",StringComparison.OrdinalIgnoreCase))
            result.Output=TopologyDnsServer.Lookup(_topology,_device,args[1],args.Count==3?args[2]:null,aaaa:true);
        else if(verb=="nslookup")result.Output=args.Count is 1 or 2?TopologyDnsServer.Lookup(_topology,_device,args[0],args.Count==2?args[1]:null):Help(verb);
        else if(verb=="arp")result.Output=TopologyHostDiagnostics.Arp(_topology,_device,args);
        else if(verb=="netstat")result.Output=TopologyHostDiagnostics.Netstat(_topology,_device,args);
        else if(verb=="netsh")result.Output=Netsh(args,ref result.Changed);
        else if(Commands.Any(c=>c.Command==verb && c.Description.StartsWith("[pending]",StringComparison.Ordinal)))
        {result.Output=Help(verb)+"\nThis command is pending simulator service support.";if(verb=="nslookup")result.Output+="\nConfigured DNS server: "+(string.IsNullOrEmpty(_device.Cli.HostDnsServer)?"none":_device.Cli.HostDnsServer);}
        else result.Output="'"+words[0]+"' is not recognized as a simulated PC command. Type help for available commands.";
        return result;
    }
    private string ConfigureIpv6(List<string> args, ref bool changed)
    {
        if (args.Count == 0)
            return string.Join("\n", _device.Interfaces.Select(port =>
            {
                var nic = _device.Cli.Running.GetValueOrDefault(port);
                if (nic?.Ipv6Autoconfig == true)
                {
                    var state = TopologyIpv6StaticForwarding.Discover(_topology, _device, port, observe: true);
                    string linkLocal = state.LinkLocal?.ToString() ?? "unassigned";
                    string global = state.Address == null ? "unassigned" : $"{state.Address}/64";
                    return $"{port}  IPv6 Address: {global}  Default Gateway: {state.Gateway?.ToString() ?? "none"}" +
                        $"  Link-local Address: {linkLocal}  Mode: {(state.Managed ? "DHCPv6" : "SLAAC")}" +
                        (state.DnsServer.Length == 0 ? "" : $"  DHCPv6 DNS Server: {state.DnsServer}") +
                        (state.Domain.Length == 0 ? "" : $"  DHCPv6 DNS Suffix: {state.Domain}") +
                        (state.DhcpError.Length == 0 ? "" : $"\n{state.DhcpError}");
                }
                string address = nic == null || nic.Ipv6Address.Length == 0 ? "unassigned" : nic.Ipv6Address;
                string gateway = nic == null || nic.Ipv6HostGateway.Length == 0 ? "none" : nic.Ipv6HostGateway;
                return $"{port}  IPv6 Address: {address}  Default Gateway: {gateway}";
            }));

        bool clear = args[0].Equals("clear", StringComparison.OrdinalIgnoreCase);
        bool auto = args[0].Equals("auto", StringComparison.OrdinalIgnoreCase);
        if (clear || auto ? args.Count != 2 : args.Count is < 2 or > 3) return Help("ipv6config");
        var port = _device.Interfaces.FirstOrDefault(p => p.Equals(args[clear || auto ? 1 : 0], StringComparison.OrdinalIgnoreCase));
        if (port == null) return "Unknown interface. Run ipv6config to list interfaces.";

        var error = SaveIpv6(_topology, _device, port, auto, clear || auto ? null : args[1],
            !clear && !auto && args.Count == 3 ? args[2] : "");
        if (error != null) return error;
        changed = true;
        if (auto) return "IPv6 autoconfiguration enabled. Run ipv6config to check the learned settings.";
        return clear ? "IPv6 configuration cleared." : "IPv6 configuration saved.";
    }

    internal static string? SaveIpv6(NetworkTopologyData topology, TopologyDevice device, string port,
        bool auto, string? staticAddress, string staticGateway)
    {
        if (!topology.Devices.Contains(device)) return "Device state changed. Reopen its desktop.";
        if (!device.Interfaces.Contains(port)) return "Unknown interface.";

        string addressText = "", gatewayText = "";
        if (!auto && staticAddress != null)
        {
            if (!TopologyIsisRouting.ParseIpv6Address(staticAddress, out var address, out int length))
                return "Enter a unicast IPv6 address and prefix length.";
            addressText = $"{address}/{length}";
            if (staticGateway.Length != 0)
            {
                if (!TopologyIpv6StaticForwarding.Unicast(staticGateway, out var gateway) ||
                    gateway.Equals(address) || !TopologyIpv6StaticForwarding.OnLink(gateway, address, length))
                    return "Enter a distinct on-link IPv6 gateway.";
                gatewayText = gateway.ToString();
            }
        }

        bool enabled = device.Cli.Running.GetValueOrDefault(port)?.AdminUp ??
            TopologyLinkRuntime.DefaultAdministrativeUp(device);
        foreach (var config in new[] { device.Cli.Running, device.Cli.Startup })
        {
            if (!config.TryGetValue(port, out var nic))
                config[port] = nic = new() { AdminUp = enabled };
            nic.Ipv6Address = addressText;
            nic.Ipv6HostGateway = gatewayText;
            nic.Ipv6Autoconfig = auto;
        }
        if (auto) TopologyIpv6StaticForwarding.Discover(topology, device, port, observe: true);
        return null;
    }

    internal async Task RunPingAsync(TopologyHostPing ping, Action<string> write, CancellationToken token)
    {
        var ipv6 = ping.IsIpv6 ? IPAddress.Parse(ping.Address) : null;
        int sent = 0, received = 0;
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(token);
        if (ping.DeadlineMilliseconds is int maximumDuration) deadline.CancelAfter(maximumDuration);
        var runToken = deadline.Token;
        var elapsed = System.Diagnostics.Stopwatch.StartNew();
        string target = ping.Address;
        if (ping.ReverseLookup && ipv6 == null && TopologyDnsServer.Query(_topology, _device,
            ping.Address, TopologyDhcpServer.Dns(_device), false, out var name, out _, ptr: true))
            target = $"{name} [{ping.Address}]";
        write(ipv6 != null ? Ipv6PingHeader(ipv6, ping.PayloadBytes) :
            $"Pinging {target} with {ping.PayloadBytes} bytes of data:");
        try
        {
            while (ping.Count == 0 || sent < ping.Count)
            {
                runToken.ThrowIfCancellationRequested();
                long started = elapsed.ElapsedMilliseconds;
                if (!_topology.Devices.Contains(_device))
                {
                    write("Device removed; ping stopped.");
                    break;
                }

                sent++;
                bool success;
                string line;
                bool waitForTimeout;
                if (ipv6 != null)
                {
                    line = ProbeIpv6(ipv6, ping, out success, out waitForTimeout);
                }
                else
                {
                    var options = new TopologyPingOptions(Source: ping.Source);
                    if (!options.TrySource(_device, _topology, out var sourcePort, out _))
                    {
                        sent--;
                        write("Ping source must be an operational local IPv4 address or interface.");
                        break;
                    }

                    bool packetOptions = ping.PayloadBytes != 32 || ping.HopLimit.HasValue ||
                        ping.DontFragment || sourcePort.Length > 0;
                    bool cloud = TopologyCloudHost.External(_topology, ping.Address) &&
                        (TopologyCloudHost.Configured(_topology) || TopologyCloudPhysicalDhcp.Configured(_topology) ||
                            TopologyCloudBridge.RoutingConfigured(_topology));
                    if (cloud && packetOptions)
                    {
                        sent--;
                        write("Custom packet options require a simulated destination on this cloud connection.");
                        break;
                    }

                    using var probeTimeout = CancellationTokenSource.CreateLinkedTokenSource(runToken);
                    probeTimeout.CancelAfter(ping.TimeoutMilliseconds);
                    TopologyCloudResult live;
                    try
                    {
                        live = await TopologyCloudHost.PingAsync(_topology, _device, ping.Address, probeTimeout.Token);
                    }
                    catch (OperationCanceledException) when (!runToken.IsCancellationRequested)
                    {
                        live = new(true, false, "Timed out");
                    }

                    runToken.ThrowIfCancellationRequested();
                    var datagram = packetOptions
                        ? new TopologyStaticRouting.Ipv4EchoDatagram(ping.PayloadBytes + 28, ping.DontFragment)
                        : null;
                    success = live.Handled ? !probeTimeout.IsCancellationRequested && live.Success &&
                        live.Milliseconds <= ping.TimeoutMilliseconds :
                        TopologyStaticRouting.CanFlow(_device, _topology, ping.Address, "icmp", 0, 0, true,
                            sourcePort, datagram: datagram, requestTtl: ping.HopLimit ?? 64);
                    TopologyHostDiagnostics.ObservePing(_topology, _device, success);
                    if (!live.IsPhysicalEthernet)
                        TopologyStaticRouting.ObservePingProbe(_device, _topology, ping.Address, success, sent);
                    string? feedback = datagram?.Feedback;
                    waitForTimeout = !live.Handled && !success && string.IsNullOrEmpty(feedback);
                    line = live.Handled
                        ? success ? $"Reply from {ping.Address}: time={live.Milliseconds}ms TTL={live.Ttl} ({live.Origin})"
                            : $"Request failed ({live.Origin}): {(live.Success ? "Timed out" : live.Status)}"
                        : success ? $"Reply from {ping.Address}: bytes={ping.PayloadBytes} time=1ms TTL=64 (simulated)"
                            : waitForTimeout ? "Request timed out (simulated)." : feedback!;
                }

                if (waitForTimeout)
                    await Task.Delay(ping.TimeoutMilliseconds, runToken);
                if (success) received++;
                if (!ping.Quiet) write(ping.Timestamp
                    ? $"[{(DateTimeOffset.UtcNow - DateTimeOffset.UnixEpoch).TotalSeconds.ToString("F6", CultureInfo.InvariantCulture)}] {line}"
                    : line);
                long remaining = ping.IntervalMilliseconds - (elapsed.ElapsedMilliseconds - started);
                if (remaining > 0 && (ping.Count == 0 || sent < ping.Count))
                    await Task.Delay((int)remaining, runToken);
            }
        }
        catch (OperationCanceledException) when (!token.IsCancellationRequested && runToken.IsCancellationRequested)
        {
            // A Bash deadline expires normally. A caller cancellation still propagates.
        }
        finally
        {
            write(PingSummary(ping.Address, sent, received));
        }
    }

    private static string Ipv6PingHeader(IPAddress address, int payloadBytes) =>
        $"Pinging {address} with {payloadBytes} bytes of data (simulated ICMPv6):";

    private string ProbeIpv6(IPAddress address, TopologyHostPing ping, out bool success, out bool waitForTimeout)
    {
        var result = TopologyIpv6StaticForwarding.ProbeEcho(_topology, _device, address,
            hopLimit: ping.HopLimit ?? 64, sourceSelector: ping.Source, payloadBytes: ping.PayloadBytes);
        success = result is { } echo && echo.RoundTripTime.TotalMilliseconds <= ping.TimeoutMilliseconds;
        waitForTimeout = !success;
        if (!success || result is not { } reply) return "Request timed out (simulated IPv6).";
        double milliseconds = reply.RoundTripTime.TotalMilliseconds;
        string time = milliseconds < 1 ? "time<1ms" : $"time={(long)milliseconds}ms";
        return $"Reply from {address}: bytes={ping.PayloadBytes} {time} TTL={reply.HopLimit} (simulated IPv6)";
    }

    private static string PingSummary(string address, int sent, int received) =>
        $"Ping statistics for {address}:\n    Packets: Sent = {sent}, Received = {received}, Lost = {sent - received}";

    internal static string? Rename(NetworkTopologyData topology, TopologyDevice device, string name)
    {
        if(!topology.Devices.Contains(device))return "Device state changed. Reopen its desktop.";
        if(name.Length is <1 or >63 || !char.IsAsciiLetterOrDigit(name[0]) || !char.IsAsciiLetterOrDigit(name[^1]) || name.Any(c=>!char.IsAsciiLetterOrDigit(c)&&c!='-'))
            return "Use 1–63 letters, digits or hyphens; begin and end with a letter or digit.";
        if(topology.Devices.Any(d=>d.Id!=device.Id && d.DisplayHostname.Equals(name,StringComparison.OrdinalIgnoreCase)))return "That hostname is already in use.";
        device.Name=device.Cli.Hostname=device.Cli.StartupHostname=name;
        return null;
    }
    private TopologyHostCommandResult HostnameCommand(string command)
    {
        if(!Words(command,out var words) || words.Count is <1 or >2 || !words[0].Equals("hostname",StringComparison.OrdinalIgnoreCase))return new(){Output="Use hostname [new-name]."};
        if(words.Count==1)return new(){Output=_device.DisplayHostname};
        var error=Rename(_topology,_device,words[1]);return new(){Output=error??"Hostname saved.",Changed=error==null};
    }
    private const string BashHelp = "Simulated Bash terminal — supported commands:\nhelp, hostname [name], hostnamectl set-hostname <name>, whoami, pwd, ls [path], cd [path], mkdir <path>, rmdir <path>, cat <file>, rm <file>, echo <text> [> file | >> file], clear, ip addr, ip route, ip neigh, ifconfig, ping --help, httpget <host>, traceroute <host>, nslookup [-type=AAAA] <name> [server], ssh -l <user> <host> or ssh <user>@<host>, telnet <host>, exit\nThis is an educational command subset; shell scripts, pipelines and host OS execution are not supported.";
    private TopologyHostCommandResult ExecuteBash(string command)
    {
        if(!_topology.Devices.Contains(_device))return new(){Output="Device state changed. Reopen its desktop."};
        if(!Words(command,out var words))return new(){Output="Unterminated quoted string."};
        if(words.Count==0)return new();
        string verb=words[0];var args=words.Skip(1).ToList();
        if(verb is "help" or "?")return new(){Output=args.Count == 1 && args[0] == "ping" ? BashPingHelp : BashHelp};
        if(verb=="hostname")return HostnameCommand(command);
        if(verb=="hostnamectl")return args.Count==2&&args[0]=="set-hostname"?HostnameCommand("hostname "+args[1]):new(){Output="Use hostnamectl set-hostname <name>."};
        if(verb=="whoami")return new(){Output=args.Count==0?"student":"Use whoami."};
        if(verb=="pwd")return new(){Output=args.Count==0?LinuxDirectory:"Use pwd."};
        if(verb is "clear" or "exit")return args.Count==0?new(){Clear=verb=="clear",Close=verb=="exit"}:new(){Output="Use "+verb+"."};
        if(verb=="ip")return new(){Output=args.SequenceEqual(new[]{"addr"})||args.SequenceEqual(new[]{"address"})?LinuxInterfaces():args.SequenceEqual(new[]{"route"})?TopologyHostDiagnostics.Netstat(_topology,_device,new(){"-r"}):args.SequenceEqual(new[]{"neigh"})?TopologyHostDiagnostics.Arp(_topology,_device,new(){"-a"}):"Use ip addr | ip route | ip neigh."};
        if(verb=="ifconfig")return new(){Output=args.Count==0?LinuxInterfaces():"Use ifconfig."};
        if(verb is "ls" or "cd" or "mkdir" or "rmdir" or "cat" or "rm")
        {
            if(args.Any(a=>a.StartsWith('-')))return new(){Output="Options are not supported for this simulated file command."};
            if(verb=="cd"&&args.Count==0)args.Add("/home/student");
            var result=new TopologyHostCommandResult();
            result.Output=FileCommand(verb switch {"ls"=>"dir","cat"=>"type","rm"=>"delete",_=>verb},args,ref result.Changed);
            if(verb=="ls")
            {
                string? path=Path(args.FirstOrDefault()??"");
                if(path!=null&&DirectoryKey(path)!=null)result.Output=string.Join("  ",Disk.Directories.Where(d=>d!=path&&Parent(d).Equals(path,PathComparison)).Select(d=>d[(d.LastIndexOf('\\')+1)..]+"/").Concat(Disk.Files.Keys.Where(f=>Parent(f).Equals(path,PathComparison)).Select(f=>f[(f.LastIndexOf('\\')+1)..])));
                else result.Output=result.Output.Replace("C:\\","/").Replace('\\','/');
            }
            return result;
        }
        if(verb=="echo"){var r=new TopologyHostCommandResult();r.Output=Echo(command.Length>4?command[4..].TrimStart():"",ref r.Changed);return r;}
        if(verb=="ping")
        {
            return ParsePing(args, bash: true);
        }
        if (verb is "httpget" or "netconf" or "restconf" or "dot1x") return ExecuteCore(command);
        if(verb is "traceroute" or "nslookup" or "ssh" or "telnet" or "arp" or "netstat")return ExecuteCore(command);
        return new(){Output="bash: "+verb+": command not found. Type help for supported commands."};
    }
    private TopologyHostCommandResult ParsePing(IReadOnlyList<string> args, bool bash)
    {
        var usage = new TopologyHostCommandResult { Output = bash ? BashPingUsage : WindowsPingUsage };
        if (args.Count == 1 && args[0] is "--help" or "-h" or "/?")
            return new() { Output = bash ? BashPingHelp : WindowsPingHelp };
        int count = bash ? 0 : 4;
        bool continuous = false;
        int payload = 32, timeout = 4000, interval = 1000;
        int? deadline = null, hopLimit = null;
        bool dontFragment = false, reverseLookup = false, quiet = false, timestamp = false;
        string source = "";
        string? destination = null;
        string? family = null;
        for (int i = 0; i < args.Count; i++)
        {
            string arg = args[i];
            if (!bash && arg is not "-S" and not "-R") arg = arg.ToLowerInvariant();
            switch (arg)
            {
                case "-q" when bash:
                    quiet = true;
                    break;
                case "-D" when bash:
                    timestamp = true;
                    break;
                case "-H" when bash:
                case "-a" when !bash:
                    reverseLookup = true;
                    break;
                case "-n" when bash && (i + 1 == args.Count || !int.TryParse(args[i + 1], out _)):
                    reverseLookup = false;
                    break;
                case "-v" when !bash: // Windows accepts this deprecated option without applying TOS.
                    if (++i == args.Count || !byte.TryParse(args[i], out _)) return usage;
                    break;
                case "-f" when !bash:
                    dontFragment = true;
                    break;
                case "-f" or "-r" or "-s" or "-j" or "-k" or "-R" or "-c" or "-p" when !bash:
                    return new() { Output = $"Ping option {arg} requires an IP header or Windows networking feature unavailable in this simulator." };
                case "-I" when bash:
                case "-S" when !bash:
                    if (++i == args.Count || args[i].StartsWith('-')) return usage;
                    source = args[i];
                    break;
                case "-M" when bash:
                    if (++i == args.Count || args[i] is not ("do" or "dont")) return usage;
                    dontFragment = args[i] == "do";
                    break;
                case "-l" when !bash:
                case "-s" when bash:
                    if (++i == args.Count || !int.TryParse(args[i], out payload) || payload is < 0 or > 65507)
                        return usage;
                    break;
                case "-i" when !bash:
                case "-t" when bash && i + 1 < args.Count && int.TryParse(args[i + 1], out _):
                    if (++i == args.Count || !byte.TryParse(args[i], out byte ttl) || ttl == 0) return usage;
                    hopLimit = ttl;
                    break;
                case "-i" or "-W" or "-w" when bash:
                    if (++i == args.Count || !double.TryParse(args[i], NumberStyles.AllowDecimalPoint,
                        CultureInfo.InvariantCulture, out double seconds) || !double.IsFinite(seconds) ||
                        seconds <= 0 || seconds > 86400) return usage;
                    int milliseconds = (int)Math.Ceiling(seconds * 1000);
                    if (arg == "-i") interval = milliseconds;
                    else if (arg == "-W") timeout = milliseconds;
                    else deadline = milliseconds;
                    break;
                case "-w":
                    if (++i == args.Count || !int.TryParse(args[i], out timeout) || timeout <= 0) return usage;
                    break;
                case "-4":
                case "-6":
                    if (family != null && family != arg) return usage;
                    family = arg;
                    break;
                case "-t":
                    if (continuous) return usage;
                    continuous = true;
                    break;
                case "-c" when bash:
                case "-n":
                case "repeat":
                    if (++i == args.Count || !int.TryParse(args[i], out count) || count is < 1 or > 1000)
                        return usage;
                    break;
                default:
                    if (arg.StartsWith('-') || arg == "/?" || destination != null) return usage;
                    destination = args[i];
                    break;
            }
        }
        if (destination == null) return usage;
        if (!bash && source.Length > 0 && !IPAddress.TryParse(source, out _))
            return new() { Output = "Windows ping -S requires a local source IP address." };
        TopologyHostPing Probe(string address) => new(address, continuous ? 0 : count, payload,
            timeout, interval, deadline, hopLimit, dontFragment, source, reverseLookup, quiet, timestamp);

        if (destination.Contains(':') || family == "-6")
        {
            if (family == "-4" || TopologyStaticRouting.ParseIp(destination, out _))
                return new() { Output = "Destination address does not match the selected IP version." };
            if (!destination.Contains(':'))
            {
                if (destination.Equals("localhost", StringComparison.OrdinalIgnoreCase))
                    destination = "::1";
                else if (!TopologyDnsServer.Query(_topology, _device, destination,
                    TopologyDhcpServer.Dns(_device), false, out destination, out _, aaaa: true))
                    return new() { Output = "Could not resolve an IPv6 address for the destination." };
            }

            if (!TopologyIpv6StaticForwarding.Unicast(destination, out var address6) &&
                (!IPAddress.TryParse(destination, out address6) || !address6.Equals(IPAddress.IPv6Loopback)))
                return new() { Output = "Enter a unicast IPv6 destination." };
            if (dontFragment) return new() { Output = "IPv4 don't-fragment controls require an IPv4 destination." };
            return new() { Ping = Probe(address6.ToString()) };
        }

        if (TopologyHostResolver.TryResolve(_device, destination, out var address, out var error, _topology))
            return new() { Ping = Probe(address) };
        if (TopologyCloudHost.Configured(_topology) || TopologyCloudPhysicalDhcp.Configured(_topology))
            return new() { Ping = Probe(destination) };
        return new() { Output = error };
    }

    private string LinuxInterfaces() => string.Join("\n",_device.Interfaces.Select(p=>
    {
        var nic=_device.Cli.Running.GetValueOrDefault(p);
        return p+": state "+(TopologyLinkRuntime.IsOperational(_topology,_device,p)?"UP":"DOWN")+"\n    link/ether "+_device.MacAddressFor(p)+"\n    inet "+(nic?.Address??"unassigned")+" netmask "+(nic?.Mask??"")
            + (string.IsNullOrEmpty(nic?.Ipv6Address) ? "" : "\n    inet6 " + nic.Ipv6Address);
    }));
    private string Netsh(List<string> args, ref bool changed)
    {
        string Usage()=>Help("netsh");
        if(args.Count==0)return Usage();
        var a=args.Select(s=>s.ToLowerInvariant()).ToArray();
        if(a.SequenceEqual(new[]{"interface","show","interface"}))return "Admin State    State          Type       Interface Name\n"+string.Join("\n",_device.Interfaces.Select(p=>$"{(TopologyLinkRuntime.AdministrativeUp(_device,p)?"Enabled":"Disabled"),-14} {(TopologyLinkRuntime.IsOperational(_topology,_device,p)?"Connected":"Disconnected"),-14} Dedicated  {p}"));
        if(a.Length<4 || a[0]!="interface" || a[1] is not ("ip" or "ipv4"))return Usage();
        if(a[2]=="show" && a[3]=="config" && a.Length==4)return TopologyDhcpServer.IpConfig(_topology,_device,"/all");
        if(a[2]=="show" && a[3]=="arp" && a.Length==4)return TopologyHostDiagnostics.Arp(_topology,_device,new(){"-a"});
        if(a[2]=="delete" && a[3]=="arpcache" && a.Length==4)return TopologyHostDiagnostics.Arp(_topology,_device,new(){"-d","*"});
        if(a[2]!="set" || a.Length<6)return Usage();
        string Value(string item)=>item.Contains('=')?item[(item.IndexOf('=')+1)..]:item;
        string? port=_device.Interfaces.FirstOrDefault(p=>p.Equals(Value(args[4]),StringComparison.OrdinalIgnoreCase));
        if(port==null)return "No such simulated interface.";
        var nic=_device.Cli.Running.GetValueOrDefault(port);bool enabled=nic?.AdminUp??true;
        if(a[3]=="address")
        {
            string source=Value(a[5]);string? error;
            if(source=="dhcp" && a.Length==6){error=TopologyDhcpServer.EnableClient(_topology,_device,port,enabled);changed=true;return error??"DHCP configuration applied.";}
            if(source!="static" || a.Length is <8 or >9)return Usage();
            string gateway=a.Length==9?Value(args[8]):"";if(gateway.Equals("none",StringComparison.OrdinalIgnoreCase))gateway="";
            error=TopologyEndDevice.Configure(_device,port,Value(args[6]),Value(args[7]),gateway,_device.Cli.HostDnsServer,enabled,_topology);
            if(error==null)changed=true;return error??"Static IPv4 configuration applied.";
        }
        if(a[3] is "dns" or "dnsservers" && Value(a[5])=="static" && a.Length==7)
        {
            string dns=Value(args[6]);if(!TopologyDhcpServer.Unicast(dns,out _))return "Enter a valid IPv4 DNS server address.";
            if(nic?.DhcpEnabled==true)return "A manual DNS override with DHCP addressing is not yet modeled. Use the DHCP pool dns-server option.";
            _device.Cli.HostDnsServer=_device.Cli.StartupHostDnsServer=dns;changed=true;return "DNS server address saved.";
        }
        return Usage();
    }
}

// Protect transcript/prompt text while allowing an editable command on the same
// TextBox. Asynchronous output is inserted above the current prompt and draft.
internal sealed class TopologyHostTerminalBuffer
{
    internal string History { get; private set; } = "";
    internal string Input { get; private set; } = "";
    internal string Prompt { get; set; } = "C:\\>";
    internal bool IsRunning { get; private set; }
    internal bool TryBeginCommand(out string command)
    {
        command=""; if(IsRunning)return false;
        command=Commit().Trim(); IsRunning=command.Length>0; return IsRunning;
    }
    internal void CompleteCommand() => IsRunning=false;
    internal int InputStart => History.Length + (IsRunning?0:Prompt.Length);
    internal string Text => IsRunning?History:History + Prompt + Input;
    internal bool AcceptEdit(string text)
    {
        if(IsRunning)return false;
        string prefix=History+Prompt;
        if(!text.StartsWith(prefix,StringComparison.Ordinal) || text[prefix.Length..].IndexOfAny(new[]{'\r','\n'})>=0)return false;
        Input=text[prefix.Length..];return true;
    }
    internal void ReplaceInput(string input) { if(!IsRunning)Input=input.Replace("\r","").Replace("\n",""); }
    internal string Commit()
    {if(IsRunning)return "";string input=Input;History+=Prompt+(TopologyDot1x.Sensitive(input)?"dot1x authenticate [arguments redacted]":(TopologySnmp.IsPollCommand(input)||TopologyYangManagement.IsRequest(input))?TopologyYangManagement.IsRequest(input)?"[management command arguments redacted]":"snmpget [arguments redacted]":input)+"\n";Input="";return input;}
    internal void Write(string text)
    {if(text.Length>0)History+=text.Replace("\r\n","\n").TrimEnd('\n')+"\n";}
    internal void Clear(){History="";Input="";}
}


