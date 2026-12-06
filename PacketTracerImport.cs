using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.RegularExpressions;
using System.Xml;
using System.Xml.Linq;

namespace CertExamStudio_V2._0;

internal static class PacketTracerImport
{
    internal sealed record SkippedCommand(string Device, int Line, string Context, string Command, string Reason);

    internal sealed record Result(NetworkTopologyData Topology, IReadOnlyList<string> Warnings,
        IReadOnlyList<SkippedCommand> SkippedCommands)
    {
        internal string FormatReport()
        {
            var lines = new List<string> { "Packet Tracer import report",
                $"Devices: {Topology.Devices.Count}. Cables: {Topology.Links.Count}. Skipped commands: {SkippedCommands.Count}.", "" };
            if (Warnings.Count > 0)
            {
                lines.Add("Import warnings");
                lines.AddRange(Warnings);
                lines.Add("");
            }
            if (SkippedCommands.Count > 0)
            {
                lines.Add("Skipped commands (line numbers are relative to each device's source configuration)");
                lines.AddRange(SkippedCommands.Select(item =>
                    $"{item.Device} | line {item.Line} | {item.Context} | {item.Command} | {item.Reason}"));
            }
            return string.Join(Environment.NewLine, lines) + Environment.NewLine;
        }
    }
    private sealed record DeviceSource(TopologyDevice Device, XElement Engine);
    private static readonly Regex PhysicalPort = new(
        @"^(?:FastEthernet|GigabitEthernet|TenGigabitEthernet|Ethernet|Serial)[0-9]+(?:/[0-9]+){0,2}$",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

    internal static Result ImportPkt(string path)
    {
        using var xml = PacketTracerDecoder.Decode(path);
        return ImportXml(xml);
    }

    internal static Result ImportXml(string path)
    {
        using var xml = File.OpenRead(path);
        return ImportXml(xml);
    }

    private static Result ImportXml(Stream xml)
    {
        using var reader = XmlReader.Create(xml, new XmlReaderSettings
        {
            DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null, MaxCharactersInDocument = 32 * 1024 * 1024
        });
        var root = XDocument.Load(reader).Root;
        var network = root?.Element("NETWORK");
        if (root?.Name != "PACKETTRACER5" || network?.Element("DEVICES") == null)
            throw new InvalidDataException("Select the decoded XML for a Packet Tracer network lab.");

        var topology = new NetworkTopologyData();
        var warnings = new List<string>();
        var skippedCommands = new List<SkippedCommand>();
        var sources = new Dictionary<string, DeviceSource>(StringComparer.Ordinal);
        foreach (var node in network.Element("DEVICES")!.Elements("DEVICE"))
        {
            var engine = node.Element("ENGINE");
            if (engine == null) continue;
            string name = Value(engine, "NAME");
            string id = Value(engine, "SAVE_REF_ID");
            string type = Value(engine, "TYPE");
            string kind = type switch
            {
                "Pc" => "Workstation",
                "Server" => "Server",
                "Switch" => "Switch",
                "MultiLayerSwitch" => "Layer3Switch",
                "Router" => "Router",
                "Power Distribution Device" => "UPS",
                _ => ""
            };
            if (kind.Length == 0 || id.Length == 0 || name.Length == 0 || sources.ContainsKey(id))
            {
                warnings.Add($"Skipped device '{name}' ({type}) with an unsupported type or invalid identity.");
                continue;
            }
            var logical = node.Element("WORKSPACE")?.Element("LOGICAL");
            var device = new TopologyDevice
            {
                Name = name, Kind = kind, UseDisplayName = true,
                X = Coordinate(logical, "X"), Y = Coordinate(logical, "Y")
            };
            device.Cli.Hostname = device.Cli.StartupHostname = name;
            if (kind is "Switch" or "Layer3Switch")
            {
                foreach (var vlan in engine.Descendants("VLANS").Elements("VLAN"))
                {
                    if (int.TryParse((string?)vlan.Attribute("number"), NumberStyles.None, CultureInfo.InvariantCulture, out int number)
                        && number is > 0 and <= 4094)
                    {
                        string? vlanName = (string?)vlan.Attribute("name");
                        device.Cli.Vlans.TryAdd(number, string.IsNullOrWhiteSpace(vlanName) ? $"vlan{number}" : vlanName);
                    }
                }
            }
            var config = Config(engine);
            device.Interfaces.AddRange(config.Select(line => line.Trim())
                .Where(line => line.StartsWith("interface ", StringComparison.OrdinalIgnoreCase))
                .Select(line => line["interface ".Length..]).Where(port => PhysicalPort.IsMatch(port))
                .Distinct(StringComparer.OrdinalIgnoreCase));
            if (kind == "Switch" && device.Interfaces.Count(port => port.StartsWith("FastEthernet", StringComparison.OrdinalIgnoreCase)) == 24)
                device.ComponentModel = "Cisco2960";
            topology.Devices.Add(device);
            sources.Add(id, new(device, engine));
        }

        if (topology.Devices.Count == 0)
            throw new InvalidDataException("The XML contains no supported topology devices.");

        foreach (var link in network.Element("LINKS")?.Elements("LINK") ?? Enumerable.Empty<XElement>())
        {
            var cable = link.Element("CABLE");
            var ports = cable?.Elements("PORT").Select(port => port.Value.Trim()).ToArray();
            string type = Value(link, "TYPE");
            if (cable == null || Value(cable, "FUNCTIONAL") == "false" || ports?.Length != 2 || type is not ("eCopper" or "eSerial") ||
                !sources.TryGetValue(Value(cable, "FROM"), out var source) ||
                !sources.TryGetValue(Value(cable, "TO"), out var target) ||
                !ports.All(port => PhysicalPort.IsMatch(port)))
            {
                warnings.Add($"Skipped a {type} link with unsupported cable or endpoints.");
                continue;
            }

            AddPort(source.Device, ports[0]);
            AddPort(target.Device, ports[1]);
            string? error = TopologyConnectionRules.Validate(topology, source.Device.Id, ports[0], target.Device.Id, ports[1]);
            if (error != null)
            {
                warnings.Add($"Skipped {source.Device.Name}/{ports[0]} to {target.Device.Name}/{ports[1]}. {error}");
                continue;
            }
            string dce = Value(cable, "DCEDEV");
            bool? dceAtFrom = type == "eSerial" && dce.Length != 0
                ? dce == Value(cable, "FROM") ? true : dce == Value(cable, "TO") ? false : null
                : null;
            if (type == "eSerial" && dceAtFrom == null)
                warnings.Add($"{source.Device.Name}/{ports[0]}: serial DCE endpoint needs review.");
            topology.Links.Add(new TopologyLink
            {
                FromId = source.Device.Id, FromInterface = ports[0], ToId = target.Device.Id, ToInterface = ports[1],
                Label = type == "eSerial" ? "Serial" : "Ethernet", SerialDceAtFrom = dceAtFrom
            });
        }

        foreach (var (device, engine) in sources.Values)
        {
            if (device.Kind is "Workstation" or "Server")
            {
                ImportHost(topology, device, engine, warnings);
                if (device.Kind == "Server")
                    warnings.Add($"{device.Name}: review server services. Network settings are imported; service settings require manual setup.");
            }
            else if (device.Kind is "Router" or "Switch" or "Layer3Switch")
            {
                foreach (string port in device.Interfaces)
                    device.Cli.Running[port] = new TopologyCliInterface { AdminUp = Value(engine, "POWER") != "false" };
                ImportConfig(topology, device, Config(engine), warnings, skippedCommands);
            }
        }
        TopologyFile.Validate(topology);
        return new(topology, warnings, skippedCommands);
    }

    private static void AddPort(TopologyDevice device, string port)
    {
        if (!device.Interfaces.Contains(port, StringComparer.OrdinalIgnoreCase)) device.Interfaces.Add(port);
    }

    private static string Value(XElement? element, string key) => element?.Element(key)?.Value.Trim() ?? "";
    private static double Coordinate(XElement? node, string name) =>
        double.TryParse(Value(node, name), NumberStyles.Float, CultureInfo.InvariantCulture, out double value) && double.IsFinite(value)
            ? value : 100;

    private static IEnumerable<string> Config(XElement engine) =>
        (engine.Descendants("RUNNINGCONFIG").FirstOrDefault(candidate => candidate.HasElements) ??
         engine.Descendants("STARTUPCONFIG").FirstOrDefault())?.Elements("LINE").Select(line => line.Value)
        ?? Enumerable.Empty<string>();

    private static void ImportHost(NetworkTopologyData topology, TopologyDevice device, XElement engine, List<string> warnings)
    {
        var port = engine.Descendants("PORT").FirstOrDefault(candidate =>
            Value(candidate, "TYPE") is "eCopperFastEthernet" or "eCopperGigabitEthernet");
        if (port == null)
        {
            warnings.Add($"{device.Name}: no supported wired network adapter.");
            return;
        }
        string name = device.Interfaces.FirstOrDefault() ??
            (Value(port, "TYPE") == "eCopperGigabitEthernet" ? "GigabitEthernet0" : "FastEthernet0");
        AddPort(device, name);
        bool enabled = Value(port, "POWER") != "false";
        if (Value(port, "PORT_DHCP_ENABLE") == "true")
        {
            device.Cli.Running[name] = new TopologyCliInterface { AdminUp = enabled, DhcpEnabled = true };
            device.Cli.Startup[name] = new TopologyCliInterface { AdminUp = enabled, DhcpEnabled = true };
        }
        else if (Value(port, "IP") is not ("" or "0.0.0.0"))
        {
            string? error = TopologyEndDevice.Configure(device, name, Value(port, "IP"), Value(port, "SUBNET"),
                Value(port, "PORT_GATEWAY"), Value(port, "PORT_DNS"), enabled, topology);
            if (error != null) warnings.Add($"{device.Name}: {error}");
        }
        else
        {
            device.Cli.Running[name] = new TopologyCliInterface { AdminUp = enabled };
            device.Cli.Startup[name] = new TopologyCliInterface { AdminUp = enabled };
        }
        if (Value(port, "IPV6_ENABLED") != "true") return;
        var addresses = port.Element("IPV6_ADDRESSES")?.Elements("IPV6_ADDRESS").ToArray() ?? Array.Empty<XElement>();
        bool auto = Value(port, "IPV6_ADDRESS_AUTOCONFIG") == "true" || Value(port, "IPV6_PORT_DHCP_ENABLED") == "true";
        string? address = addresses.Length == 0 ? null : $"{Value(addresses[0], "ADDRESS")}/{Value(addresses[0], "PREFIX")}";
        string gateway = Value(port, "IPV6_PORT_GATEWAY");
        string? ipv6Error = TopologyHostShell.SaveIpv6(topology, device, name, auto, address, gateway);
        if (ipv6Error != null)
            warnings.Add($"{device.Name} ({name}): {ipv6Error} Source IPv6 address: {address ?? "none"}; gateway: {gateway}.");
        if (addresses.Length > 1) warnings.Add($"{device.Name}: additional IPv6 addresses need review.");
    }

    private static readonly Regex GlobalCommand = new(
        @"^(?:hostname \S+|interface (?:[a-z0-9/.-]+|vlan \d+)|vlan \d+|ip dhcp pool \S+|(?:ipv6 )?router ospf \d+|(?:ipv6 )?router eigrp \d+|line (?:(?:con|console|aux) 0|vty \d+ \d+)|ip dhcp excluded-address [\d.]+(?: [\d.]+)?|(?:ip|ipv6) route [\w./: -]+|ip nat pool \S+ [\d.]+ [\d.]+ (?:netmask [\d.]+|prefix-length \d+)|ip nat inside source list \d+ pool \S+(?: overload)?|access-list \d+ (?:permit|deny) (?:any|host [\d.]+|[\d.]+(?: [\d.]+)?)|ip default-gateway [\d.]+|(?:no )?ip routing|(?:no )?ipv6 unicast-routing|(?:no )?ip domain-lookup|(?:no )?cdp run|spanning-tree mode (?:pvst|rapid-pvst)|(?:no )?spanning-tree vlan [\d,\-]+(?: priority(?: \d+)?)?|(?:no )?spanning-tree portfast (?:bpduguard )?default)$",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
    private static readonly Regex ChildCommand = new(
        @"^(?:(?:no )?shutdown|(?:no )?switchport(?: (?:mode|access|trunk) [\w ,\-]+)?|no ip address|duplex auto|speed auto|switchport trunk encapsulation dot1q|switchport nonegotiate|ip address [\d.]+ [\d.]+|ipv6 address [\w:/]+(?: link-local)?|(?:ipv6 |ip )ospf [\w .-]+|ipv6 eigrp \d+|ipv6 summary-address eigrp \d+ [\w:/]+(?: 5)?|eigrp router-id [\d.]+|(?:no )?redistribute static|redistribute static route-map \S+|redistribute static metric \d+(?: \d+){4}|no auto-summary|(?:no )?log-adjacency-changes(?: detail)?|(?:no )?default-information originate(?: always)?|ip summary-address eigrp \d+ [\d.]+ [\d.]+(?: 5)?|encapsulation dot1[qQ] [\w ]+|ip nat (?:inside|outside)|ip helper-address [\d.]+|clock rate \d+|channel-group [\w ]+|(?:no )?spanning-tree (?:portfast(?: trunk| disable)?|bpduguard(?: enable| disable)?|guard(?: root)?)|network [\w .:/]+|(?:default-router|dns-server) [\d. ]+|(?:no domain-name|domain-name \S+)|(?:router-id|passive-interface|name|lease) [\w .:/-]+|exec-timeout \d+(?: \d+)?|logging synchronous|(?:no )?logging event spanning-tree status)$",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

    private static readonly Regex OspfAreaRange = new(
        @"^(?:no +)?area +[\d.]+ +range +(?:[\d.]+ +[\d.]+|[\da-f:]+/\d+)$",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

    private static readonly Regex VtyTransportInput = new(
        @"^transport +input +(?:all|none|ssh(?: +telnet)?|telnet(?: +ssh)?)$",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

    private static readonly Regex SensitiveCommand = new(
        @"\b(password|secret|key-string|private-key|passphrase|pre-shared-key|authentication-key|message-digest-key)\b|^(?:no +)?(?:username|enable|snmp-server|radius-server|tacacs-server|key)\b",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

    private static void ImportConfig(NetworkTopologyData topology, TopologyDevice device, IEnumerable<string> config,
        List<string> warnings, List<SkippedCommand> skippedCommands)
    {
        var cli = new TopologyCliEngine(device, topology);
        cli.SetInitialPrivilege(15);
        cli.Execute("configure terminal");
        string? activeStanza = null;
        int line = 0;
        bool classicEigrpIpv6 = false;
        bool classicEigrpIpv4 = false;
        int skipped = 0;
        string? bannerDelimiter = null;
        int bannerLine = 0;
        bool importMotd = false;
        var bannerText = new StringBuilder();
        var samples = new List<string>();
        var deferredOspfv3 = new List<(string Interface, string Command, int Line)>();
        string? interfaceCommand = null;
        void Skip(string command, int lineNumber, string context, string reason)
        {
            skipped++;
            string display = command;
            if (command.Any(char.IsControl))
                display = "[redacted: control characters]";
            else if (SensitiveCommand.IsMatch(command))
                display = command.Split(' ', 2)[0] + " [redacted: sensitive command]";
            string keyword = display.Split(' ', 2)[0];
            if (samples.Count < 5 && !samples.Contains(keyword)) samples.Add(keyword);
            skippedCommands.Add(new(device.Name, lineNumber, context, display, reason));
        }
        void ReadBannerLine(string body)
        {
            int close = body.IndexOf(bannerDelimiter!, StringComparison.Ordinal);
            if (close < 0)
            {
                if (importMotd) bannerText.Append(body).Append('\n');
                return;
            }

            if (importMotd)
            {
                string text = bannerText.Append(body, 0, close).ToString().TrimEnd('\r', '\n');
                if (text.Any(c => char.IsControl(c) && c is not ('\n' or '\t')))
                    Skip("banner [redacted: banner text]", bannerLine, "global", "Banner contains unsupported control characters.");
                else
                    device.Cli.BannerMotd = text;
            }
            bannerDelimiter = null;
            bannerText.Clear();
        }

        foreach (string raw in config)
        {
            line++;
            if (bannerDelimiter != null)
            {
                ReadBannerLine(raw);
                continue;
            }
            string command = raw.Trim();
            if (command.StartsWith("banner ", StringComparison.OrdinalIgnoreCase))
            {
                var fields = raw.TrimStart().Split(' ', 3, StringSplitOptions.RemoveEmptyEntries);
                activeStanza = null;
                interfaceCommand = null;
                classicEigrpIpv6 = false;
                classicEigrpIpv4 = false;
                if (fields.Length < 3)
                {
                    Skip("banner [redacted: banner text]", line, "global", "Missing banner delimiter.");
                    continue;
                }
                string body = fields[2].TrimStart();
                if (body.Length == 0)
                {
                    Skip("banner [redacted: banner text]", line, "global", "Missing banner delimiter.");
                    continue;
                }
                bannerLine = line;
                importMotd = fields[1].Equals("motd", StringComparison.OrdinalIgnoreCase);
                if (!importMotd)
                    Skip("banner [redacted: banner text]", line, "global", "The simulator only imports MOTD banners.");
                bannerDelimiter = body.StartsWith("^C", StringComparison.Ordinal) ? "^C" : body[..1];
                if (body.Length > bannerDelimiter.Length) ReadBannerLine(body[bannerDelimiter.Length..]);
                continue;
            }
            if (command.Length == 0 || command.StartsWith('!')) continue;
            bool child = char.IsWhiteSpace(raw[0]);
            string context = child ? activeStanza ?? "unknown configuration section" : "global";
            if (command.Any(char.IsControl))
            {
                Skip(command, line, context, "The source line contains control characters.");
                continue;
            }
            if (!child)
            {
                cli.Execute("end");
                cli.Execute("configure terminal");
                activeStanza = null;
                interfaceCommand = null;
                classicEigrpIpv6 = false;
                classicEigrpIpv4 = false;
            }
            if (command.Equals("end", StringComparison.OrdinalIgnoreCase) || command.StartsWith("version ", StringComparison.OrdinalIgnoreCase))
                continue;
            bool inOspf = activeStanza != null &&
                (activeStanza.StartsWith("router ospf ", StringComparison.OrdinalIgnoreCase) ||
                 activeStanza.StartsWith("ipv6 router ospf ", StringComparison.OrdinalIgnoreCase));
            bool inVty = activeStanza?.StartsWith("line vty ", StringComparison.OrdinalIgnoreCase) == true;
            bool permitted = child
                ? activeStanza != null && (ChildCommand.IsMatch(command) ||
                    inOspf && OspfAreaRange.IsMatch(command) ||
                    inVty && VtyTransportInput.IsMatch(command) ||
                    interfaceCommand != null && command.StartsWith("description ", StringComparison.OrdinalIgnoreCase))
                : GlobalCommand.IsMatch(command) || TopologyCliEngine.IsIosPlatformCommand(command);
            if (child && (command.StartsWith("redistribute static", StringComparison.OrdinalIgnoreCase) ||
                command.Equals("no redistribute static", StringComparison.OrdinalIgnoreCase)))
                permitted &= classicEigrpIpv6 || classicEigrpIpv4 &&
                    (command.StartsWith("redistribute static metric ", StringComparison.OrdinalIgnoreCase) ||
                     command.Equals("no redistribute static", StringComparison.OrdinalIgnoreCase));
            if (!child && command.Equals("line con 0", StringComparison.OrdinalIgnoreCase))
                command = "line console 0";
            if (!permitted)
            {
                Skip(command, line, context, child && activeStanza == null
                    ? "The parent configuration section was not imported."
                    : "The importer does not support this command in this section.");
                continue;
            }
            string result = cli.Execute(command);
            if (result.StartsWith('%'))
            {
                // IOS prints interface bindings before the process in saved configurations.
                if (interfaceCommand != null && command.StartsWith("ipv6 ospf ", StringComparison.OrdinalIgnoreCase) &&
                    result == "% Configure the matching IPv6 OSPFv3 process first.")
                    deferredOspfv3.Add((interfaceCommand, command, line));
                else
                    Skip(command, line, context, "The simulator CLI rejected the command.");
                continue;
            }
            if (!child && command.StartsWith("interface ", StringComparison.OrdinalIgnoreCase))
                interfaceCommand = command;
            if (!child) classicEigrpIpv4 = command.StartsWith("router eigrp ", StringComparison.OrdinalIgnoreCase);
            if (!child) classicEigrpIpv6 = command.StartsWith("ipv6 router eigrp ", StringComparison.OrdinalIgnoreCase);
            if (!child && (command.StartsWith("interface ", StringComparison.OrdinalIgnoreCase) ||
                command.StartsWith("router ", StringComparison.OrdinalIgnoreCase) ||
                command.StartsWith("ipv6 router ", StringComparison.OrdinalIgnoreCase) ||
                command.StartsWith("line ", StringComparison.OrdinalIgnoreCase) ||
                command.StartsWith("vlan ", StringComparison.OrdinalIgnoreCase) ||
                command.StartsWith("ip dhcp pool ", StringComparison.OrdinalIgnoreCase)))
                activeStanza = command;
        }
        if (bannerDelimiter != null && importMotd)
            Skip("banner [redacted: banner text]", bannerLine, "global", "Missing closing banner delimiter.");

        foreach (var (port, command, lineNumber) in deferredOspfv3)
        {
            cli.Execute("end");
            cli.Execute("configure terminal");
            if (cli.Execute(port).StartsWith('%') || cli.Execute(command).StartsWith('%'))
                Skip(command, lineNumber, port, "The simulator CLI rejected the OSPFv3 interface binding after importing the process.");
        }
        cli.Execute("end");
        cli.Execute("write memory");
        if (skipped != 0)
            warnings.Add($"{device.Name}: {skipped} configuration lines need review ({string.Join(", ", samples)}).");
    }
}
