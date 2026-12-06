// PHASE3A_R12_LOOPBACK_INTERFACE_STATUS
using System;
using System.Collections.Generic;
using System.Linq;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text;

namespace CertExamStudio_V2._0
{
    internal sealed record TopologyPingOptions(int Count = 5, string Source = "", int? DatagramSize = null,
        int? Timeout = null, bool DontFragment = false, byte Tos = 0, ushort? Pattern = null,
        bool Validate = false, bool Verbose = false)
    {
        internal static readonly TopologyPingOptions Default = new();
        internal static readonly string[] Keywords = { "source", "repeat", "size", "timeout", "df-bit", "tos", "data", "validate", "verbose" };
        internal int Size => DatagramSize ?? 100;
        internal bool NeedsRoutedBridge => Source.Length != 0 || DatagramSize.HasValue || Timeout.HasValue ||
            DontFragment || Tos != 0 || Pattern.HasValue || Validate;

        internal static bool TryParse(string[] args, out TopologyPingOptions options, out string error)
        {
            options = Default;
            error = "";
            var seen = new HashSet<string>();
            for (int i = 0; i < args.Length; i++)
            {
                var matches = Keywords.Where(keyword => keyword.StartsWith(args[i], StringComparison.OrdinalIgnoreCase)).ToArray();
                if (matches.Length != 1 || !seen.Add(matches[0]))
                {
                    error = "% Unknown, ambiguous, or repeated ping option: " + args[i];
                    return false;
                }
                string keyword = matches[0];
                if (keyword is "df-bit" or "validate" or "verbose")
                {
                    options = keyword switch
                    {
                        "df-bit" => options with { DontFragment = true },
                        "validate" => options with { Validate = true },
                        _ => options with { Verbose = true }
                    };
                    continue;
                }
                if (++i == args.Length)
                {
                    error = "% Missing value for ping " + keyword + ".";
                    return false;
                }
                string value = args[i];
                if (keyword == "source")
                {
                    options = options with { Source = value };
                    continue;
                }
                if (keyword == "data")
                {
                    string hex = value.StartsWith("0x", StringComparison.OrdinalIgnoreCase) ? value[2..] : value;
                    if (!ushort.TryParse(hex, NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out ushort pattern))
                    {
                        error = "% Ping data must be a hexadecimal pattern from 0 to FFFF.";
                        return false;
                    }
                    options = options with { Pattern = pattern };
                    continue;
                }
                (int min, int max) = keyword switch
                {
                    "repeat" => (1, 1000),
                    "size" => (40, 1500),
                    "timeout" => (0, 3600),
                    _ => (0, 255)
                };
                if (!int.TryParse(value, out int number) || number < min || number > max)
                {
                    error = $"% Ping {keyword} must be between {min} and {max} in this simulator.";
                    return false;
                }
                options = keyword switch
                {
                    "repeat" => options with { Count = number },
                    "size" => options with { DatagramSize = number },
                    "timeout" => options with { Timeout = number },
                    _ => options with { Tos = (byte)number }
                };
            }
            return true;
        }

        internal bool TrySource(TopologyDevice device, NetworkTopologyData? topology, out string port, out string address)
        {
            port = "";
            address = "";
            if (Source.Length == 0) return true;
            if (topology == null || !TopologyDevicePower.Ready(device)) return false;
            foreach (var (name, nic) in device.Cli.Running)
            {
                if (!TopologyCliEngine.InterfaceNameMatches(name, Source) &&
                    !nic.Address.Equals(Source, StringComparison.OrdinalIgnoreCase)) continue;
                if (!TopologyDhcpServer.Unicast(nic.Address, out _) || !TopologyStaticRouting.Up(device, name, topology)) continue;
                port = name;
                address = nic.Address;
                return true;
            }
            return false;
        }

        internal string Header(string destination, string source) =>
            $"Sending {Count}, {Size}-byte ICMP Echos to {destination}, timeout is {Timeout ?? 2} seconds:" +
            (source.Length == 0 ? "" : $"\nPacket sent with a source address of {source}");
    }

    // Deliberately limited deterministic ICMP model. No real packets are transmitted.
    internal static class TopologyPingSimulator
    {
        private static bool IPv4(string s, out IPAddress address)
        {
            bool valid = IPAddress.TryParse(s, out var candidate);
            address = candidate ?? IPAddress.None;
            return valid && address.AddressFamily == AddressFamily.InterNetwork && s.Count(c => c == '.') == 3;
        }
        private static bool SameNetwork(string a, string b, string mask)
        {
            if (!IPv4(a, out var aa) || !IPv4(b, out var bb) || !IPv4(mask, out var mm)) return false;
            byte[] x = aa.GetAddressBytes(), y = bb.GetAddressBytes(), m = mm.GetAddressBytes();
            return Enumerable.Range(0, 4).All(i => (x[i] & m[i]) == (y[i] & m[i]));
        }
        internal static bool CanReachLayer2(NetworkTopologyData topology, TopologyDevice source, string sourcePort,
            TopologyDevice target, string targetPort)
        {
            return TopologyVlans.Path(topology,source,sourcePort,target,targetPort)!=null;
        }

        public static string Ping(TopologyDevice source, NetworkTopologyData? topology, string destination)
        {
            var parts = destination.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length == 0) return "% Missing ping destination.";
            if (!TopologyPingOptions.TryParse(parts[1..], out var options, out var error)) return error;
            return Ping(source, topology, parts[0], options);
        }

        internal static string Ping(TopologyDevice source, NetworkTopologyData? topology, string destination, TopologyPingOptions options)
        {
            int count = options.Count;
            if (!options.TrySource(source, topology, out string sourcePort, out string sourceAddress))
                return "% Ping source must be an operational local IPv4 address or interface.";

            if (!TopologyHostResolver.TryResolve(source, destination, out destination, out var resolutionError, topology)) return resolutionError;
            if (!IPv4(destination, out var destinationAddress)) return "% Invalid IPv4 address.";
            // Any 127/8 address loops back into the local simulated IPv4 stack.
            if (destinationAddress.GetAddressBytes()[0] == 127)
                return $"Type escape sequence to abort.\n{options.Header(destination, sourceAddress)}\n{new string('!',count)}\nSuccess rate is 100 percent ({count}/{count})\nround-trip min/avg/max = 1/1/1 ms (simulated)";
            if (topology == null) return "% Ping requires an attached topology.";
            if (source.Cli?.Running == null) return "% Source has no configured interfaces.";
            var result = Probe(source, topology, destination, options);
            bool success = result.Success;
            var sb = new StringBuilder($"Type escape sequence to abort.\n{options.Header(destination, sourceAddress)}\n");
            sb.Append(new string(success ? '!' : result.Status.StartsWith("ICMP type 3 code 4", StringComparison.Ordinal) ? 'M' : '.', count));
            sb.Append($"\nSuccess rate is {(success ? 100 : 0)} percent ({(success ? count : 0)}/{count})");
            if (success) sb.Append("\nround-trip min/avg/max = 1/1/1 ms (simulated)");
            else sb.Append(result.Status.Length > 0 ? "\n" + result.Status :
                "\nNo reply: check address, VLAN membership, interface state, gateway or return routing.");
            return sb.ToString();
        }

        internal static TopologyCloudResult Probe(TopologyDevice source, NetworkTopologyData? topology,
            string destination, TopologyPingOptions options)
        {
            if (!options.TrySource(source, topology, out string sourcePort, out _))
                return new(false, false, "Invalid simulated ping source.", Origin: "simulated");
            if (!TopologyHostResolver.TryResolve(source, destination, out destination, out _, topology) ||
                !IPv4(destination, out var address))
                return new(false, false, "", Origin: "simulated");
            if (address.GetAddressBytes()[0] == 127) return new(false, true, "", 1, Origin: "simulated");
            var datagram = new TopologyStaticRouting.Ipv4EchoDatagram(options.Size, options.DontFragment);
            bool success = TopologyStaticRouting.CanFlow(source, topology, destination, "icmp", 0, 0,
                true, sourcePort, captureLabel: options.DatagramSize.HasValue || options.DontFragment ? "IPv4 MTU probe" : null,
                datagram: datagram);
            return new(false, success, datagram.Feedback, success ? 1 : 0, Origin: "simulated");
        }
    }
}

