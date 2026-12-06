// PHASE3B_R24_BOOT_AND_ROUTE_MODE
// PHASE3A_R13_PORT_DEFAULTS_20261022
using System;
using System.Collections.Generic;
using System.Linq;
namespace CertExamStudio_V2._0
{
    // Status is computed from a physical topology edge AND both endpoint administrative states.
    public static class TopologyLinkRuntime
    {
        internal static bool DefaultAdministrativeUp(TopologyDevice device)
        {
            // Cisco-style physical defaults: switches and endpoint NICs enabled,
            // router interfaces disabled. An explicit saved AdminUp always wins.
            return device.Kind switch
            {
                "Switch" or "Layer3Switch" or "WirelessAP" or "WirelessLANController" or "PC" or "Workstation" or "Laptop" or
                "SyslogCollector" or "DNSServer" or "DHCPServer" or "WebServer" or "Server" or "Database" or "Printer" or "ThinClient" or
                "MobileDevice" or "IoTDevice" or "IPPhone" or "CallManager" => true,
                _ => false
            };
        }
        public static bool AdministrativeUp(TopologyDevice device, string port)
        {
            if (device.Cli?.IsBooting == true) return false;
            if(device.Kind=="Cloud"&&device.Cli?.Cloud.Enabled!=true)return false;
            if (string.IsNullOrWhiteSpace(port)) return false;
            if (device.Cli?.Running != null && device.Cli.Running.TryGetValue(port, out var cfg))
                return cfg.AdminUp && !cfg.SpanningTreeBpduGuardTripped && (!TopologyVlans.Subinterface(port) ||
                    cfg.Dot1qVlan.HasValue && AdministrativeUp(device,TopologyVlans.Parent(port)));
            // Missing CLI state means never initialized, NOT shutdown.
            // Preserve explicit false (shutdown) values from saved configs.
            return DefaultAdministrativeUp(device) &&
                (device.Interfaces?.Any(p => string.Equals(p, port, StringComparison.OrdinalIgnoreCase)) == true);
        }
        public static bool IsUp(TopologyDevice from, string fromPort, TopologyDevice to, string toPort)
            => AdministrativeUp(from, fromPort) && AdministrativeUp(to, toPort);
        internal static bool IsCableOperational(TopologyLink link, TopologyDevice from, string fromPort,
            TopologyDevice to, string toPort) =>
            IsUp(from, fromPort, to, toPort) &&
            (link.SerialDceAtFrom == null ||
                TopologySerial.CableClock(link, from, to) is int rate && TopologySerial.ValidRate(rate));

        internal static bool IsIpMapPortOperational(NetworkTopologyData topology, TopologyDevice device, string port) =>
            TopologyDevicePower.Ready(device) && device.Cli.Running.TryGetValue(port, out var config) &&
            config.AdminUp && (port.StartsWith("Loopback", StringComparison.OrdinalIgnoreCase) ||
                IsOperational(topology, device, port));

        public static bool IsOperational(NetworkTopologyData topology, TopologyDevice device, string port)
        {
            if (TopologyWireless.WirelessPort(port))
                return TopologyWireless.Peers(topology, device, port).Any();
            if (TopologyGre.IsTunnel(port))
            {
                if (!device.Cli.Running.TryGetValue(port, out var tunnel)) return false;
                if (tunnel.GreMultipoint) return TopologyDmvpn.Up(topology, device, port);
                if (TopologyIpsec.Protected(tunnel)) return TopologyIpsec.Up(topology, device, port);
                return tunnel.NativeTunnel == NativeTunnelMode.SixToFour
                    ? TopologyGre.SixToFourUp(topology, device, tunnel)
                    : TopologyGre.Underlay(topology, device, port) != null;
            }
            if (TopologyEtherChannel.GroupNumber(port, out int group))
                return TopologyDevicePower.Ready(device) && AdministrativeUp(device, port) &&
                    TopologyEtherChannel.Compute(topology).Up(device, group);
            if(TopologyVlans.Subinterface(port))return AdministrativeUp(device,port)&&IsOperational(topology,device,TopologyVlans.Parent(port));
            if(TopologyVlans.Switch(device)&&port.StartsWith("Vlan",StringComparison.OrdinalIgnoreCase))return TopologyVlans.SviUp(topology,device,port);
            foreach (var link in topology.Links)
            {
                string? peerId = null, peerPort = null;
                if (link.FromId == device.Id && link.FromInterface.Equals(port, StringComparison.OrdinalIgnoreCase)) { peerId = link.ToId; peerPort = link.ToInterface; }
                else if (link.ToId == device.Id && link.ToInterface.Equals(port, StringComparison.OrdinalIgnoreCase)) { peerId = link.FromId; peerPort = link.FromInterface; }
                if (peerId == null) continue;
                var peer = topology.Devices.FirstOrDefault(x => x.Id == peerId);
                if (peer != null && IsCableOperational(link, device, port, peer, peerPort ?? "")) return true;
            }
            return false;
        }
    }
}


