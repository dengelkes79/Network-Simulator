using System;
using System.Collections.Generic;
using System.Linq;

namespace CertExamStudio_V2._0;

// A cable occupies two ports, not an entire pair of devices.
internal static class TopologyConnectionRules
{
    internal static bool IsSerial(string port) => port.StartsWith("Serial",StringComparison.OrdinalIgnoreCase);
    internal static bool ModularRouter(string model) => model is "Cisco2811" or "Cisco2911";
    internal static string RouterLabel(string model) => model=="Cisco2811"?"Cisco 2811":"Cisco 2911/K9";

    internal static string[] SerialCards(string model,int slot) => slot is >=0 and <4
        ? model=="Cisco2811"?new[]{"HWIC-2T","WIC-1T","WIC-2T"}:new[]{"HWIC-2T"}
        : model=="Cisco2811"&&slot==4?new[]{"NM-4A/S","NM-8A/S"}:Array.Empty<string>();

    private static IEnumerable<string> CardPorts(int slot,string card)
    {
        int count=card switch {"WIC-1T"=>1,"HWIC-2T" or "WIC-2T"=>2,"NM-4A/S"=>4,"NM-8A/S"=>8,_=>0};
        return Enumerable.Range(0,count).Select(i=>slot==4?$"Serial1/{i}":$"Serial0/{slot}/{i}");
    }

    internal static string? SetSerialCard(NetworkTopologyData topology,TopologyDevice device,int slot,string card)
    {
        if(device.Kind!="Router"||!ModularRouter(device.ComponentModel)||!topology.Devices.Contains(device))
            return "Select a modular router in this topology.";
        if(device.PoweredOn)return "Power off the router before changing cards.";
        var supported=SerialCards(device.ComponentModel,slot);
        if(supported.Length==0||(card.Length>0&&!supported.Contains(card,StringComparer.Ordinal)))
            return "This card does not fit the selected slot.";
        string previous=device.SerialCards.GetValueOrDefault(slot)??"";
        if(previous==card)return null;
        var oldPorts=CardPorts(slot,previous).ToArray();
        if(oldPorts.Any(port=>Occupied(topology,device.Id,port,null)))
            return "Disconnect the cables from this card before removing it.";
        foreach(string port in oldPorts)
        {
            device.Interfaces.Remove(port);
            device.Cli.Running.Remove(port);
            device.Cli.Startup.Remove(port);
        }
        if(card.Length==0)device.SerialCards.Remove(slot);
        else
        {
            device.SerialCards[slot]=card;
            device.Interfaces.AddRange(CardPorts(slot,card));
        }
        return null;
    }

    internal static IEnumerable<string> AvailablePorts(NetworkTopologyData topology,
        TopologyDevice device, string? excludingLinkId = null) =>
        (device.Interfaces ?? new List<string>()).Where(port => !TopologyWireless.WirelessPort(port) && !Occupied(topology, device.Id, port, excludingLinkId));

    private static bool Occupied(NetworkTopologyData topology, string deviceId, string port, string? excludingLinkId) =>
        topology.Links.Any(link => link.Id != excludingLinkId &&
            ((link.FromId == deviceId && string.Equals(link.FromInterface, port, StringComparison.OrdinalIgnoreCase)) ||
             (link.ToId == deviceId && string.Equals(link.ToInterface, port, StringComparison.OrdinalIgnoreCase))));

    internal static string? Validate(NetworkTopologyData topology, string fromId, string fromPort,
        string toId, string toPort, string? excludingLinkId = null)
    {
        if (fromId == toId) return "Choose two different devices.";
        var from = topology.Devices.FirstOrDefault(d => d.Id == fromId);
        var to = topology.Devices.FirstOrDefault(d => d.Id == toId);
        if (from == null || to == null) return "One of the selected devices is no longer available.";
        if (string.IsNullOrWhiteSpace(fromPort) || string.IsNullOrWhiteSpace(toPort) ||
            from.Interfaces?.Contains(fromPort, StringComparer.OrdinalIgnoreCase) != true ||
            to.Interfaces?.Contains(toPort, StringComparer.OrdinalIgnoreCase) != true)
            return "Select available interfaces at both endpoints.";
        if (excludingLinkId == null && (TopologyWireless.WirelessPort(fromPort) || TopologyWireless.WirelessPort(toPort)))
            return "Wireless interfaces use association instead of cables.";
        if (IsSerial(fromPort)!=IsSerial(toPort))
            return "Serial ports connect only to other serial ports.";
        if (Occupied(topology, fromId, fromPort, excludingLinkId) || Occupied(topology, toId, toPort, excludingLinkId))
            return "One of these ports is already connected. Choose an available interface.";
        return null;
    }
}
