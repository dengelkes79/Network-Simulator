using System;
using System.Collections.Generic;
using System.Linq;
using System.Runtime.CompilerServices;

namespace CertExamStudio_V2._0;

internal static class TopologyHostDiagnostics
{
    private sealed record Neighbor(string Port, string Address, string Mac, DateTime SeenUtc,bool Physical=false);
    private sealed class Runtime
    {
        internal string Signature="";
        internal readonly List<Neighbor> Neighbors=new();
        internal long Sent, Received;
    }
    private static readonly ConditionalWeakTable<NetworkTopologyData,Dictionary<string,Runtime>> States=new();
    private static Runtime State(NetworkTopologyData data,TopologyDevice device)
    {
        var states=States.GetOrCreateValue(data);
        if(!states.TryGetValue(device.Id,out var state))states[device.Id]=state=new();
        string signature=string.Join("|",device.Cli.Running.OrderBy(i=>i.Key).Select(i=>i.Key+":"+i.Value.Address+":"+i.Value.Mask))+"|"+TopologyDhcpServer.Gateway(device)+"|"+string.Join("|",device.Cli.Running.OrderBy(i=>i.Key).Select(i=>i.Key+":"+i.Value.AdminUp+":"+device.MacAddressFor(i.Key)))+"|"+string.Join("|",data.Links.Select(l=>l.FromId+":"+l.FromInterface+":"+l.ToId+":"+l.ToInterface));
        if(state.Signature!=signature){state.Signature=signature;state.Neighbors.Clear();}
        state.Neighbors.RemoveAll(n=>DateTime.UtcNow-n.SeenUtc>TimeSpan.FromMinutes(2));
        return state;
    }
    internal static void ObserveArp(NetworkTopologyData data,TopologyDevice source,string destination)
    {
        if(!TopologyDhcpServer.ClientSupported(source))return;
        var hop=TopologyStaticRouting.FirstHop(source,data,destination);
        if(hop==null)return;
        var value=hop.Value;
        if (TopologySwitchAcl.Active(data) &&
            (TopologyVlans.Path(data, source, value.SourcePort, value.Peer, value.PeerPort) is not { } path ||
             !TopologySwitchAcl.Arp(data, path, source, value.SourcePort, value.Peer, value.PeerPort, count: false))) return;
        var state=State(data,source);
        state.Neighbors.RemoveAll(n=>n.Port==value.SourcePort && n.Address==value.Address);
        if(state.Neighbors.Count>=256)state.Neighbors.RemoveAt(0);
        state.Neighbors.Add(new(value.SourcePort,value.Address,(value.VirtualMac ?? value.Peer.MacAddressFor(value.PeerPort)).Replace(':','-'),DateTime.UtcNow));
    }
    internal static void ClearNeighbors(NetworkTopologyData data,TopologyDevice source,string address="*",string? port=null,bool physicalOnly=false)
    {State(data,source).Neighbors.RemoveAll(n=>(address=="*"||n.Address==address)&&(port==null||n.Port==port)&&(!physicalOnly||n.Physical));}
    internal static void ObservePhysicalArp(NetworkTopologyData data,TopologyDevice source,string port,string address,string mac)
    {
        if(!TopologyDhcpServer.Unicast(address,out _))return;
        try{mac=string.Join("-",TopologyCloudDhcpWire.Mac(mac).Select(b=>b.ToString("X2")));}catch(FormatException){return;}
        var state=State(data,source);state.Neighbors.RemoveAll(n=>n.Port==port&&n.Address==address);
        if(state.Neighbors.Count>=256)state.Neighbors.RemoveAt(0);
        state.Neighbors.Add(new(port,address,mac,DateTime.UtcNow,true));
    }
    internal static string DeviceArp(NetworkTopologyData data,TopologyDevice source)
    {
        var state=State(data,source);
        return "Protocol  Address           Age (min)  Hardware Address    Type  Interface  Source\n"+
            (state.Neighbors.Count==0?"No ARP entries.":string.Join("\n",state.Neighbors.OrderBy(n=>n.Port).ThenBy(n=>n.Address).Select(n=>$"Internet  {n.Address,-17} {(int)(DateTime.UtcNow-n.SeenUtc).TotalMinutes,9}  {n.Mac,-18} ARPA  {n.Port}  {(n.Physical?"physical":"simulated")}")));
    }
    internal static void ObservePing(NetworkTopologyData data,TopologyDevice source,bool success)
    {var state=State(data,source);state.Sent++;if(success)state.Received++;}
    internal static string Arp(NetworkTopologyData data,TopologyDevice source,List<string> args)
    {
        var state=State(data,source);
        if(args.Count==2 && args[0].Equals("-d",StringComparison.OrdinalIgnoreCase))
        {
            if(args[1]!="*"&&!TopologyStaticRouting.ParseIp(args[1],out _))return "Use arp -d <IPv4|*>.";
            ClearNeighbors(data,source,args[1]);return "ARP entry/entries cleared.";
        }
        if(args.Count!=1 || !args[0].Equals("-a",StringComparison.OrdinalIgnoreCase))return TopologyHostShell.Help("arp");
        if(state.Neighbors.Count==0)return "No ARP entries. Entries are learned when simulated or physical traffic resolves a local next hop.";
        return string.Join("\n\n",state.Neighbors.GroupBy(n=>n.Port).Select(g=>"Interface: "+source.Cli.Running.GetValueOrDefault(g.Key)?.Address+" --- "+g.Key+
            "\n  Internet Address      Physical Address       Type\n"+string.Join("\n",g.OrderBy(n=>n.Address).Select(n=>$"  {n.Address,-21} {n.Mac,-22} dynamic ({(n.Physical?"physical":"simulated")})"))));
    }
    internal static string Netstat(NetworkTopologyData data,TopologyDevice source,List<string> args)
    {
        if(args.Count>1)return TopologyHostShell.Help("netstat");
        string option=args.FirstOrDefault()?.ToLowerInvariant()??"";
        if(option=="-r")return TopologyStaticRouting.Show(source,data);
        if(option=="-s")
        {var state=State(data,source);return $"ICMPv4 Statistics (this simulated PC)\n  Echo Requests Sent: {state.Sent}\n  Echo Replies Received: {state.Received}\n  Requests Without Reply: {state.Sent-state.Received}";}
        if(option is not ("" or "-a" or "-n" or "-an" or "-na"))return TopologyHostShell.Help("netstat");
        var sessions=TopologyRemoteAccess.Connections(data,source);
        return "Active Connections (simulated SSH/Telnet sessions)\n  Proto  Local Address              Foreign Address            State\n"+
            (sessions.Count==0?"  No active simulated connections.":string.Join("\n",sessions.Select(s=>$"  TCP    {(s.SourceAddress+":"+s.ClientPort),-26} {(s.Address+":"+(s.Protocol=="ssh"?22:23)),-26} ESTABLISHED")));
    }
}
