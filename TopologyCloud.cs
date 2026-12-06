using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;

namespace CertExamStudio_V2._0;

public sealed class TopologyCloudSettings
{
    // No OS adapters, sockets or activation handles are serialized by this stage.
    public bool Enabled { get; set; }
    public string? IcmpTracePairs { get; set; }
    public string? IcmpDedupPairs { get; set; }
    public bool InboundSsh { get; set; }
    public bool InboundTelnet { get; set; }
    public bool IsisHelloPreview { get; set; }
    public bool IsisLanAdjacencyPreview { get; set; }
    public bool IsisDatabasePreview { get; set; }
    public bool IsisLspPreview { get; set; }
    public bool IsisRoutePreview { get; set; }
    public bool EigrpRoutePreview { get; set; }
    public bool EigrpReliablePreview { get; set; }
    public bool EigrpHelloPreview { get; set; }
    public bool OspfHelloPreview { get; set; }
    public bool OspfDatabasePreview { get; set; }
    public bool OspfLsaPreview { get; set; }
    public bool OspfSyncPreview { get; set; }
    public bool OspfRoutePreview { get; set; }
    public bool OspfTopologyPreview { get; set; }
    public bool RoutedIpv4Preview { get; set; }
    internal bool? OspfRoutingSelection=>OspfHelloPreview&&OspfDatabasePreview&&OspfLsaPreview&&OspfSyncPreview&&OspfRoutePreview&&OspfTopologyPreview?true:
        !OspfHelloPreview&&!OspfDatabasePreview&&!OspfLsaPreview&&!OspfSyncPreview&&!OspfRoutePreview&&!OspfTopologyPreview?false:null;
    internal void SetOspfRouting(bool enabled)
    {OspfHelloPreview=OspfDatabasePreview=OspfLsaPreview=OspfSyncPreview=OspfRoutePreview=OspfTopologyPreview=enabled;}

    public string Mode { get; set; } = "Simulated";
    public string HostPort { get; set; } = "Ethernet1";
    public string PhysicalAdapter { get; set; } = "";
}

internal static class TopologyCloud
{
    internal static bool PreparePhysicalDhcp(TopologyDevice d)
    {
        if(!Supported(d)||(d.Cli.Cloud.Mode!="PhysicalDhcp"&&!TopologyCloudBridge.Mode(d)))return false;
        bool changed=d.Cli.StaticRoutes.Count>0||d.Cli.StartupStaticRoutes.Count>0;
        d.Cli.StaticRoutes.Clear();d.Cli.StartupStaticRoutes.Clear();
        foreach(var port in d.Interfaces)
        {
            bool up=port==d.Cli.Cloud.HostPort;
            foreach(var interfaces in new[]{d.Cli.Running,d.Cli.Startup})
            {
                var old=interfaces.GetValueOrDefault(port);
                if(old==null||old.Address!="unassigned"||old.Mask!=""||old.AdminUp!=up)
                {interfaces[port]=new TopologyCliInterface{AdminUp=up};changed=true;}
            }
        }
        return changed;
    }
    internal static bool Supported(TopologyDevice d)=>d.Kind=="Cloud";
    internal static string? ConfigureInterface(TopologyDevice d,string port,string address,string mask,bool enabled)
    {
        if(!Supported(d)||!d.Interfaces.Contains(port))return "Select an existing Cloud Ethernet interface.";
        bool clear=string.IsNullOrWhiteSpace(address);
        if(!clear)
        {
            if(!TopologyDhcpServer.Unicast(address,out uint ip)||!TopologyStaticRouting.ParseMask(mask,out uint bits)||bits==0||bits==uint.MaxValue||(bits!=0xfffffffe&&((ip&~bits)==0||(ip&~bits)==~bits)))return "Enter a valid IPv4 host address and subnet mask (/1 through /31).";
            foreach(var pair in d.Cli.Running.Where(x=>x.Key!=port))
                if(TopologyStaticRouting.ParseIp(pair.Value.Address,out uint other)&&TopologyStaticRouting.ParseMask(pair.Value.Mask,out uint otherMask)&&(ip&(bits&otherMask))==(other&(bits&otherMask)))return "Cloud routed interfaces must use separate subnets.";
        }
        d.Cli.Running[port]=new TopologyCliInterface{Address=clear?"unassigned":address.Trim(),Mask=clear?"":mask.Trim(),AdminUp=enabled};
        d.Cli.Startup[port]=new TopologyCliInterface{Address=clear?"unassigned":address.Trim(),Mask=clear?"":mask.Trim(),AdminUp=enabled};return null;
    }
    internal static string? AddRoute(TopologyDevice d,string network,string mask,string gateway,string port)
    {
        if(!Supported(d)||!d.Interfaces.Contains(port))return "Select an existing Cloud interface.";
        if(!TopologyStaticRouting.ParseIp(network,out uint net)||!TopologyStaticRouting.ParseMask(mask,out uint bits)||(net&bits)!=net||!TopologyDhcpServer.Unicast(gateway,out uint hop))return "Enter an aligned IPv4 network, contiguous mask and unicast next hop.";
        if(!d.Cli.Running.TryGetValue(port,out var cfg)||!TopologyStaticRouting.ParseIp(cfg.Address,out uint own)||!TopologyStaticRouting.ParseMask(cfg.Mask,out uint ownMask)||(own&ownMask)!=(hop&ownMask)||own==hop||(ownMask!=0xfffffffe&&((hop&~ownMask)==0||(hop&~ownMask)==~ownMask)))return "Next hop must be another host on the selected interface subnet.";
        if(!d.Cli.StaticRoutes.Any(x=>x.Network==network&&x.Mask==mask&&x.NextHop==gateway&&x.ExitInterface==port))
        {
            if(d.Cli.StaticRoutes.Count>=256)return "Cloud static route limit is 256.";
            d.Cli.StaticRoutes.Add(new(){Network=network,Mask=mask,NextHop=gateway,ExitInterface=port,Distance=1});
            SaveRoutes(d);
        }
        return null;
    }
    private static void SaveRoutes(TopologyDevice d)=>d.Cli.StartupStaticRoutes=d.Cli.StaticRoutes.Select(r=>new TopologyStaticRoute{Network=r.Network,Mask=r.Mask,NextHop=r.NextHop,ExitInterface=r.ExitInterface,Distance=r.Distance}).ToList();
    internal static void RemoveRoute(TopologyDevice d,int index){if(Supported(d)&&index>=0&&index<d.Cli.StaticRoutes.Count){d.Cli.StaticRoutes.RemoveAt(index);SaveRoutes(d);}}
    internal static string Configuration(TopologyDevice d)
    {
        var sb=new StringBuilder("! CertExam Studio Cloud Stage 3 DHCP preview\nmode "+(TopologyCloudBridge.Mode(d)?"ethernet-bridge":d.Cli.Cloud.Mode=="HostNat"?"host-nat":d.Cli.Cloud.Mode=="PhysicalDhcp"?"physical-dhcp":"simulated")+"\nclient-facing-interface "+d.Cli.Cloud.HostPort+"\ncloud "+(d.Cli.Cloud.Enabled?"enabled":"disabled"));
        if(d.Cli.Cloud.Mode=="PhysicalDhcp"||TopologyCloudBridge.Mode(d))sb.Append("\nphysical-adapter ").Append(d.Cli.Cloud.PhysicalAdapter);
        foreach(string port in d.Interfaces)
        {
            var cfg=d.Cli.Running.GetValueOrDefault(port);sb.Append("\ninterface ").Append(port);
            if(cfg!=null&&cfg.Address!="unassigned")sb.Append("\n ip address ").Append(cfg.Address).Append(' ').Append(cfg.Mask);
            sb.Append(cfg?.AdminUp==true?"\n no shutdown":"\n shutdown");
        }
        foreach(var r in d.Cli.StaticRoutes)sb.Append("\nroute ").Append(r.Network).Append(' ').Append(r.Mask).Append(' ').Append(r.NextHop).Append(' ').Append(r.ExitInterface);
        return sb.ToString();
    }
    internal static string Diagnostics(NetworkTopologyData t,TopologyDevice d)
    {
        var sb=new StringBuilder(Configuration(d));
        sb.Append(TopologyCloudBridge.Mode(d)?"\n\nConnection mode: Layer 2 Ethernet bridge\n":d.Cli.Cloud.Mode=="PhysicalDhcp"?"\n\nConnection mode: physical adapter DHCP\n":d.Cli.Cloud.Mode=="HostNat"?"\n\nConnection mode: host-backed NAT\nHost adapter: OS default route (no physical binding)\nSupported live operations: PC ping and UDP DNS A/PTR\n":"\n\nConnection mode: simulated external network\nHost adapter: none\nReal Internet access: unavailable in simulated mode\n");
        if(TopologyCloudBridge.Mode(d))sb.Append("\nTransparent Ethernet bridge (no NAT or Cloud IP).\n").Append(TopologyCloudBridge.Diagnostics(t,d)).Append("\nEndpoint wire support: DHCP, ARP, ICMP, UDP DNS and outgoing SSH/Telnet. Opt-in inbound SSH/Telnet uses device VTY settings. IS-IS LAN Hello discovery is separately opt-in; physical adjacency and route exchange are pending.\n");
        if(d.Cli.Cloud.Mode=="PhysicalDhcp")sb.Append("\nPhysical DHCP plus PC ARP, ping and UDP DNS. Host-proxied SSH/Telnet on TCP 22/23 requires an active PC lease and permitted ACLs; Windows networking carries the TCP connection. General Ethernet bridging is not implemented.\n").Append(TopologyCloudPhysicalDhcp.Diagnostics(t,d)).Append('\n');
        if(d.Cli.Cloud.Mode=="HostNat")sb.Append(TopologyCloudHost.Diagnostics(t,d)).Append('\n');
        foreach(string port in d.Interfaces)
        {
            bool up=TopologyLinkRuntime.IsOperational(t,d,port);
            sb.Append('\n').Append(port).Append(": ").Append(up?"up":"down");
            if(!d.Cli.Cloud.Enabled)sb.Append(" (Cloud disabled)");
            else if(!t.Links.Any(l=>l.FromId==d.Id&&l.FromInterface==port||l.ToId==d.Id&&l.ToInterface==port))sb.Append(" (no cable)");
            else if(!TopologyLinkRuntime.AdministrativeUp(d,port))sb.Append(" (interface disabled)");
            else if(!up)sb.Append(" (peer down)");
        }
        sb.Append("\n\n").Append(TopologyStaticRouting.Show(d,t));return sb.ToString();
    }
}

