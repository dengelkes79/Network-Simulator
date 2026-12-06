using System;
using System.Collections.Generic;
using System.Linq;
using System.Runtime.CompilerServices;
using System.Threading;
using System.Threading.Tasks;

namespace CertExamStudio_V2._0;

// Runtime authorization and external leases are not copied or restored by topology save.
internal static class TopologyCloudPhysicalDhcp
{
    private sealed class Binding
    {
        internal TopologyDevice Client=null!;
        internal NetworkTopologyData Topology=null!;
        internal string Port="",Mac="";
        internal CloudDhcpReply? Lease;
        internal DateTime Renew,Rebind,Expires,Retry;
        internal bool Busy;
        internal CancellationTokenSource? Pending;
    }
    private sealed class Session
    {
        internal TopologyDevice Cloud=null!;
        internal string Adapter="",Port="",Last="Connected. Select DHCP on the PC, then run ipconfig /renew.";
        internal readonly CancellationTokenSource Stop=new();
        internal readonly Dictionary<string,Binding> Bindings=new();
        internal ICloudDhcpTransport Transport=new TopologyCloudNpcap();
        internal ICloudEthernetTransport Traffic=new TopologyCloudEthernet();
        internal bool Active=true;
    }
    private sealed class Runtime {internal readonly Dictionary<string,Session> Sessions=new();}
    private static readonly ConditionalWeakTable<NetworkTopologyData,Runtime> States=new();
    internal static bool Configured(NetworkTopologyData t)=>t.Devices.Any(d=>d.Kind=="Cloud"&&(d.Cli.Cloud.Mode=="PhysicalDhcp"||TopologyCloudBridge.Mode(d)));
    private static bool Valid(NetworkTopologyData t,Session s)=>s.Active&&t.Devices.Contains(s.Cloud)&&s.Cloud.Cli.Cloud.Enabled&&(s.Cloud.Cli.Cloud.Mode=="PhysicalDhcp"||TopologyCloudBridge.Mode(s.Cloud))&&s.Cloud.Cli.Cloud.PhysicalAdapter==s.Adapter&&s.Cloud.Cli.Cloud.HostPort==s.Port&&(TopologyCloudBridge.Mode(s.Cloud)?TopologyCloudBridge.ConnectionRetained(t,s.Cloud):TopologyLinkRuntime.IsOperational(t,s.Cloud,s.Port));
    internal static bool OnLan(NetworkTopologyData t,TopologyDevice client,string port,TopologyDevice cloud)=>
        cloud.Kind=="Cloud"&&(cloud.Cli.Cloud.Mode=="PhysicalDhcp"||TopologyCloudBridge.Mode(cloud))&&cloud.Cli.Cloud.Enabled&&(TopologyCloudBridge.Mode(cloud)?TopologyCloudBridge.OnLan(t,client,port,cloud):TopologyPingSimulator.CanReachLayer2(t,client,port,cloud,cloud.Cli.Cloud.HostPort));
    internal static bool Handles(NetworkTopologyData t,TopologyDevice client,string port)=>t.Devices.Any(c=>OnLan(t,client,port,c));
    internal static string? Connect(NetworkTopologyData t,TopologyDevice cloud,ICloudDhcpTransport? transport=null,ICloudEthernetTransport? traffic=null)
    {
        if(!t.Devices.Contains(cloud)||cloud.Kind!="Cloud"||!cloud.Cli.Cloud.Enabled||(cloud.Cli.Cloud.Mode!="PhysicalDhcp"&&!TopologyCloudBridge.Mode(cloud))||!TopologyLinkRuntime.IsOperational(t,cloud,cloud.Cli.Cloud.HostPort))return "Enable and cable the selected Cloud client-facing interface first.";
        if(transport==null&&!TopologyCloudNpcap.Adapters().Any(a=>a.Id==cloud.Cli.Cloud.PhysicalAdapter))return "Select an available Windows Ethernet adapter first.";
        var runtime=States.GetOrCreateValue(t);Disconnect(t,cloud);
        foreach(var id in runtime.Sessions.Where(p=>!p.Value.Active).Select(p=>p.Key).ToArray())runtime.Sessions.Remove(id);
        if(runtime.Sessions.Count>=16)return "Physical DHCP Cloud connection limit is 16.";
        if(runtime.Sessions.Values.Any(s=>s.Active&&s.Adapter==cloud.Cli.Cloud.PhysicalAdapter))return "This adapter is already connected to another Cloud in this topology.";
        runtime.Sessions[cloud.Id]=new(){Cloud=cloud,Adapter=cloud.Cli.Cloud.PhysicalAdapter,Port=cloud.Cli.Cloud.HostPort,Transport=transport??new TopologyCloudNpcap(),Traffic=traffic??new TopologyCloudEthernet()};return null;
    }
    private static void Clear(Binding b,bool expired=false)
    {
        b.Pending?.Cancel();
        TopologyHostDiagnostics.ClearNeighbors(b.Topology,b.Client,port:b.Port,physicalOnly:true);
        if(b.Lease!=null&&b.Client.Cli.Running.TryGetValue(b.Port,out var nic)&&nic.DhcpEnabled&&nic.Address==b.Lease.Address)
        {if(expired)TopologyDhcpClientEvents.Expired(b.Topology,b.Client,b.Port,nic.Address);TopologyDhcpClientEvents.Transition(b.Topology,b.Client,b.Port,nic.Address,nic.Mask,"unassigned","");nic.Address="unassigned";nic.Mask="";if(TopologyEndDevice.Supported(b.Client)){b.Client.Cli.DefaultGateway="";b.Client.Cli.HostDnsServer="";}}
        if(b.Client.Cli.HostDhcpLeases.GetValueOrDefault(b.Port)?.ServerId.StartsWith("physical-dhcp:",StringComparison.Ordinal)==true)b.Client.Cli.HostDhcpLeases.Remove(b.Port);
        b.Lease=null;
    }
    private static void Stop(Session s,string reason)
    {
        if(!s.Active)return;s.Active=false;s.Last=reason;s.Stop.Cancel();foreach(var b in s.Bindings.Values)Clear(b);
        // Dispose only once all pending linked tokens have been detached.
        if(!s.Bindings.Values.Any(b=>b.Busy))s.Stop.Dispose();
    }
    internal static void Disconnect(NetworkTopologyData t,TopologyDevice cloud)
    {if(States.TryGetValue(t,out var r)&&r.Sessions.TryGetValue(cloud.Id,out var s))Stop(s,"Physical DHCP disconnected; local lease cleared. Server lease expires normally unless explicitly released first.");}
    internal static void DisconnectAll(NetworkTopologyData t)
    {if(States.TryGetValue(t,out var r))foreach(var s in r.Sessions.Values)Stop(s,"Lab closed; physical DHCP disconnected.");}
    internal static string Diagnostics(NetworkTopologyData t,TopologyDevice cloud)
    {
        Reconcile(t);return States.TryGetValue(t,out var r)&&r.Sessions.TryGetValue(cloud.Id,out var s)?$"Physical DHCP: {(s.Active?"armed":"disconnected")}\nAdapter: {s.Adapter}\nPending: {s.Bindings.Values.Count(b=>b.Busy)}; leases: {s.Bindings.Values.Count(b=>b.Lease!=null)}\n{s.Last}":"Physical DHCP disconnected. Explicit Connect is required; opening a saved lab never sends DHCP.";
    }
    internal static void Reconcile(NetworkTopologyData t)
    {
        if(!States.TryGetValue(t,out var r))return;
        foreach(var s in r.Sessions.Values)
        {
            if(s.Active&&!Valid(t,s))Stop(s,"Cloud settings or link changed; physical DHCP disconnected.");
            foreach(var b in s.Bindings.Values)
                if(!t.Devices.Contains(b.Client)||b.Client.Cli.Running.GetValueOrDefault(b.Port)?.DhcpEnabled!=true||b.Mac!=b.Client.MacAddressFor(b.Port)||!OnLan(t,b.Client,b.Port,s.Cloud))Clear(b);
        }
    }
    internal static async Task<string?> Request(NetworkTopologyData t,TopologyDevice client,string port,bool release,CancellationToken token)
    {
        Reconcile(t);var clouds=t.Devices.Where(c=>OnLan(t,client,port,c)).ToArray();
        if(clouds.Length!=1)return "Connect exactly one physical DHCP Cloud on this client LAN. Routed DHCP relay is not supported in this phase.";
        if(!States.TryGetValue(t,out var r)||!r.Sessions.TryGetValue(clouds[0].Id,out var s)||!Valid(t,s))return "Physical DHCP disconnected. Open Cloud and click Connect physical DHCP.";
        if(client.Cli.Running.GetValueOrDefault(port)?.DhcpEnabled!=true)return "Enable DHCP addressing on this interface first.";
        string key=client.Id+"/"+port;
        if(!s.Bindings.TryGetValue(key,out var b))
        {
            if(s.Bindings.Count>=64)return "Physical DHCP client limit is 64 per Cloud.";
            b=new(){Client=client,Topology=t,Port=port,Mac=client.MacAddressFor(port)};s.Bindings[key]=b;
        }
        if(b.Busy)return "A DHCP operation is already running for this client.";
        if(b.Mac!=client.MacAddressFor(port)){Clear(b);b.Mac=client.MacAddressFor(port);}
        b.Busy=true;using var cancel=CancellationTokenSource.CreateLinkedTokenSource(token,s.Stop.Token);cancel.CancelAfter(TimeSpan.FromSeconds(14));b.Pending=cancel;
        var previous=b.Lease;bool rebind=previous!=null&&DateTime.UtcNow>=b.Rebind;
        try
        {
            var mac=TopologyCloudDhcpWire.Mac(b.Mac);
            if(release)
            {
                if(previous!=null)await s.Transport.Release(s.Adapter,mac,client.DisplayHostname,previous,cancel.Token);
                Clear(b);client.Cli.HostDhcpLeases[port]=new(){Released=true};s.Last="DHCPRELEASE sent for "+client.DisplayHostname+" (no server acknowledgement is defined).";return null;
            }
            var reply=await s.Transport.Acquire(s.Adapter,mac,client.DisplayHostname,previous,rebind,cancel.Token);
            cancel.Token.ThrowIfCancellationRequested();
            if(!Valid(t,s)||!t.Devices.Contains(client)||!OnLan(t,client,port,s.Cloud)||client.Cli.Running.GetValueOrDefault(port)?.DhcpEnabled!=true||b.Mac!=client.MacAddressFor(port))return "DHCP completed after the client or Cloud changed; reply discarded.";
            if(previous!=null&&b.Lease!=previous)return "Lease changed or expired while renewal was in progress; reply discarded.";
            if(reply.Type!=5)throw new FormatException("DHCP exchange did not return an ACK.");
            if(t.Devices.Any(other=>other.Cli.Running.Any(n=>(other.Id!=client.Id||n.Key!=port)&&n.Value.AdminUp&&n.Value.Address==reply.Address&&TopologyPingSimulator.CanReachLayer2(t,client,port,other,n.Key))))
            {TopologyDhcpClientEvents.Conflict(t,client,port,reply.Address);Clear(b);s.Last="DHCP address conflict on "+port+"; address was not applied.";return s.Last;}
            var oldNic=client.Cli.Running[port];
            TopologyDhcpClientEvents.Transition(t,client,port,previous?.Address==oldNic.Address?oldNic.Address:"unassigned",oldNic.Mask,reply.Address,reply.Mask);
            var now=DateTime.UtcNow;b.Lease=reply;b.Renew=now.AddSeconds(reply.Renewal);b.Rebind=now.AddSeconds(reply.Rebinding);b.Expires=reply.Seconds==uint.MaxValue?DateTime.MaxValue:now.AddSeconds(reply.Seconds);
            var nic=client.Cli.Running[port];nic.Address=reply.Address;nic.Mask=reply.Mask;if(TopologyEndDevice.Supported(client)){client.Cli.DefaultGateway=reply.Gateway;client.Cli.HostDnsServer=reply.Dns;}
            client.Cli.HostDhcpLeases[port]=new(){ServerId="physical-dhcp:"+s.Cloud.Id,ServerAddress=reply.Server,Address=reply.Address,Gateway=reply.Gateway,Dns=reply.Dns,DomainName=reply.Domain,ObtainedUtc=now,ExpiresUtc=reply.Seconds==uint.MaxValue?null:b.Expires};
            s.Last=$"DHCPACK: {client.DisplayHostname}, MAC {b.Mac}, address {reply.Address}, server {reply.Server}.";
            ProtocolEventJournal.Record(t,client,"DHCP",s.Last+" (physical Ethernet via Npcap)");return null;
        }
        catch(Exception ex) when(ex is OperationCanceledException or TimeoutException or CloudDhcpNakException or InvalidOperationException or FormatException or System.IO.IOException or System.ComponentModel.Win32Exception or DllNotFoundException or EntryPointNotFoundException or BadImageFormatException or PlatformNotSupportedException or System.UnauthorizedAccessException)
        {
            if(ex is CloudDhcpNakException)Clear(b);
            s.Last=ex is DllNotFoundException?"Npcap is not installed or could not be loaded. Install Npcap separately and allow adapter access.":ex is OperationCanceledException?"Physical DHCP cancelled or timed out.":ex.Message;
            return s.Last;
        }
        finally{b.Pending=null;b.Busy=false;b.Retry=DateTime.UtcNow.AddSeconds(10);if(!s.Active&&!s.Bindings.Values.Any(x=>x.Busy))s.Stop.Dispose();}
    }
    internal static async Task<TopologyCloudResult> Flow(NetworkTopologyData t,TopologyDevice client,string destination,byte[]? dns,CancellationToken token)
    {
        if(!Configured(t)||!TopologyCloudHost.External(t,destination)||!TopologyDhcpServer.ClientSupported(client))return new(false,false,"");
        var staticBridge=await TopologyCloudBridge.StaticFlow(t,client,destination,dns,token);
        if(staticBridge.Handled)return staticBridge;
        Reconcile(t);
        var candidates=TopologyDhcpServer.ClientPorts(client).SelectMany(p=>t.Devices.Where(c=>OnLan(t,client,p,c)).Select(c=>(Port:p,Cloud:c))).ToArray();
        TopologyCloudResult Fail(string message)=>new(true,false,message,Origin:"physical Ethernet");
        if(candidates.Length==0)
        {
            if(States.TryGetValue(t,out var prior)&&prior.Sessions.Values.Any(s=>s.Bindings.Values.Any(b=>b.Client==client)))return Fail("Physical client link or Cloud is unavailable. Restore the connection and renew the lease.");
            return new(false,false,"");
        }
        if(candidates.Length!=1)return Fail("Connect exactly one physical Cloud client LAN for this operation.");
        var selected=candidates[0];
        if(!States.TryGetValue(t,out var r)||!r.Sessions.TryGetValue(selected.Cloud.Id,out var session)||!Valid(t,session))return Fail("Physical Cloud is disconnected. Connect it and renew the PC lease.");
        if(!session.Bindings.TryGetValue(client.Id+"/"+selected.Port,out var b)||b.Lease==null||DateTime.UtcNow>=b.Expires)return Fail("No active physical DHCP lease. Run ipconfig /renew first.");
        var lease=b.Lease;var nic=client.Cli.Running.GetValueOrDefault(b.Port);
        if(nic?.DhcpEnabled!=true||nic.Address!=lease.Address||nic.Mask!=lease.Mask||(TopologyEndDevice.Supported(client)&&TopologyDhcpServer.Gateway(client)!=lease.Gateway)||client.MacAddressFor(b.Port)!=b.Mac)return Fail("Client addressing changed; renew its physical DHCP lease.");
        if(b.Busy)return Fail("Another physical DHCP or network operation is running for this PC.");
        ushort flowPort=(ushort)System.Security.Cryptography.RandomNumberGenerator.GetInt32(49152,65536);
        uint own=CloudEthernetWire.Ip(lease.Address),remote=CloudEthernetWire.Ip(destination);string protocol=dns==null?"icmp":"udp";
        var wireLease=lease;
        if(!TopologyEndDevice.Supported(client))
        {
            var route=TopologyStaticRouting.Best(client,t,remote);
            if(route==null)return Fail("No active route for this destination.");
            if(route.Port!=b.Port)return new(false,false,"");
            if(route.NextHop!=0)wireLease=lease with{Gateway=TopologyStaticRouting.Format(route.NextHop)};
        }
        var request=new TopologyAccessLists.Packet(own,remote,protocol,dns==null?0:flowPort,dns==null?0:53,"echo");
        if(!TopologyAccessLists.Permit(client,b.Port,false,request))return Fail("PC outbound ACL blocked the physical operation.");
        b.Busy=true;using var cancel=CancellationTokenSource.CreateLinkedTokenSource(token,session.Stop.Token);cancel.CancelAfter(TimeSpan.FromMilliseconds(Math.Max(1,Math.Min(5000,(b.Expires-DateTime.UtcNow).TotalMilliseconds))));b.Pending=cancel;
        try
        {
            var result=await session.Traffic.Exchange(session.Adapter,TopologyCloudDhcpWire.Mac(b.Mac),wireLease,destination,dns,flowPort,cancel.Token);
            cancel.Token.ThrowIfCancellationRequested();
            if(!Valid(t,session)||b.Lease!=lease||DateTime.UtcNow>=b.Expires||!t.Devices.Contains(client)||!OnLan(t,client,b.Port,session.Cloud)||client.Cli.Running.GetValueOrDefault(b.Port)?.Address!=lease.Address||client.Cli.Running[b.Port].Mask!=lease.Mask||(TopologyEndDevice.Supported(client)&&TopologyDhcpServer.Gateway(client)!=lease.Gateway)||client.Cli.Running[b.Port].DhcpEnabled!=true||client.MacAddressFor(b.Port)!=b.Mac)return Fail("Physical reply discarded because the lease, client or Cloud changed.");
            if(!TopologyAccessLists.Permit(client,b.Port,false,request))return Fail("PC outbound policy changed while the operation was pending.");
            if(result.NeighborMac.Length>0)TopologyHostDiagnostics.ObservePhysicalArp(t,client,b.Port,result.NeighborAddress,result.NeighborMac);
            var response=new TopologyAccessLists.Packet(remote,own,protocol,dns==null?0:53,dns==null?0:flowPort,"echo-reply");
            if(result.Success&&!TopologyAccessLists.Permit(client,b.Port,true,response))return Fail("PC inbound ACL blocked the physical reply.");
            session.Last=result.Status;
            ProtocolEventJournal.Record(t,client,"PHYSICAL",protocol.ToUpperInvariant()+" "+lease.Address+" → "+destination+": "+result.Status+" (physical Ethernet operation summary)");
            return result with {Origin="physical Ethernet"};
        }
        catch(Exception ex) when(ex is OperationCanceledException or InvalidOperationException or FormatException or System.IO.IOException or System.ComponentModel.Win32Exception or DllNotFoundException or EntryPointNotFoundException or BadImageFormatException or PlatformNotSupportedException or UnauthorizedAccessException)
        {session.Last=ex is OperationCanceledException?"Physical operation cancelled or timed out.":ex.Message;return Fail(session.Last);}
        finally{b.Pending=null;b.Busy=false;if(!session.Active&&!session.Bindings.Values.Any(x=>x.Busy))session.Stop.Dispose();}
    }
    // Stage 1 TCP proxy authorization. The interactive terminal uses Windows TCP networking;
    // this is intentionally not a transparent Ethernet bridge.
    internal static bool TryAuthorizeLiveTcp(NetworkTopologyData t,TopologyDevice client,string destination,int destinationPort,
        out bool handled,out string error)
    {
        handled=false;error="";
        if(!TopologyCloudHost.External(t,destination)||!TopologyDhcpServer.ClientSupported(client))return false;
        Reconcile(t);
        var candidates=TopologyDhcpServer.ClientPorts(client).SelectMany(p=>t.Devices
            .Where(c=>OnLan(t,client,p,c)).Select(c=>(Port:p,Cloud:c))).ToArray();
        if(candidates.Length==0)return false;
        handled=true;
        if(destinationPort is not (22 or 23)){error="Physical Cloud TCP proxy permits SSH (TCP/22) and Telnet (TCP/23) only.";return false;}
        if(candidates.Length!=1){error="Connect exactly one physical DHCP Cloud to this PC's LAN.";return false;}
        var selected=candidates[0];
        if(TopologyCloudBridge.Mode(selected.Cloud)){error=destinationPort==22?"Open SSH from the PC terminal or Desktop client to use the Ethernet bridge TCP path.":"Open Telnet from the PC terminal or Desktop client to use the Ethernet bridge TCP path.";return false;}
        if(!States.TryGetValue(t,out var runtime)||!runtime.Sessions.TryGetValue(selected.Cloud.Id,out var session)||!Valid(t,session))
        {error="Physical Cloud is disconnected. Connect it before opening SSH or Telnet.";return false;}
        if(!session.Bindings.TryGetValue(client.Id+"/"+selected.Port,out var binding)||binding.Lease==null||DateTime.UtcNow>=binding.Expires)
        {error="This PC has no active physical DHCP lease. Run ipconfig /renew first.";return false;}
        var lease=binding.Lease;var nic=client.Cli.Running.GetValueOrDefault(selected.Port);
        if(nic?.DhcpEnabled!=true||nic.Address!=lease.Address||nic.Mask!=lease.Mask||client.MacAddressFor(selected.Port)!=binding.Mac||
            TopologyDhcpServer.Gateway(client)!=lease.Gateway)
        {error="The PC's physical DHCP address or identity changed. Renew its lease before connecting.";return false;}
        if(!TopologyDhcpServer.Unicast(lease.Address,out uint local)||!TopologyDhcpServer.Unicast(destination,out uint remote)||
            !TopologyStaticRouting.ParseMask(lease.Mask,out uint mask)||mask==0)
        {error="The physical DHCP lease or destination is invalid.";return false;}
        bool sameSubnet=(local&mask)==(remote&mask);
        if(!sameSubnet&&(!TopologyDhcpServer.Unicast(lease.Gateway,out uint gateway)||(gateway&mask)!=(local&mask)||gateway==local))
        {error="The physical DHCP lease has no valid on-link gateway for this destination.";return false;}
        ushort sourcePort=(ushort)System.Security.Cryptography.RandomNumberGenerator.GetInt32(49152,65536);
        var request=new TopologyAccessLists.Packet(local,remote,"tcp",sourcePort,destinationPort,"syn");
        if(!TopologyAccessLists.Permit(client,selected.Port,false,request))
        {error="PC outbound ACL blocked the physical SSH/Telnet connection.";return false;}
        var response=new TopologyAccessLists.Packet(remote,local,"tcp",destinationPort,sourcePort,"syn-ack");
        if(!TopologyAccessLists.Permit(client,selected.Port,true,response))
        {error="PC inbound ACL blocked the physical SSH/Telnet return traffic.";return false;}
        return true;
    }
    internal static void Tick(NetworkTopologyData t,DateTime now)
    {
        Reconcile(t);
        // Saved external leases are never usable without their original live session.
        foreach(var client in t.Devices.Where(TopologyDhcpServer.ClientSupported))foreach(var port in TopologyDhcpServer.ClientPorts(client))
            if(client.Cli.HostDhcpLeases.GetValueOrDefault(port) is { } lease&&lease.ServerId.StartsWith("physical-dhcp:",StringComparison.Ordinal)&&
                (!States.TryGetValue(t,out var runtime)||!runtime.Sessions.Values.Any(s=>Valid(t,s)&&s.Bindings.Values.Any(b=>b.Client==client&&b.Port==port&&b.Lease?.Address==lease.Address))))
            {if(client.Cli.Running.GetValueOrDefault(port) is {} nic&&nic.DhcpEnabled){nic.Address="unassigned";nic.Mask="";if(TopologyEndDevice.Supported(client)){client.Cli.DefaultGateway="";client.Cli.HostDnsServer="";}}client.Cli.HostDhcpLeases.Remove(port);}
        if(!States.TryGetValue(t,out var r))return;
        foreach(var s in r.Sessions.Values.Where(s=>s.Active))foreach(var b in s.Bindings.Values.ToArray())
        {
            if(b.Lease==null)continue;
            if(now>=b.Expires){Clear(b,true);s.Last="Physical DHCP lease expired; client address cleared.";continue;}
            if(!b.Busy&&now>=b.Renew&&now>=b.Retry&&b.Expires!=DateTime.MaxValue)_=Request(t,b.Client,b.Port,false,CancellationToken.None);
        }
        foreach(var client in t.Devices.Where(d=>d.Kind is "Router" or "Switch" or "Layer3Switch"))
            foreach(var port in TopologyDhcpServer.ClientPorts(client).ToArray())
            {
                if(client.Cli.Running.GetValueOrDefault(port)?.DhcpEnabled!=true||client.Cli.HostDhcpLeases.GetValueOrDefault(port)?.Released==true)continue;
                var sessions=r.Sessions.Values.Where(s=>Valid(t,s)&&OnLan(t,client,port,s.Cloud)).ToArray();if(sessions.Length!=1)continue;
                var session=sessions[0];session.Bindings.TryGetValue(client.Id+"/"+port,out var binding);
                if(binding==null||(binding.Lease==null&&!binding.Busy&&binding.Retry<=now))_=Request(t,client,port,false,CancellationToken.None);
            }

    }
}

