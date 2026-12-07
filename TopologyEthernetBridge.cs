using System;
using System.IO;
using System.Collections.Generic;
using System.Collections.Concurrent;
using System.Linq;
using System.Runtime.CompilerServices;
using System.Threading;
using System.Threading.Tasks;

namespace CertExamStudio_V2._0;

// The forwarding plane handles Ethernet bytes, independent of their EtherType.
// Endpoints may consume frames; a bridge never invents a protocol response.
internal static class TopologyEthernetFrames
{
    internal sealed record Delivery(TopologyDevice Device,string Port,byte[] Frame);
    internal static bool Valid(byte[] f)=>f.Length is >=14 and <=65535 && (f[6]&1)==0 && f.AsSpan(6,6).IndexOfAnyExcept((byte)0)>=0 &&
        (Type(f)!=0x8100 && Type(f)!=0x88a8 || f.Length>=18 && (CloudEthernetWire.R16(f,14)&4095) is >0 and <4095);
    private static ulong ReadMac(ReadOnlySpan<byte> bytes)
    {
        ulong value = 0;
        foreach (byte octet in bytes) value = (value << 8) | octet;
        return value;
    }
    private static int Type(byte[] f)=>CloudEthernetWire.R16(f,12);
    internal static int Tag(byte[] f)=>Type(f) is 0x8100 or 0x88a8 ? CloudEthernetWire.R16(f,14)&4095 : 0;
    internal static byte[] Untag(byte[] f)
    {if(Tag(f)==0)return (byte[])f.Clone();var b=new byte[f.Length-4];f.AsSpan(0,12).CopyTo(b);f.AsSpan(16).CopyTo(b.AsSpan(12));return b;}
    private static byte[] Egress(byte[] f,int vlan,bool tagged)
    {
        // Preserve an existing tag, including priority bits and TPID, on a trunk.
        if(tagged&&Tag(f)==vlan)return (byte[])f.Clone();
        var b=Untag(f);if(!tagged)return b;
        var result=new byte[b.Length+4];b.AsSpan(0,12).CopyTo(result);CloudEthernetWire.W16(result,12,0x8100);CloudEthernetWire.W16(result,14,vlan);b.AsSpan(12).CopyTo(result.AsSpan(16));return result;
    }
    internal static void Transmit(NetworkTopologyData t,TopologyDevice source,string port,byte[] frame,Action<Delivery> receive,bool observe=true,string label="")
    {
        if(!Valid(frame)||!t.Devices.Contains(source))return;
        var channels=TopologyEtherChannel.Compute(t);
        var tree=TopologySpanningTree.Compute(t,channels);
        var queue=new Queue<(TopologyDevice From,string FromPort,TopologyDevice Device,string Port,byte[] Frame,int Vlan)>();
        var seen=new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        void Wire(TopologyDevice from,string fromPort,byte[] bytes,int vlan=0)
        {
            if(!TopologyLinkRuntime.AdministrativeUp(from,fromPort)||!tree.Forwards(from,fromPort,vlan))return;
            foreach(var link in t.Links.Where(channels.Carries))
            {
                string id,p;
                if(link.FromId==from.Id&&link.FromInterface.Equals(fromPort,StringComparison.OrdinalIgnoreCase)){id=link.ToId;p=link.ToInterface;}
                else if(link.ToId==from.Id&&link.ToInterface.Equals(fromPort,StringComparison.OrdinalIgnoreCase)){id=link.FromId;p=link.FromInterface;}
                else continue;
                var peer=t.Devices.FirstOrDefault(d=>d.Id==id);
                if(peer!=null&&TopologyLinkRuntime.AdministrativeUp(peer,p))queue.Enqueue((from,fromPort,peer,p,(byte[])bytes.Clone(),vlan));
            }
        }
        if(TopologyVlans.Subinterface(port))
        {
            var cfg=source.Cli.Running.GetValueOrDefault(port);if(cfg?.Dot1qVlan==null||!TopologyLinkRuntime.AdministrativeUp(source,port))return;
            Wire(source,TopologyVlans.Parent(port),Egress(frame,cfg.Dot1qVlan.Value,!cfg.Dot1qNative));
        }
        else if(TopologyVlans.Switch(source)&&port.StartsWith("Vlan",StringComparison.OrdinalIgnoreCase)&&int.TryParse(port[4..],out int svi)&&TopologyVlans.SviUp(t,source,port))
        {
            foreach(var output in source.Interfaces.Where(p=>!p.StartsWith("Vlan",StringComparison.OrdinalIgnoreCase)&&TopologyVlans.Member(source,p,svi)))
            {var cfg=source.Cli.Running.GetValueOrDefault(output);Wire(source,output,Egress(frame,svi,cfg?.Trunk==true&&cfg.TrunkNativeVlan!=svi));}
        }
        else Wire(source,port,frame);
        // One delivery per ingress/VLAN bounds flooding even with cabled loops.
        int budget=4096;
        while(queue.Count>0&&budget-->0)
        {
            var item=queue.Dequeue();var d=item.Device;int tag=Tag(item.Frame);
            bool repeat=!seen.Add(d.Id+"|"+item.Port+"|"+tag);
            if(observe&&(TopologyVlans.Switch(item.From)||TopologyVlans.Switch(d)))
                ObserveLink(t,item.From,item.FromPort,d,item.Port,item.Frame,item.Vlan,repeat,label);
            if(repeat)continue;
            if(TopologyVlans.Switch(d))
            {
                var cfg=d.Cli.Running.GetValueOrDefault(item.Port);
                int vlan=cfg?.Trunk==true?(tag==0?cfg.TrunkNativeVlan:tag):(tag==0?cfg?.AccessVlan??1:-1);
                if(vlan<1||!TopologyVlans.Member(d,item.Port,vlan)||!tree.Forwards(d,item.Port,vlan))continue;
                var policy = d.Cli.RoutingFeatures.SwitchAcl;
                if (policy.SecurePorts.Count != 0 || policy.MacPorts.Count != 0 || policy.Vlans.Count != 0)
                {
                    int etherType = CloudEthernetWire.R16(item.Frame, tag == 0 ? 12 : 16);
                    ulong sourceMac = ReadMac(item.Frame.AsSpan(6, 6));
                    ulong destinationMac = ReadMac(item.Frame.AsSpan(0, 6));
                    if (!TopologySwitchSecurity.SourceAllowed(t, d, item.Port, sourceMac, vlan, observe)) continue;
                    if (etherType is not (0x0800 or 0x86dd) &&
                        !TopologySwitchAcl.IngressAllowed(d, item.Port, vlan, sourceMac, destinationMac, etherType,
                            null, null, observe, out string acl))
                    {
                        if (observe) SimulatedSpanJournal.Observe(t, item.From, item.FromPort, d, item.Port,
                            etherType == 0x0806 ? "ARP" : "Ethernet", "", "", $"Switch ACL {acl} dropped at {d.DisplayHostname}/{item.Port}");
                        continue;
                    }
                }
                if (observe) TopologyVlans.LearnMac(d, item.Port, vlan, ReadMac(item.Frame.AsSpan(6, 6)));
                // This frame plane floods eligible ports independently of the diagnostic table.
                receive(new(d,item.Port,(byte[])item.Frame.Clone()));
                foreach(var output in d.Interfaces.Where(p=>p!=item.Port&&!p.StartsWith("Vlan",StringComparison.OrdinalIgnoreCase)&&!TopologyVlans.Subinterface(p)))
                {
                    if(!TopologyVlans.Member(d,output,vlan) || policy.SecurePorts.GetValueOrDefault(output)?.Disabled == true)continue;
                    var target=d.Cli.Running.GetValueOrDefault(output);
                    Wire(d,output,Egress(item.Frame,vlan,target?.Trunk==true&&target.TrunkNativeVlan!=vlan),vlan);
                }
                if(TopologyVlans.SviUp(t,d,"Vlan"+vlan))receive(new(d,"Vlan"+vlan,Untag(item.Frame)));
            }
            else if(d.Kind=="Cloud")receive(new(d,item.Port,(byte[])item.Frame.Clone()));
            else
            {
                if(tag==0)receive(new(d,item.Port,(byte[])item.Frame.Clone()));
                foreach(var sub in d.Cli.Running.Where(p=>TopologyVlans.Subinterface(p.Key)&&TopologyVlans.Parent(p.Key)==item.Port&&p.Value.AdminUp&&p.Value.Dot1qVlan.HasValue&&
                    (p.Value.Dot1qNative?tag==0:p.Value.Dot1qVlan==tag)))receive(new(d,sub.Key,Untag(item.Frame)));
            }
        }
    }
    private static void ObserveLink(NetworkTopologyData topology,TopologyDevice source,string sourcePort,
        TopologyDevice destination,string destinationPort,byte[] frame,int vlan,bool repeat,string label)
    {
        int tag=Tag(frame), header=tag==0?14:18;
        int type=CloudEthernetWire.R16(frame,header-2);
        string protocol=type switch { 0x0806=>"ARP",0x0800=>"IPv4",0x86dd=>"IPv6",_=>"Ethernet" };
        string sourceIp="",destinationIp="";
        if(type==0x0800&&frame.Length>=header+20&&(frame[header]>>4)==4)
        {
            sourceIp=TopologyStaticRouting.Format(CloudEthernetWire.R32(frame,header+12));
            destinationIp=TopologyStaticRouting.Format(CloudEthernetWire.R32(frame,header+16));
            int udp=header+(frame[header]&15)*4;
            if(frame[header+9]==17&&udp>=header+20&&frame.Length>=udp+8)
            {
                int from=CloudEthernetWire.R16(frame,udp),to=CloudEthernetWire.R16(frame,udp+2);
                protocol=from is 67 or 68 && to is 67 or 68?"DHCP":"UDP";
                if(protocol=="DHCP"&&frame.Length>=udp+16)
                    label=$"{label} xid=0x{CloudEthernetWire.R32(frame,udp+12):X8}".Trim();
            }
        }
        if(vlan==0)
        {
            var port=TopologyVlans.Switch(source)?source.Cli.Running.GetValueOrDefault(sourcePort):
                destination.Cli.Running.GetValueOrDefault(destinationPort);
            vlan=tag!=0?tag:port?.Trunk==true?port.TrunkNativeVlan:port?.AccessVlan??1;
        }
        string mac=Convert.ToHexString(frame.AsSpan(6,6))+" → "+Convert.ToHexString(frame.AsSpan(0,6));
        string detail=$"{label} {mac}; VLAN {vlan}, {(tag==0?"untagged":$"tagged {tag}")}; type/length 0x{type:X4}; {frame.Length} bytes".Trim();
        if(repeat)detail+="; repeat ingress suppressed by simulator";
        SimulatedSpanJournal.Observe(topology,source,sourcePort,destination,destinationPort,protocol,sourceIp,destinationIp,detail);
    }

}

// Npcap and topology mutation are owned by the simulation dispatcher. Worker
// operations use bounded queues; they never call Npcap or touch WPF directly.
internal static partial class TopologyCloudBridge
{
    private sealed class Runtime {internal readonly Dictionary<string,Session> Sessions=new();}
    private static readonly ConditionalWeakTable<NetworkTopologyData,Runtime> States=new();
    private sealed class Session
    {
        internal readonly RoutedState Routing=new();
        internal readonly ConcurrentQueue<Action> ManagementWork=new();
        internal readonly Dictionary<string,InboundTerminal> Terminals=new();
        internal NetworkTopologyData Topology=null!;
        internal TopologyDevice Cloud=null!;
        internal string Adapter="",Port="",Cable="",Last="Connected";
        internal bool Paused;
        internal ICloudDhcpCapture? Capture;
        internal volatile bool Active=true;
        internal long Received,Sent,Dropped;
        internal readonly ConcurrentQueue<(ClientCapture Client,byte[] Frame)> Outbound=new();
        internal readonly ConcurrentDictionary<ClientCapture,byte> Clients=new();
        internal readonly ConcurrentDictionary<string,byte> TcpPorts=new();
        internal readonly Queue<(string Key,DateTime Time)> EchoOrder=new();
        internal readonly Dictionary<string,int> Echoes=new();
        internal HashSet<(uint, uint)> IcmpDedupPairs { get; init; } = new();
        internal HashSet<(uint, uint)> IcmpTracePairs { get; init; } = new();
        internal readonly Queue<(string Fingerprint, long Timestamp)> RecentEchoRequests = new();
        internal readonly HashSet<string> RecentEchoFingerprints = new();
    }
    private sealed class ClientCapture:ICloudDhcpCapture
    {
        internal readonly byte[] Mac;
        private readonly Session _session;
        private readonly ConcurrentQueue<byte[]> _frames=new();
        private int _closed;
        internal bool Closed=>Volatile.Read(ref _closed)!=0;
        internal volatile string? Error;
        internal bool Tcp,Routed;
        internal Func<bool>? Guard;
        internal Func<byte[],bool,bool>? Permit;
        internal Action? Released;
        internal void Fail(string reason){Error=reason;Dispose();}
        internal ClientCapture(Session s,byte[] mac){_session=s;Mac=(byte[])mac.Clone();s.Clients.TryAdd(this,0);}
        internal void Deliver(byte[] f){if(_frames.Count<256)_frames.Enqueue((byte[])f.Clone());}
        public byte[]? Next(){if(_closed!=0||!_session.Active)throw new InvalidOperationException(Error??"Ethernet bridge disconnected.");return _frames.TryDequeue(out var f)?f:null;}
        public void Send(byte[] f)
        {
            if(_closed!=0||!_session.Active)throw new InvalidOperationException(Error??"Ethernet bridge disconnected.");
            if(!TopologyEthernetFrames.Valid(f)||!f.AsSpan(6,6).SequenceEqual(Mac))throw new InvalidOperationException("Invalid bridge source frame.");
            if(_session.Outbound.Count>=1024)throw new InvalidOperationException("Ethernet bridge transmit queue is full.");
            _session.Outbound.Enqueue((this,(byte[])f.Clone()));
        }
        public void Dispose(){if(Interlocked.Exchange(ref _closed,1)==0){_session.Clients.TryRemove(this,out _);Released?.Invoke();}}
    }
    private sealed class Dhcp(Session s):ICloudDhcpTransport
    {
        public Task<CloudDhcpReply> Acquire(string adapter,byte[] mac,string hostname,CloudDhcpReply? lease,bool rebind,CancellationToken token)=>
            new TopologyCloudNpcap(_=>new ClientCapture(s,mac)).Acquire(adapter,mac,hostname,lease,rebind,token);
        public Task Release(string adapter,byte[] mac,string hostname,CloudDhcpReply lease,CancellationToken token)=>
            new TopologyCloudNpcap(_=>new ClientCapture(s,mac)).Release(adapter,mac,hostname,lease,token);
    }
    private sealed class Traffic(Session s):ICloudEthernetTransport
    {
        public Task<TopologyCloudResult> Exchange(string adapter,byte[] mac,CloudDhcpReply lease,string destination,byte[]? dns,ushort sourcePort,CancellationToken token)=>
            new TopologyCloudEthernet(_=>new ClientCapture(s,mac)).Exchange(adapter,mac,lease,destination,dns,sourcePort,token);
    }
    internal static bool OnLan(NetworkTopologyData t,TopologyDevice client,string port,TopologyDevice cloud)
    {
        var frame=new byte[14];Array.Fill(frame,(byte)255,0,6);TopologyCloudDhcpWire.Mac(client.MacAddressFor(port)).CopyTo(frame,6);CloudEthernetWire.W16(frame,12,0x88b5);
        bool found=false;TopologyEthernetFrames.Transmit(t,client,port,frame,d=>{if(d.Device==cloud&&d.Port==cloud.Cli.Cloud.HostPort)found=true;},observe:false);return found;
    }
    internal static bool Mode(TopologyDevice d)=>d.Kind=="Cloud"&&d.Cli.Cloud.Mode=="EthernetBridge";
    internal static string? Connect(NetworkTopologyData t,TopologyDevice cloud,Func<string,ICloudDhcpCapture>? open=null)
    {
        var state=States.GetOrCreateValue(t);
        // Repeated Connect must preserve a valid capture, including one waiting for peer boot.
        if(state.Sessions.TryGetValue(cloud.Id,out var existing)&&Valid(t,existing))return null;
        if(!Mode(cloud)||!t.Devices.Contains(cloud)||!cloud.Cli.Cloud.Enabled||!TopologyLinkRuntime.IsOperational(t,cloud,cloud.Cli.Cloud.HostPort))return "Enable and cable the selected bridge interface first.";
        if(state.Sessions.Values.Any(s=>s.Active&&s.Cloud!=cloud&&s.Adapter==cloud.Cli.Cloud.PhysicalAdapter))return "This adapter is already bridged in this topology.";
        TopologyCloudHost.Disconnect(t,cloud);
        try
        {
            var capture=(open??TopologyCloudNpcap.OpenBridge)(cloud.Cli.Cloud.PhysicalAdapter);
            var s=new Session{Topology=t,Cloud=cloud,Adapter=cloud.Cli.Cloud.PhysicalAdapter,Port=cloud.Cli.Cloud.HostPort,Cable=Cable(t,cloud,cloud.Cli.Cloud.HostPort),Capture=capture,
                IcmpDedupPairs=ReadIcmpPairs(cloud.Cli.Cloud.IcmpDedupPairs, "CERTEXAM_ICMP_DEDUP"),
                IcmpTracePairs=ReadIcmpPairs(cloud.Cli.Cloud.IcmpTracePairs, "CERTEXAM_ICMP_TRACE")};state.Sessions[cloud.Id]=s;
            var error=TopologyCloudPhysicalDhcp.Connect(t,cloud,new Dhcp(s),new Traffic(s));
            if(error!=null){Stop(s,error);return error;}
            return null;
        }
        catch(Exception ex) when(ex is InvalidOperationException or DllNotFoundException or EntryPointNotFoundException or BadImageFormatException or PlatformNotSupportedException or System.UnauthorizedAccessException)
        {return "Could not open Ethernet bridge: "+ex.Message;}
    }
    // Capture authorization follows the configured cable, not the peer's temporary boot/link state.
    private static string Cable(NetworkTopologyData t,TopologyDevice cloud,string port)=>string.Join(";",t.Links
        .Where(l=>l.FromId==cloud.Id&&l.FromInterface==port||l.ToId==cloud.Id&&l.ToInterface==port)
        .Select(l=>l.FromId==cloud.Id?(Id:l.ToId,Port:l.ToInterface):(Id:l.FromId,Port:l.FromInterface))
        .Where(p=>t.Devices.Any(d=>d.Id==p.Id&&d.Interfaces.Contains(p.Port)))
        .Select(p=>p.Id+"/"+p.Port).OrderBy(p=>p,StringComparer.Ordinal));
    private static bool Valid(NetworkTopologyData t,Session s)=>s.Active&&t.Devices.Contains(s.Cloud)&&Mode(s.Cloud)&&s.Cloud.Cli.Cloud.Enabled&&s.Adapter==s.Cloud.Cli.Cloud.PhysicalAdapter&&s.Port==s.Cloud.Cli.Cloud.HostPort&&TopologyLinkRuntime.AdministrativeUp(s.Cloud,s.Port)&&s.Cable.Length>0&&s.Cable==Cable(t,s.Cloud,s.Port);
    internal static bool ConnectionRetained(NetworkTopologyData t,TopologyDevice cloud)=>States.TryGetValue(t,out var r)&&r.Sessions.TryGetValue(cloud.Id,out var s)&&Valid(t,s);
    private static void Stop(Session s,string reason){InboundStop(s);TopologyIsisWire.Disconnect(s.Topology,s.Cloud);TopologyEigrpWire.Disconnect(s.Topology,s.Cloud);RoutedStop(s,reason);s.Active=false;s.Last=reason;s.Capture?.Dispose();s.Capture=null;while(s.Outbound.TryDequeue(out _)){}foreach(var c in s.Clients.Keys)c.Dispose();}
    internal static void Disconnect(NetworkTopologyData t,TopologyDevice cloud){TopologyOspfWire.Disconnect(t,cloud);if(States.TryGetValue(t,out var r)&&r.Sessions.TryGetValue(cloud.Id,out var s))Stop(s,"Disconnected");}
    internal static void DisconnectAll(NetworkTopologyData t){if(States.TryGetValue(t,out var r))foreach(var s in r.Sessions.Values){TopologyOspfWire.Disconnect(t,s.Cloud);Stop(s,"Lab closed");}}
    internal static string Diagnostics(NetworkTopologyData t,TopologyDevice cloud)=>States.TryGetValue(t,out var r)&&r.Sessions.TryGetValue(cloud.Id,out var s)?
        $"Ethernet bridge: {(s.Active?"connected":"disconnected")}\nAdapter: {s.Adapter}\nReceived: {s.Received}; sent: {s.Sent}; dropped: {s.Dropped}\nOutgoing TCP endpoints: {s.TcpPorts.Count}; inbound terminals: {s.Terminals.Count}\nRouted IPv4: {(RoutedEnabled(t,s)?"enabled":"disabled")}; forwarded {s.Routing.Forwarded}, rejected {s.Routing.Rejected}, queued {s.Routing.Pending.Count}, probes {s.Routing.Probes.Count}\n{s.Last}":"Ethernet bridge disconnected. Explicit Connect is required.";
    internal static IEnumerable<TopologyDevice> OspfClouds(NetworkTopologyData t)=>States.TryGetValue(t,out var r)?r.Sessions.Values.Where(s=>Valid(t,s)&&s.Cloud.Cli.Cloud.OspfHelloPreview).Select(s=>s.Cloud).ToArray():Array.Empty<TopologyDevice>();
    internal static IEnumerable<TopologyDevice> EigrpClouds(NetworkTopologyData t)=>States.TryGetValue(t,out var r)?r.Sessions.Values.Where(s=>Valid(t,s)&&!s.Paused&&TopologyLinkRuntime.IsOperational(t,s.Cloud,s.Port)&&s.Cloud.Cli.Cloud.EigrpHelloPreview).Select(s=>s.Cloud).ToArray():Array.Empty<TopologyDevice>();
    internal static IEnumerable<TopologyDevice> IsisClouds(NetworkTopologyData t)=>States.TryGetValue(t,out var r)?r.Sessions.Values.Where(s=>Valid(t,s)&&!s.Paused&&TopologyLinkRuntime.IsOperational(t,s.Cloud,s.Port)&&s.Cloud.Cli.Cloud.IsisHelloPreview).Select(s=>s.Cloud).ToArray():Array.Empty<TopologyDevice>();
    internal static bool SendIsis(NetworkTopologyData t,TopologyDevice cloud,TopologyDevice router,string port,byte[] frame)
    {
        if(!IsisClouds(t).Contains(cloud)||!States.TryGetValue(t,out var r)||!r.Sessions.TryGetValue(cloud.Id,out var s))return false;
        try{TopologyEthernetFrames.Transmit(t,router,port,frame,d=>Deliver(t,s,d));return true;}
        catch(Exception ex) when(ex is InvalidOperationException or IOException)
        {Stop(s,ex.Message);TopologyOspfWire.Disconnect(t,cloud);TopologyCloudPhysicalDhcp.Disconnect(t,cloud);return false;}
    }
    internal static bool SendEigrp(NetworkTopologyData t,TopologyDevice cloud,TopologyDevice router,string port,byte[] frame)
    {
        if(!EigrpClouds(t).Contains(cloud)||!States.TryGetValue(t,out var r)||!r.Sessions.TryGetValue(cloud.Id,out var s))return false;
        try {TopologyEthernetFrames.Transmit(t,router,port,frame,d=>Deliver(t,s,d));return true;}
        catch(Exception ex) when(ex is InvalidOperationException or IOException)
        {Stop(s,ex.Message);TopologyOspfWire.Disconnect(t,cloud);TopologyCloudPhysicalDhcp.Disconnect(t,cloud);return false;}
    }
    internal static bool SendOspf(NetworkTopologyData t,TopologyDevice cloud,TopologyDevice router,string port,byte[] frame)
    {
        if(!States.TryGetValue(t,out var r)||!r.Sessions.TryGetValue(cloud.Id,out var s)||!Valid(t,s)||!cloud.Cli.Cloud.OspfHelloPreview)return false;
        try { TopologyEthernetFrames.Transmit(t,router,port,frame,d=>Deliver(t,s,d));return true; }
        catch(Exception ex) when(ex is InvalidOperationException or IOException)
        {Stop(s,ex.Message);TopologyOspfWire.Disconnect(t,cloud);TopologyCloudPhysicalDhcp.Disconnect(t,cloud);return false;}
    }
    internal static void Poll(NetworkTopologyData t,bool controlPlane=true)
    {
        if(!States.TryGetValue(t,out var r))return;
        if(controlPlane){TopologyOspfWire.Poll(t);TopologyEigrpWire.Poll(t);TopologyIsisWire.Poll(t);}
        foreach(var s in r.Sessions.Values.ToArray())
        {
            if(!s.Active)continue;
            if(!Valid(t,s)){Stop(s,"Bridge settings or link changed");TopologyCloudPhysicalDhcp.Disconnect(t,s.Cloud);continue;}
            try
            {
                lock(s.Routing)
                {
                if(!TopologyLinkRuntime.IsOperational(t,s.Cloud,s.Port))
                {
                    if(!s.Paused)
                    {
                        s.Paused=true;s.Last="Connected; waiting for attached device link (boot, power or shutdown).";
                        TopologyOspfWire.Disconnect(t,s.Cloud);
                        TopologyIsisWire.Disconnect(t,s.Cloud);TopologyEigrpWire.Disconnect(t,s.Cloud);
                        RoutedStop(s,"Attached device link unavailable");
                        foreach(var client in s.Clients.Keys)client.Fail("Attached device link unavailable; retry after boot.");
                        s.Echoes.Clear();s.EchoOrder.Clear();
                        s.RecentEchoRequests.Clear();
                        s.RecentEchoFingerprints.Clear();
                    }
                    while(s.Outbound.TryDequeue(out _))s.Dropped++;
                    // Drain bounded batches while down; never replay physical packets into a rebooted router.
                    for(int i=0;i<128&&s.Capture!.Next()!=null;i++)s.Dropped++;
                    continue;
                }
                if(s.Paused)
                {
                    int discarded=0;
                    while(discarded<128&&s.Capture!.Next()!=null){discarded++;s.Dropped++;}
                    if(discarded==128)continue; // Finish discarding the interrupted capture backlog before resuming.
                    s.Paused=false;s.Last="Connected; attached device link restored.";
                }
                InboundPoll(t,s);
                RoutedPoll(t,s);
                foreach(var client in s.Clients.Keys)
                    if(client.Guard!=null&&!client.Guard())client.Fail("TCP connection closed because the PC, lease, route, link or ACL changed.");
                for(int i=0;i<128&&s.Outbound.TryDequeue(out var output);i++)
                {
                    if(output.Client.Error!=null||output.Client.Guard!=null&&!output.Client.Guard()){output.Client.Fail("TCP connection state changed.");s.Dropped++;continue;}
                    if(output.Client.Tcp&&output.Client.Closed&&!(output.Frame.Length>=54&&CloudEthernetWire.R16(output.Frame,12)==0x800&&(output.Frame[47]&BridgeTcpWire.Rst)!=0)){s.Dropped++;continue;}
                    if(output.Client.Permit!=null&&!output.Client.Permit(output.Frame,false)){output.Client.Fail("TCP outbound ACL or identity validation failed.");s.Dropped++;continue;}
                    var source=t.Devices.SelectMany(d=>d.Cli.Running.Keys.Select(p=>(Device:d,Port:p))).FirstOrDefault(x=>
                        (!TopologyVlans.Switch(x.Device)||x.Port.StartsWith("Vlan",StringComparison.OrdinalIgnoreCase))&&x.Device.Kind!="Cloud"&&TopologyCloudDhcpWire.Mac(x.Device.MacAddressFor(x.Port)).SequenceEqual(output.Client.Mac));
                    if(source.Device==null){s.Dropped++;continue;}
                    if(output.Client.Routed)RoutedEmit(t,s,source.Device,source.Port,output.Frame);
                    else TopologyEthernetFrames.Transmit(t,source.Device,source.Port,output.Frame,delivery=>Deliver(t,s,delivery));
                }
                while(s.EchoOrder.TryPeek(out var prior)&&DateTime.UtcNow-prior.Time>TimeSpan.FromSeconds(1))
                {s.EchoOrder.Dequeue();if(s.Echoes.TryGetValue(prior.Key,out int count)){if(count<=1)s.Echoes.Remove(prior.Key);else s.Echoes[prior.Key]=count-1;}}
                for(int i=0;i<128;i++)
                {
                    var frame=s.Capture!.Next();if(frame==null)break;
                    TraceIcmp(t, s, s.Cloud, s.Port, "capture-read", frame);
                    if(!TopologyEthernetFrames.Valid(frame)){s.Dropped++;continue;}
                    string key=Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(frame));
                    if(s.Echoes.TryGetValue(key,out int echoes)&&echoes>0){if(echoes==1)s.Echoes.Remove(key);else s.Echoes[key]=echoes-1;continue;}
                    if (IsDuplicateEchoRequest(s, frame, key))
                    {
                        s.Dropped++;
                        TraceIcmp(t, s, s.Cloud, s.Port, "duplicate-suppressed", frame);
                        continue;
                    }
                    s.Received++;
                    TopologyEthernetFrames.Transmit(t,s.Cloud,s.Port,frame,d=>Deliver(t,s,d));
                }
                }
            }
            catch(Exception ex) when(ex is InvalidOperationException or System.IO.IOException){Stop(s,ex.Message);TopologyCloudPhysicalDhcp.Disconnect(t,s.Cloud);}
        }
    }
    internal static async Task<TopologyCloudResult> StaticFlow(NetworkTopologyData t,TopologyDevice client,string destination,byte[]? dns,CancellationToken token)
    {
        var choices=TopologyDhcpServer.ClientPorts(client).Where(p=>client.Cli.Running.GetValueOrDefault(p) is {DhcpEnabled:false} cfg&&TopologyDhcpServer.Unicast(cfg.Address,out _))
            .SelectMany(p=>t.Devices.Where(c=>Mode(c)&&c.Cli.Cloud.Enabled&&OnLan(t,client,p,c)).Select(c=>(Port:p,Cloud:c))).ToArray();
        if(choices.Length==0)return new(false,false,"");
        TopologyCloudResult Fail(string text)=>new(true,false,text,Origin:"Ethernet bridge");
        if(choices.Length!=1)return Fail("Connect exactly one bridge LAN for this static client operation.");
        var choice=choices[0];
        if(!States.TryGetValue(t,out var r)||!r.Sessions.TryGetValue(choice.Cloud.Id,out var s)||!Valid(t,s))return Fail("Ethernet bridge disconnected. Open Cloud and click Connect bridge.");
        var nic=client.Cli.Running[choice.Port];string address=nic.Address,mask=nic.Mask;
        string gateway=TopologyDhcpServer.Gateway(client);
        if(!TopologyEndDevice.Supported(client))
        {
            var route=TopologyStaticRouting.Best(client,t,CloudEthernetWire.Ip(destination));
            if(route==null)return Fail("No active route to this destination.");
            if(route.Port!=choice.Port)return new(false,false,"");
            gateway=route.NextHop==0?"":TopologyStaticRouting.Format(route.NextHop);
        }
        ushort port=(ushort)System.Security.Cryptography.RandomNumberGenerator.GetInt32(49152,65536);
        uint own=CloudEthernetWire.Ip(address),remote=CloudEthernetWire.Ip(destination);string protocol=dns==null?"icmp":"udp";
        var request=new TopologyAccessLists.Packet(own,remote,protocol,dns==null?0:port,dns==null?0:53,"echo");
        if(!TopologyAccessLists.Permit(client,choice.Port,false,request))return Fail("Outbound ACL blocked the bridge operation.");
        var lease=new CloudDhcpReply(5,address,"",mask,gateway,client.Cli.HostDnsServer,"",uint.MaxValue,0,0);
        using var cancel=CancellationTokenSource.CreateLinkedTokenSource(token);cancel.CancelAfter(TimeSpan.FromSeconds(5));
        try
        {
            var result=await new Traffic(s).Exchange(s.Adapter,TopologyCloudDhcpWire.Mac(client.MacAddressFor(choice.Port)),lease,destination,dns,port,cancel.Token);
            if(!Valid(t,s)||!t.Devices.Contains(client)||client.Cli.Running.GetValueOrDefault(choice.Port)?.Address!=address||client.Cli.Running[choice.Port].Mask!=mask||!OnLan(t,client,choice.Port,s.Cloud))return Fail("Bridge or client changed; reply discarded.");
            var response=new TopologyAccessLists.Packet(remote,own,protocol,dns==null?0:53,dns==null?0:port,"echo-reply");
            if(!TopologyAccessLists.Permit(client,choice.Port,false,request)||result.Success&&!TopologyAccessLists.Permit(client,choice.Port,true,response))return Fail("ACL blocked the bridge reply.");
            if(result.NeighborMac.Length>0)TopologyHostDiagnostics.ObservePhysicalArp(t,client,choice.Port,result.NeighborAddress,result.NeighborMac);
            return result with{Origin="Ethernet bridge"};
        }
        catch(Exception ex) when(ex is OperationCanceledException or InvalidOperationException or FormatException){return Fail(ex is OperationCanceledException?"Bridge operation cancelled or timed out.":ex.Message);}
    }
    private static bool TcpRoutedPath(NetworkTopologyData t,TopologyDevice source,string port,TopologyDevice cloud,uint remote)
    {
        var seen=new HashSet<string>();var current=source;
        while(seen.Count<32&&seen.Add(current.Id))
        {
            if(!TopologyDevicePower.Ready(current)||!SupportedIpDevice(current))return false;
            var route=TopologyStaticRouting.Best(current,t,remote);
            if(route==null||current==source&&route.Port!=port||!TopologyLinkRuntime.IsOperational(t,current,route.Port))return false;
            if(OnLan(t,current,route.Port,cloud))return true;
            if(current!=source&&current.Kind is not ("Router" or "Layer3Switch"))return false;
            if(current.Kind=="Layer3Switch"&&!current.Cli.IpRouting)return false;
            uint hop=route.NextHop!=0?route.NextHop:remote;
            var peers=t.Devices.Where(d=>d!=current&&d.Cli.Running.Any(n=>TopologyLinkRuntime.IsOperational(t,d,n.Key)&&
                TopologyStaticRouting.ParseIp(n.Value.Address,out uint ip)&&ip==hop&&TopologyVlans.Path(t,current,route.Port,d,n.Key)!=null)).ToArray();
            if(peers.Length!=1)return false;current=peers[0];
        }
        return false;
    }
    internal static bool HandlesTcp(NetworkTopologyData t,TopologyDevice client,string address)
    {
        if(TopologyHostResolver.TryResolve(client,address,out var resolved,out _,t)&&!TopologyCloudHost.External(t,resolved))return false;
        return TopologyDhcpServer.ClientPorts(client).Any(p=>t.Devices.Any(c=>Mode(c)&&c.Cli.Cloud.Enabled&&OnLan(t,client,p,c)))||RoutedSession(t)!=null;
    }
    internal static async Task<TopologyBridgeTcpStream> OpenTcpAsync(NetworkTopologyData t,TopologyDevice client,string address,int destinationPort,CancellationToken token)
    {
        if(destinationPort is not (22 or 23))throw new IOException("This bridge terminal preview supports TCP ports 22 and 23 only.");
        if(!TopologyStaticRouting.ParseIp(address,out _))
        {
            if(TopologyHostResolver.TryResolve(client,address,out var known,out _,t))address=known;
            else
            {
                var answer=await TopologyCloudHost.LookupAsync(t,client,address,client.Cli.HostDnsServer,token);
                if(!answer.Success||answer.Values?.Length is not >0)throw new IOException("Could not resolve destination: "+answer.Status);
                address=answer.Values[0];
            }
        }
        uint remote=CloudEthernetWire.Ip(address);
        var choices=TopologyDhcpServer.ClientPorts(client).Where(p=>client.Cli.Running.GetValueOrDefault(p) is {} nic&&TopologyDhcpServer.Unicast(nic.Address,out _))
            .SelectMany(p=>t.Devices.Where(c=>Mode(c)&&c.Cli.Cloud.Enabled&&OnLan(t,client,p,c)).Select(c=>(Port:p,Cloud:c))).ToArray();
        if(!TopologyEndDevice.Supported(client))
        {var route=TopologyStaticRouting.Best(client,t,remote);choices=choices.Where(c=>route!=null&&route.Port==c.Port).ToArray();}
        bool routed=false;
        if(choices.Length==0&&RoutedSession(t) is {} boundary&&TopologyStaticRouting.Best(client,t,remote) is {} sourceRoute&&
            TcpRoutedPath(t,client,sourceRoute.Port,boundary.Cloud,remote))
        {choices=new[]{(Port:sourceRoute.Port,Cloud:boundary.Cloud)};routed=true;}
        if(choices.Length!=1)throw new IOException("No usable bridge path. Check the PC address/gateway, routed IPv4 option and routes to the destination.");
        var choice=choices[0];
        if(!States.TryGetValue(t,out var runtime)||!runtime.Sessions.TryGetValue(choice.Cloud.Id,out var session)||!Valid(t,session))throw new IOException("Ethernet bridge disconnected. Open Cloud and click Connect bridge.");
        var state=client.Cli;var nic=state.Running[choice.Port];bool dhcpEnabled=nic.DhcpEnabled;string ownAddress=nic.Address,mask=nic.Mask,macText=client.MacAddressFor(choice.Port);
        uint own=CloudEthernetWire.Ip(ownAddress);
        if(own==remote)throw new IOException("Destination is the PC's own address.");
        if(!TopologyStaticRouting.ParseMask(mask,out uint bits)||bits==0)throw new IOException("Configure a valid subnet mask first.");
        if((own&bits)==(remote&bits)&&bits!=uint.MaxValue&&bits!=0xfffffffe&&((remote&~bits)==0||(remote&~bits)==~bits))throw new IOException("A unicast destination address is required.");
        string gateway=TopologyDhcpServer.Gateway(client);
        if(!TopologyEndDevice.Supported(client))
        {var route=TopologyStaticRouting.Best(client,t,remote);if(route==null||route.Port!=choice.Port)throw new IOException("No route to destination.");gateway=route.NextHop==0?"":TopologyStaticRouting.Format(route.NextHop);}
        uint hop=(own&bits)==(remote&bits)?remote:CloudEthernetWire.Ip(gateway);
        if(hop==own||(hop&bits)!=(own&bits))throw new IOException("Gateway must be another host on the PC's subnet.");
        if(session.TcpPorts.Count>=64)throw new IOException("Bridge TCP connection limit is 64.");
        ushort sourcePort=0;string key="";
        for(int tries=0;tries<100;tries++){sourcePort=(ushort)System.Security.Cryptography.RandomNumberGenerator.GetInt32(49152,65536);key=own+"/"+sourcePort;if(session.TcpPorts.TryAdd(key,0))break;sourcePort=0;}
        if(sourcePort==0)throw new IOException("No free terminal source port.");
        var request=new TopologyAccessLists.Packet(own,remote,"tcp",sourcePort,destinationPort);
        var response=new TopologyAccessLists.Packet(remote,own,"tcp",destinationPort,sourcePort);
        bool Check()
        {
            if(!Valid(t,session)||!t.Devices.Contains(client)||!ReferenceEquals(client.Cli,state)||client.MacAddressFor(choice.Port)!=macText||
                (routed? !RoutedEnabled(t,session)||!TcpRoutedPath(t,client,choice.Port,session.Cloud,remote):!OnLan(t,client,choice.Port,session.Cloud)))return false;
            var current=client.Cli.Running.GetValueOrDefault(choice.Port);
            if(current==null||current.Address!=ownAddress||current.Mask!=mask||current.DhcpEnabled!=dhcpEnabled)return false;
            if(current.DhcpEnabled&&client.Cli.HostDhcpLeases.GetValueOrDefault(choice.Port)?.ExpiresUtc is {} expires&&DateTime.UtcNow>=expires)return false;
            if(TopologyEndDevice.Supported(client)){if(TopologyDhcpServer.Gateway(client)!=gateway)return false;}
            else{var route=TopologyStaticRouting.Best(client,t,remote);if(route==null||route.Port!=choice.Port||(route.NextHop==0?"":TopologyStaticRouting.Format(route.NextHop))!=gateway)return false;}
            return TopologyAccessLists.Permit(client,choice.Port,false,request)&&TopologyAccessLists.Permit(client,choice.Port,true,response);
        }
        var capture=new ClientCapture(session,TopologyCloudDhcpWire.Mac(macText)){Tcp=true,Routed=routed,Guard=Check,Released=()=>session.TcpPorts.TryRemove(key,out _)};
        capture.Permit=(frame,inbound)=>
        {
            if(CloudEthernetWire.R16(frame,12)==0x806)return true;
            uint from=inbound?remote:own,to=inbound?own:remote;
            var payload=CloudEthernetWire.Payload(frame,inbound?capture.Mac:frame.AsSpan(0,6).ToArray(),from,to,6,out _);
            var segment=payload==null?null:BridgeTcpWire.Decode(from,to,payload);
            return segment!=null&&segment.SourcePort==(inbound?destinationPort:sourcePort)&&segment.DestinationPort==(inbound?sourcePort:destinationPort)&&TopologyAccessLists.Permit(client,choice.Port,inbound,inbound?response:request);
        };
        try
        {
            if(!Check())throw new IOException("PC configuration, lease or ACL does not permit this TCP connection.");
            var stream=await TopologyBridgeTcpStream.ConnectAsync(capture,capture.Mac,own,remote,hop,sourcePort,(ushort)destinationPort,token);
            token.ThrowIfCancellationRequested();
            if(!Check()){stream.Dispose();throw new IOException("PC or bridge changed while connecting.");}
            return stream;
        }
        catch{capture.Dispose();throw;}
    }
    internal static bool TryReadIcmpPairs(string? text, out HashSet<(uint, uint)> pairs)
    {
        pairs = new();
        foreach (string line in (text ?? "").Split(new[] { '\r', '\n', ';' },
                     StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries))
        {
            var pair = line.Split(',', StringSplitOptions.TrimEntries);
            if (pair.Length != 2 || !TopologyDhcpServer.Unicast(pair[0], out uint source) ||
                !TopologyDhcpServer.Unicast(pair[1], out uint destination) || source == destination)
                return false;
            pairs.Add((source, destination));
        }
        return true;
    }

    private static HashSet<(uint, uint)> ReadIcmpPairs(string? configured, string variable) =>
        TryReadIcmpPairs(configured ?? Environment.GetEnvironmentVariable(variable), out var pairs) ? pairs : new();

    private static bool TryIcmpEcho(byte[] frame, out int icmp, out uint from, out uint to)
    {
        icmp = 0;
        from = to = 0;
        if (frame.Length < 42) return false;
        int ip = CloudEthernetWire.R16(frame, 12) is 0x8100 or 0x88a8 ? 18 : 14;
        if (frame.Length < ip + 28 || CloudEthernetWire.R16(frame, ip - 2) != 0x0800 ||
            (frame[ip] >> 4) != 4 || frame[ip + 9] != 1 ||
            (CloudEthernetWire.R16(frame, ip + 6) & 0x3fff) != 0) return false;

        int headerLength = (frame[ip] & 15) * 4;
        int length = CloudEthernetWire.R16(frame, ip + 2);
        if (headerLength < 20 || length < headerLength + 8 || length > frame.Length - ip) return false;
        icmp = ip + headerLength;
        if (frame[icmp] is not (0 or 8) || frame[icmp + 1] != 0) return false;
        from = CloudEthernetWire.R32(frame, ip + 12);
        to = CloudEthernetWire.R32(frame, ip + 16);
        return true;
    }

    private static bool IsDuplicateEchoRequest(Session s, byte[] frame, string fingerprint)
    {
        if (s.IcmpDedupPairs.Count == 0 || (frame[0] & 1) != 0 ||
            !TryIcmpEcho(frame, out int icmp, out uint from, out uint to) ||
            frame[icmp] != 8 || !s.IcmpDedupPairs.Contains((from, to))) return false;

        // Measure from the first copy. Suppressed copies cannot extend the window.
        long now = System.Diagnostics.Stopwatch.GetTimestamp();
        while (s.RecentEchoRequests.TryPeek(out var oldest) &&
            System.Diagnostics.Stopwatch.GetElapsedTime(oldest.Timestamp, now).TotalMilliseconds >= 25)
            s.RecentEchoFingerprints.Remove(s.RecentEchoRequests.Dequeue().Fingerprint);

        if (!s.RecentEchoFingerprints.Add(fingerprint)) return true;
        if (s.RecentEchoRequests.Count == 128)
            s.RecentEchoFingerprints.Remove(s.RecentEchoRequests.Dequeue().Fingerprint);
        s.RecentEchoRequests.Enqueue((fingerprint, now));
        return false;
    }

    private static void TraceIcmp(NetworkTopologyData t, Session s, TopologyDevice device, string port,
        string stage, byte[] frame)
    {
        if (s.IcmpTracePairs.Count == 0 || !TryIcmpEcho(frame, out int icmp, out uint from, out uint to) ||
            !(s.IcmpTracePairs.Contains((from, to)) || s.IcmpTracePairs.Contains((to, from)))) return;

        string kind = frame[icmp] == 8 ? "request" : "reply";
        string fingerprint = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(frame));
        ProtocolEventJournal.Record(t, device, "PHYSICAL",
            $"ICMP trace {stage} cloud={s.Cloud.Name} port={port} {kind} " +
            $"{TopologyStaticRouting.Format(from)} -> {TopologyStaticRouting.Format(to)} " +
            $"id=0x{CloudEthernetWire.R16(frame, icmp + 4):x4} seq={CloudEthernetWire.R16(frame, icmp + 6)} " +
            $"frame-sha256={fingerprint}");
    }

    private static void Deliver(NetworkTopologyData t,Session s,TopologyEthernetFrames.Delivery delivery)
    {
        if(delivery.Device==s.Cloud&&delivery.Port==s.Port)
        {
            var frame=delivery.Frame;s.Capture!.Send(frame);s.Sent++;
            TraceIcmp(t, s, s.Cloud, s.Port, "physical-send", frame);
            string key=Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(frame));
            s.Echoes[key]=s.Echoes.GetValueOrDefault(key)+1;s.EchoOrder.Enqueue((key,DateTime.UtcNow));
            while(s.EchoOrder.Count>1024){var old=s.EchoOrder.Dequeue().Key;if(s.Echoes.TryGetValue(old,out int count)){if(count<=1)s.Echoes.Remove(old);else s.Echoes[old]=count-1;}}
            return;
        }
        if(delivery.Device.Kind=="Cloud")
        {
            if(States.TryGetValue(t,out var state)&&state.Sessions.TryGetValue(delivery.Device.Id,out var other)&&Valid(t,other)&&delivery.Port==other.Port)Deliver(t,other,delivery);
            return;
        }
        if(TopologyVlans.Switch(delivery.Device)&&!delivery.Port.StartsWith("Vlan",StringComparison.OrdinalIgnoreCase))return;
        TopologyOspfWire.Receive(t,s.Cloud,delivery);
        TopologyEigrpWire.Receive(t,s.Cloud,delivery);
        TopologyIsisWire.Receive(t,s.Cloud,delivery);
        var mac=TopologyCloudDhcpWire.Mac(delivery.Device.MacAddressFor(delivery.Port));
        if(InboundReceive(t,s,delivery,mac))return;
        if(RoutedReceive(t,s,delivery,mac))return;
        bool waiting=false;
        foreach(var client in s.Clients.Keys.Where(c=>c.Mac.SequenceEqual(mac)))
        {if((delivery.Frame[0]&1)!=0||delivery.Frame.AsSpan(0,6).SequenceEqual(mac)){if(client.Permit==null||client.Permit(delivery.Frame,true))client.Deliver(delivery.Frame);waiting=true;}}
        if(!waiting&&((delivery.Frame[0]&1)!=0||delivery.Frame.AsSpan(0,6).SequenceEqual(mac)))Respond(t,s,delivery,mac);
    }
    // Local endpoint support for unsolicited ARP and ICMP echo. Other protocols
    // remain raw frames and need their own endpoint wire implementation.
    private static void Respond(NetworkTopologyData t,Session s,TopologyEthernetFrames.Delivery d,byte[] mac)
    {
        if(!TopologyDhcpServer.Unicast(d.Device.Cli.Running.GetValueOrDefault(d.Port)?.Address??"",out uint own))return;
        byte[]? reply=null;var f=d.Frame;
        if(CloudEthernetWire.ReadArp(f,out var op,out var sender,out var target,out var peer)&&op==1&&target==own&&sender!=own)
            reply=CloudEthernetWire.Arp(mac,own,sender,peer);
        else if(f.Length>=42&&CloudEthernetWire.R16(f,12)==0x800)
        {
            uint source=CloudEthernetWire.R32(f,26);
            var body=CloudEthernetWire.Payload(f,mac,source,own,1,out _);
            if(body is {Length:>=8}&&body[0]==8&&body[1]==0&&TopologyCloudDhcpWire.Checksum(body)==0)
            {
                var request=new TopologyAccessLists.Packet(source,own,"icmp",0,0,"echo");
                var response=new TopologyAccessLists.Packet(own,source,"icmp",0,0,"echo-reply");
                if(!TopologyAccessLists.Permit(d.Device,d.Port,true,request)||!TopologyAccessLists.Permit(d.Device,d.Port,false,response))return;
                body[0]=0;CloudEthernetWire.W16(body,2,0);CloudEthernetWire.W16(body,2,TopologyCloudDhcpWire.Checksum(body));
                reply=CloudEthernetWire.Packet(mac,f.AsSpan(6,6).ToArray(),own,source,1,body);
            }
        }
        if(reply!=null)
        {
            if(RoutedEnabled(t,s))RoutedEmit(t,s,d.Device,d.Port,reply);
            else TopologyEthernetFrames.Transmit(t,d.Device,d.Port,reply,result=>{if(result.Device==s.Cloud&&result.Port==s.Port)Deliver(t,s,result);});
        }
    }
}
