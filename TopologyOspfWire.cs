using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.Runtime.CompilerServices;

namespace CertExamStudio_V2._0;

internal sealed record OspfWireHello(uint RouterId, uint Area, uint Mask, ushort Hello, uint Dead, byte Options, byte Priority, uint Dr, uint Bdr, uint[] Neighbors);

// RFC 2328 Hello checkpoint only: no DD, LS request/update/ack or wire SPF.
internal static class TopologyOspfHelloWire
{
    internal const uint AllRouters = 0xe0000005;
    internal static readonly byte[] MulticastMac = { 1, 0, 0x5e, 0, 0, 5 };
    internal static byte[] Encode(OspfWireHello hello)
    {
        if (hello.Neighbors.Length > 64) throw new ArgumentException("Hello preview neighbor limit is 64.");
        var b = new byte[44 + hello.Neighbors.Length * 4]; b[0] = 2; b[1] = 1;
        CloudEthernetWire.W16(b, 2, b.Length); CloudEthernetWire.W32(b, 4, hello.RouterId); CloudEthernetWire.W32(b, 8, hello.Area);
        CloudEthernetWire.W32(b, 24, hello.Mask); CloudEthernetWire.W16(b, 28, hello.Hello); b[30] = hello.Options; b[31] = hello.Priority;
        CloudEthernetWire.W32(b, 32, hello.Dead); CloudEthernetWire.W32(b, 36, hello.Dr); CloudEthernetWire.W32(b, 40, hello.Bdr);
        for (int i = 0; i < hello.Neighbors.Length; i++) CloudEthernetWire.W32(b, 44 + 4 * i, hello.Neighbors[i]);
        CloudEthernetWire.W16(b, 12, TopologyCloudDhcpWire.Checksum(b)); return b;
    }
    internal static OspfWireHello? Decode(byte[] b, out string error)
    {
        error = "Malformed OSPFv2 Hello";
        if (b.Length < 44 || b.Length > 300 || b[0] != 2 || b[1] != 1 || CloudEthernetWire.R16(b, 2) != b.Length || (b.Length - 44) % 4 != 0) return null;
        if (CloudEthernetWire.R16(b, 14) != 0) { error = "OSPF authentication is unsupported by Hello preview"; return null; }
        // Authentication bytes are excluded from the OSPF checksum (RFC 2328 A.3.1).
        var check = (byte[])b.Clone(); Array.Clear(check, 16, 8);
        if (TopologyCloudDhcpWire.Checksum(check) != 0) { error = "Bad OSPF checksum"; return null; }
        uint id = CloudEthernetWire.R32(b, 4);
        if (id == 0 || id >= 0xe0000000) { error = "Invalid OSPF router ID"; return null; }
        var peers = new uint[(b.Length - 44) / 4];
        for (int i = 0; i < peers.Length; i++) peers[i] = CloudEthernetWire.R32(b, 44 + 4 * i);
        error = "";
        return new(id, CloudEthernetWire.R32(b, 8), CloudEthernetWire.R32(b, 24), CloudEthernetWire.R16(b, 28), CloudEthernetWire.R32(b, 32), b[30], b[31], CloudEthernetWire.R32(b, 36), CloudEthernetWire.R32(b, 40), peers);
    }
    internal static byte[] Frame(byte[] mac, uint source, OspfWireHello hello)
    {
        var f = CloudEthernetWire.Packet(mac, MulticastMac, source, AllRouters, 89, Encode(hello));
        f[15] = 0xc0; f[22] = 1; CloudEthernetWire.W16(f, 24, 0);
        CloudEthernetWire.W16(f, 24, TopologyCloudDhcpWire.Checksum(f.AsSpan(14, 20))); return f;
    }
}

internal static partial class TopologyOspfWire
{
    private sealed class Runtime
    {
        internal Func<double> Clock = () => Stopwatch.GetTimestamp() / (double)Stopwatch.Frequency;
        internal readonly Dictionary<string, Endpoint> Endpoints = new();
        internal string[] Blocked = Array.Empty<string>();
        internal readonly Dictionary<string,Origin> Origins=new();
        internal long LogSequence;
        internal readonly List<(long Sequence,string Device,string Message)> Logs=new();
        internal uint Sequence = unchecked((uint)Environment.TickCount);
    }
    private sealed record Config(TopologyDevice Cloud, TopologyDevice Router, string Port, uint Address, uint Mask, uint Id, int Area, int Hello, int Dead, string Type, string Mac, bool DatabasePreview, bool LsaPreview, bool SyncPreview, bool RoutePreview, bool TopologyPreview);
    private sealed class Neighbor
    {
        internal uint Id, Address, Dr, Bdr; internal byte Priority; internal string State = "INIT";
        internal double Last;
        internal byte[] Mac = Array.Empty<byte>();
        internal DescriptionSession? Description;
    }
    private sealed class Endpoint(Config config)
    {
        internal Config Config = config;
        internal Dictionary<OspfWireLsaKey,OspfWireLsa> ModelCurrent=new();
        internal readonly Dictionary<OspfWireLsaKey,Origin> ModelExports=new();
        internal string ModelStatus="";
        internal bool ModelFault;

        internal Origin? Origin;
        internal HashSet<string> SpfCandidates=new(StringComparer.Ordinal);
        internal readonly Dictionary<OspfWireLsaKey,(OspfWireLsa Lsa,double Born)> WireCache=new();
        internal double Next;
        internal long Sent, Received, Dropped, Ignored;
        internal string Last = "Waiting for a real OSPF Hello";
        internal string LastDrop = "", LastDatagram = "";
        internal readonly Dictionary<uint, Neighbor> Neighbors = new();
    }
    private static readonly ConditionalWeakTable<NetworkTopologyData, Runtime> States = new();
    internal static void SetClock(NetworkTopologyData t, Func<double> clock) => States.GetOrCreateValue(t).Clock = clock;
    private static string Key(TopologyDevice cloud, TopologyDevice router, string port) => cloud.Id + "|" + router.Id + "|" + port;
    private static IEnumerable<Config> Configs(NetworkTopologyData t, List<string>? blocked = null)
    {
        foreach (var cloud in TopologyCloudBridge.OspfClouds(t))
        foreach (var router in t.Devices.Where(d => d.Kind is "Router" or "Layer3Switch"))
        foreach (var pair in router.Cli.Running.ToArray())
        {
            string port = pair.Key; var nic = pair.Value;
            if (port.StartsWith("Loopback", StringComparison.OrdinalIgnoreCase) || !TopologyOspfRouting.Active(router, port, nic.Address, out int area) || !TopologyCloudBridge.OnLan(t, router, port, cloud)) continue;
            string label = cloud.Name + "/" + router.Name + "/" + port + ": ";
            if (!TopologyLinkRuntime.IsOperational(t, router, port) || router.Cli.OspfPassiveInterfaces.Contains(port, StringComparer.OrdinalIgnoreCase)) { blocked?.Add(label + "interface down or passive"); continue; }
            string type = TopologyOspfBroadcast.Type(router, port);
            if (type is not ("broadcast" or "point-to-point")) { blocked?.Add(label + "only broadcast and point-to-point supported"); continue; }
            if (TopologyOspfAreaPolicy.Kind(router, area) != "" || TopologyRoutingAuthentication.Mode(router, port, area) != "null") { blocked?.Add(label + "normal areas without authentication required"); continue; }
            int hello = TopologyOspfRouting.Hello(router, port), dead = TopologyOspfRouting.Dead(router, port);
            if (hello is < 1 or > 65535 || dead < hello || !TopologyDhcpServer.Unicast(nic.Address, out uint address) || !TopologyStaticRouting.ParseMask(nic.Mask, out uint mask) || mask == 0 ||
                !TopologyStaticRouting.ParseIp(TopologyOspfRouting.RouterId(router), out uint id) || id == 0 || id >= 0xe0000000) { blocked?.Add(label + "invalid address, mask, router ID or timers"); continue; }
            yield return new(cloud, router, port, address, mask, id, area, hello, dead, type, router.MacAddressFor(port), cloud.Cli.Cloud.OspfDatabasePreview, cloud.Cli.Cloud.OspfDatabasePreview && cloud.Cli.Cloud.OspfLsaPreview, cloud.Cli.Cloud.OspfDatabasePreview && cloud.Cli.Cloud.OspfLsaPreview && cloud.Cli.Cloud.OspfSyncPreview, cloud.Cli.Cloud.OspfDatabasePreview && cloud.Cli.Cloud.OspfLsaPreview && cloud.Cli.Cloud.OspfSyncPreview && cloud.Cli.Cloud.OspfRoutePreview, cloud.Cli.Cloud.OspfDatabasePreview && cloud.Cli.Cloud.OspfLsaPreview && cloud.Cli.Cloud.OspfSyncPreview && cloud.Cli.Cloud.OspfRoutePreview && cloud.Cli.Cloud.OspfTopologyPreview);
        }
    }
    private static void Event(NetworkTopologyData t, Endpoint e, string text) => ProtocolEventJournal.Record(t, e.Config.Router, "OSPF-WIRE", e.Config.Port + ": " + text + (e.Config.SyncPreview?" (wire synchronization preview; "+RouteMode(e)+")":" (wire preview; no FULL adjacency or route exchange)"));
    internal static long SyslogCursor(NetworkTopologyData t) => States.TryGetValue(t,out var r)?r.LogSequence:0;
    internal static string[] SyslogHistory(NetworkTopologyData t,TopologyDevice router) =>
        States.TryGetValue(t,out var r)?r.Logs.Where(i=>i.Device==router.Id).Select(i=>i.Message).ToArray():Array.Empty<string>();
    internal static string SyslogSince(NetworkTopologyData t,TopologyDevice router,ref long cursor)
    {
        if(!States.TryGetValue(t,out var r))return "";
        long after=cursor;cursor=r.LogSequence;
        return string.Join("\n",r.Logs.Where(i=>i.Device==router.Id&&i.Sequence>after).Select(i=>i.Message));
    }
    private static void AdjacencyLog(NetworkTopologyData t,Endpoint e,Neighbor peer,string from,string to,string reason)
    {
        var cli=e.Config.Router.Cli;
        if(from==to||!cli.OspfLogAdjacency||!cli.OspfLogDetail&&from!="FULL"&&to!="FULL")return;
        var r=States.GetOrCreateValue(t);
        string stamp=DateTime.Now.ToString("MMM d HH:mm:ss.fff",System.Globalization.CultureInfo.InvariantCulture);
        r.Logs.Add((++r.LogSequence,e.Config.Router.Id,$"*{stamp}: %OSPF-5-ADJCHG: Process {cli.OspfProcessId}, Nbr {TopologyStaticRouting.Format(peer.Id)} on {e.Config.Port} from {from} to {to}, {reason} (wire)"));
        TopologySyslog.Emit(t,e.Config.Router,r.Logs[^1].Message);
        if(r.Logs.Count>2000)r.Logs.RemoveRange(0,r.Logs.Count-2000);
    }
    private static void NeighborDown(NetworkTopologyData t,Endpoint e,string reason)
    {
        foreach(var peer in e.Neighbors.Values)AdjacencyLog(t,e,peer,peer.State,"DOWN",reason);
    }
    private static void Expire(NetworkTopologyData t, Runtime r, Endpoint e)
    {
        foreach (var peer in e.Neighbors.Values.Where(n => r.Clock() - n.Last >= e.Config.Dead).ToArray())
        { AdjacencyLog(t,e,peer,peer.State,"DOWN","Dead timer expired"); e.Neighbors.Remove(peer.Id); e.Last = "Dead timer expired for " + TopologyStaticRouting.Format(peer.Id); Event(t, e, e.Last); }
    }
    internal static void Poll(NetworkTopologyData t)
    {
        var configs = Configs(t, out var blocked).ToArray();
        if (configs.Length == 0 && blocked.Count == 0 && !States.TryGetValue(t, out _)) return;
        foreach(var group in configs.Where(c=>c.SyncPreview).GroupBy(c=>c.Router.Id).Where(g=>g.Count()>1))
        {blocked.Add(group.First().Router.DisplayHostname+": wire synchronization requires exactly one bridge-connected OSPF interface");configs=configs.Except(group).ToArray();}
        var r = States.GetOrCreateValue(t); r.Blocked = blocked.ToArray();
        var active = configs.ToDictionary(c => Key(c.Cloud, c.Router, c.Port));
        foreach (var key in r.Endpoints.Keys.ToArray())
            if (r.Endpoints.TryGetValue(key,out var existing)&&(!active.TryGetValue(key, out var current) || current != existing.Config))
            { var old = existing; NeighborDown(t,old,"Interface, bridge or OSPF configuration changed"); RouteWithdraw(t,old,"interface, bridge or OSPF configuration changed");SyncFlush(t,old); if (old.Neighbors.Count > 0) Event(t, old, "Wire neighbors cleared after interface, bridge or OSPF change"); r.Endpoints.Remove(key); }
        foreach (var c in configs)
        {
            string key = Key(c.Cloud, c.Router, c.Port);
            if (!r.Endpoints.TryGetValue(key, out var e)) r.Endpoints[key] = e = new(c);
            Expire(t, r, e);ModelPoll(t,r,e);EnsureOrigin(t,r,e);
            foreach(var peer in e.Neighbors.Values.ToArray())DescriptionPoll(t,r,e,peer);
            RoutePoll(t,r,e);
            if (r.Clock() < e.Next) continue;
            e.Next = r.Clock() + c.Hello;
            if (!TopologyAccessLists.Permit(c.Router, c.Port, false, new(c.Address, TopologyOspfHelloWire.AllRouters, "ospf")))
            { e.Dropped++; e.Last = "Outbound OSPF ACL denied Hello"; continue; }
            // Priority zero intentionally excludes this incomplete endpoint from DR/BDR election.
            var hello = new OspfWireHello(c.Id, unchecked((uint)c.Area), c.Mask, (ushort)c.Hello, (uint)c.Dead, 2, 0, c.SyncPreview?WireElection(e).Dr:0, c.SyncPreview?WireElection(e).Bdr:0, e.Neighbors.Keys.Order().ToArray());
            if (TopologyCloudBridge.SendOspf(t, c.Cloud, c.Router, c.Port, TopologyOspfHelloWire.Frame(TopologyCloudDhcpWire.Mac(c.Mac), c.Address, hello))) e.Sent++;
        }
    }
    private static IEnumerable<Config> Configs(NetworkTopologyData t, out List<string> blocked)
    { blocked = new(); return Configs(t, blocked); }

    internal static void Receive(NetworkTopologyData t, TopologyDevice cloud, TopologyEthernetFrames.Delivery delivery)
    {
        if (!States.TryGetValue(t, out var r) || !r.Endpoints.TryGetValue(Key(cloud, delivery.Device, delivery.Port), out var e)) return;
        var f = delivery.Frame; var c = e.Config;
        if (f.Length < 34 || CloudEthernetWire.R16(f, 12) != 0x800 || f[23] != 89) return;
        void Drop(string why) { e.Dropped++; e.Last = e.LastDrop = why; }
        uint source = CloudEthernetWire.R32(f, 26), destination = CloudEthernetWire.R32(f, 30);
        bool multicast=destination==TopologyOspfHelloWire.AllRouters;
        // Promiscuous capture sees unicast conversations between physical routers.
        // Those are not packets addressed to this endpoint and are not its drops.
        if(!multicast&&destination!=c.Address){e.Ignored++;return;}
        string context=$"{TopologyStaticRouting.Format(source)} -> {TopologyStaticRouting.Format(destination)}, TTL {f[22]}, dst MAC {Convert.ToHexString(f.AsSpan(0,6))}";
        void EnvelopeDrop(string why)=>Drop(why+"; "+context);
        var mac=multicast?TopologyOspfHelloWire.MulticastMac:TopologyCloudDhcpWire.Mac(c.Mac);
        if(!f.AsSpan(0,6).SequenceEqual(mac)){EnvelopeDrop("OSPF destination MAC mismatch; expected "+Convert.ToHexString(mac));return;}
        int ihl=(f[14]&15)*4,total=CloudEthernetWire.R16(f,16);
        if((f[14]>>4)!=4||ihl<20||ihl>f.Length-14||total<ihl||total>f.Length-14)
        {EnvelopeDrop("Invalid or truncated OSPF IPv4 header/length");return;}
        if((CloudEthernetWire.R16(f,20)&0x3fff)!=0){EnvelopeDrop("Fragmented OSPF IPv4 packet unsupported");return;}
        if(TopologyCloudDhcpWire.Checksum(f.AsSpan(14,ihl))!=0){EnvelopeDrop("Bad OSPF IPv4 header checksum");return;}
        if(source==c.Address||source==0||source>=0xe0000000||(source&c.Mask)!=(c.Address&c.Mask)||
            c.Mask<0xfffffffe&&((source&~c.Mask)==0||(source&~c.Mask)==~c.Mask))
        {EnvelopeDrop("OSPF source is local, invalid or outside interface subnet");return;}
        var body=f.AsSpan(14+ihl,total-ihl).ToArray();int ttl=f[22];
        bool unicastDd=!multicast&&body.Length>=2&&body[0]==2&&body[1]==2;
        bool unicastTransfer=!multicast&&c.LsaPreview&&body.Length>=2&&body[0]==2&&body[1] is >=3 and <=5;
        // RFC 2328 A.1 requires TTL 1 for multicast. Unicast DDs may use a
        // different positive TTL; DescriptionReceive still requires the exact
        // on-link Hello neighbor's source IP, MAC, router ID and area.
        if(ttl==0||ttl!=1&&!unicastDd&&!unicastTransfer){EnvelopeDrop("OSPF TTL rejected (multicast/Hello requires 1; unicast DD/LSA transfer requires positive TTL)");return;}
        if(unicastDd)e.LastDatagram="Last DD IPv4: "+context;
        // Do not mislabel another modeled router's frames as an external wire peer.
        if (t.Devices.Any(d => d.Cli.Running.Any(p => p.Value.Address == TopologyStaticRouting.Format(source) && TopologyCloudDhcpWire.Mac(d.MacAddressFor(p.Key)).AsSpan().SequenceEqual(f.AsSpan(6, 6))))) return;
        if (!TopologyAccessLists.Permit(c.Router, c.Port, true, new(source, destination, "ospf"))) { Drop("Inbound OSPF ACL denied packet"); return; }
        // Non-LLS routers ignore the optional RFC 5613 trailer. It is outside
        // the OSPF length/checksum and only signaled on Hello/DD packets.
        if(body.Length>=32&&body[0]==2&&body[1] is 1 or 2)
        {
            int options=body[1]==1?30:26,minimum=body[1]==1?44:32,declared=CloudEthernetWire.R16(body,2);
            if((body[options]&0x10)!=0&&declared>=minimum&&declared<body.Length)body=body.AsSpan(0,declared).ToArray();
        }
        Expire(t,r,e);
        if(body.Length>=2&&body[0]==2&&body[1]==2)
        {DescriptionReceive(t,r,e,body,source,f.AsSpan(6,6).ToArray());return;}
        if(body.Length>=2&&body[0]==2&&body[1]==4)
        {LsaReceive(t,r,e,body,source,f.AsSpan(6,6).ToArray());return;}
        if(body.Length>=2&&body[0]==2&&body[1] is 3 or 5&&c.SyncPreview)
        {SyncControl(t,r,e,body,source,f.AsSpan(6,6).ToArray());return;}
        if (body.Length >= 2 && body[0] == 2 && body[1] != 1)
        { Drop("OSPF packet type " + body[1] + " ignored; local LSA export/flooding is not implemented"); return; }
        var hello = TopologyOspfHelloWire.Decode(body, out string error);
        if (hello == null) { Drop(error); return; }
        if (hello.RouterId == c.Id) { Drop("Duplicate OSPF router ID"); return; }
        if (hello.Area != unchecked((uint)c.Area) || hello.Hello != c.Hello || hello.Dead != c.Dead || (hello.Options & 2) == 0 || (hello.Options & 8) != 0 || c.Type == "broadcast" && hello.Mask != c.Mask)
        { Drop("OSPF area, mask, timers or area options mismatch"); return; }
        Expire(t, r, e);
        if (!e.Neighbors.TryGetValue(hello.RouterId, out var peer))
        {
            if (e.Neighbors.Count >= 64) { Drop("Hello preview neighbor limit reached"); return; }
            e.Neighbors[hello.RouterId] = peer = new() { Id = hello.RouterId };
            e.Next = Math.Min(e.Next, r.Clock() + .25);
        }
        else if (peer.Address != 0 && peer.Address != source) { Drop("Duplicate external router ID from different IP"); return; }
        string previous=peer.Address==0?"DOWN":peer.State;
        bool twoWay=hello.Neighbors.Contains(c.Id);
        bool eligible=c.DatabasePreview&&twoWay&&(c.Type=="point-to-point"||hello.Dr==source||hello.Bdr==source);
        if(!f.AsSpan(6,6).SequenceEqual(peer.Mac))peer.Description=null;
        peer.Mac=f.AsSpan(6,6).ToArray();
        if(!eligible)peer.Description=null;
        peer.State=twoWay?"2-WAY":"INIT";
        if(eligible&&peer.Description==null)DescriptionStart(r,peer);
        else if(peer.Description!=null)peer.State=peer.Description.Sync?.ExchangeDone==true?previous:peer.Description.Negotiated?"EXCHANGE":"EXSTART";
        bool changed=peer.Address==0||previous!=peer.State;
        peer.Address=source;peer.Priority=hello.Priority;peer.Dr=hello.Dr;peer.Bdr=hello.Bdr;peer.Last=r.Clock();e.Received++;
        e.Last="Hello from "+TopologyStaticRouting.Format(peer.Id)+": "+peer.State;
        if(changed){AdjacencyLog(t,e,peer,previous,peer.State,"Hello received");Event(t,e,e.Last);}
    }
    internal static void Disconnect(NetworkTopologyData t, TopologyDevice cloud)
    {
        if (!States.TryGetValue(t, out var r)) return;
        foreach (var key in r.Endpoints.Where(p => ReferenceEquals(p.Value.Config.Cloud, cloud)).Select(p => p.Key).ToArray())
        { if(!r.Endpoints.TryGetValue(key,out var e))continue; NeighborDown(t,e,"Cloud "+cloud.Name+" bridge disconnected"); RouteWithdraw(t,e,"bridge disconnected");SyncFlush(t,e); if (e.Neighbors.Count > 0) Event(t, e, "Wire neighbors cleared after bridge disconnect"); r.Endpoints.Remove(key); }
    }
    internal static string[] Neighbors(NetworkTopologyData t, TopologyDevice router)
    {
        if (!States.TryGetValue(t, out var r)) return Array.Empty<string>();
        var valid = Configs(t).ToHashSet();
        return r.Endpoints.Values.Where(e => e.Config.Router == router && valid.Contains(e.Config))
            .SelectMany(e => e.Neighbors.Values.Where(n => r.Clock() - n.Last < e.Config.Dead).OrderBy(n => n.Id).Select(n =>
                $"{TopologyStaticRouting.Format(n.Id),-17} {n.State + " (wire)",-15} {e.Config.Port}  peer {TopologyStaticRouting.Format(n.Address)}, dead {Math.Max(0, (int)Math.Ceiling(e.Config.Dead - r.Clock() + n.Last))}s; wire preview only"))
            .ToArray();
    }
    internal static string Diagnostics(NetworkTopologyData t, TopologyDevice? router = null)
    {
        if (!States.TryGetValue(t, out var r)) return "OSPF wire Hello preview: enable it on an explicitly connected Cloud bridge.";
        var rows = r.Endpoints.Values.Where(e => router == null || e.Config.Router == router).SelectMany(e =>
            new[]{$"{e.Config.Cloud.Name}/{e.Config.Router.Name}/{e.Config.Port}: TX {e.Sent}, RX {e.Received}, dropped {e.Dropped}, unrelated {e.Ignored}; wire priority 0; DD preview {(e.Config.DatabasePreview?"enabled":"disabled")}; {e.Last}"}.Concat(e.LastDrop.Length==0?Array.Empty<string>():new[]{"  Last rejected packet: "+e.LastDrop}).Concat(e.LastDatagram.Length==0?Array.Empty<string>():new[]{"  "+e.LastDatagram}).Concat(DescriptionDiagnostics(e)).Concat(RouteDiagnostics(t,r,e)).Concat(e.Config.TopologyPreview?new[]{"  Same-area topology: "+e.ModelStatus+"; exported LSAs "+e.ModelExports.Count(p=>p.Value.Lsa?.Header.Age<3600)}:Array.Empty<string>()));
        return (r.Endpoints.Values.Any(e=>e.Config.RoutePreview)?"OSPFv2 wire intra-area route preview: common RIB enabled; "+(r.Endpoints.Values.Any(e=>e.Config.TopologyPreview&&e.Config.Cloud.Cli.Cloud.RoutedIpv4Preview)?"routed IPv4 preview enabled":"physical forwarding pending")+".\n":r.Endpoints.Values.Any(e=>e.Config.SyncPreview)?"OSPFv2 wire synchronization preview: local route installation disabled.\n":"OSPFv2 wire preview: no FULL adjacency, LSDB synchronization or route exchange.\n") + string.Join("\n", rows.Concat(r.Blocked).Concat(router==null?Array.Empty<string>():ModelImportDiagnostics(t,r,router)));
    }
}
