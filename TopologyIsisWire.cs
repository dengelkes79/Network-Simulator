using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.Runtime.CompilerServices;

namespace CertExamStudio_V2._0;

internal sealed record IsisLanHello(int Level,byte Circuit,string SystemId,ushort Hold,string[] Areas,byte[][] Neighbors,uint[] Addresses)
{
    internal byte Priority { get; init; }
    internal string LanId { get; init; } = "00000000000000";
}

// ISO 10589 LAN IIH only. 802.3 length + ISO LLC, not IP protocol 124.
internal static class TopologyIsisHelloWire
{
    internal static byte[] Destination(int level)=>new byte[]{1,0x80,0xc2,0,0,(byte)(level==1?0x14:0x15)};
    internal static byte[] Frame(byte[] mac,IsisLanHello h)
    {
        if(mac.Length!=6||h.Level is not (1 or 2)||h.Circuit is <1 or >3||(h.Circuit&h.Level)==0||h.Hold==0||h.Areas.Length==0)throw new ArgumentException("Invalid LAN Hello");
        var id=Convert.FromHexString(h.SystemId);if(id.Length!=6||id.All(x=>x==0))throw new ArgumentException("Invalid system ID");
        var p=new List<byte>{0x83,27,1,0,(byte)(h.Level==1?15:16),1,0,3,h.Circuit};p.AddRange(id);
        p.Add((byte)(h.Hold>>8));p.Add((byte)h.Hold);p.AddRange(new byte[10]);
        if(h.Priority>127||h.LanId.Length!=14)throw new ArgumentException("Invalid DIS fields");
        p[19]=h.Priority;Convert.FromHexString(h.LanId).CopyTo(System.Runtime.InteropServices.CollectionsMarshal.AsSpan(p)[20..]); // Sender supplies the observed DIS LAN ID in acquisition mode.
        var areas=new List<byte>();foreach(string area in h.Areas){var a=Convert.FromHexString(area);if(a.Length is <1 or >13)throw new ArgumentException("Invalid area");areas.Add((byte)a.Length);areas.AddRange(a);}
        if(areas.Count>255)throw new ArgumentException("Too many areas");p.Add(1);p.Add((byte)areas.Count);p.AddRange(areas);
        p.AddRange(new byte[]{129,1,0xcc}); // IPv4 NLPID
        if(h.Addresses.Length>0){if(h.Addresses.Length>63)throw new ArgumentException("Too many addresses");p.Add(132);p.Add((byte)(4*h.Addresses.Length));foreach(uint ip in h.Addresses)p.AddRange(new[]{(byte)(ip>>24),(byte)(ip>>16),(byte)(ip>>8),(byte)ip});}
        // Each IS Neighbors TLV holds at most 42 six-byte SNPAs (252 bytes).
        // The caller supplies an empty list in discovery-only mode.
        if(h.Neighbors.Length>64||h.Neighbors.Any(n=>n.Length!=6||(n[0]&1)!=0||n.All(b=>b==0)))throw new ArgumentException("Invalid neighbor SNPAs");
        foreach(var chunk in h.Neighbors.DistinctBy(Convert.ToHexString).Chunk(42))
        {p.Add(6);p.Add((byte)(chunk.Length*6));foreach(var snpa in chunk)p.AddRange(snpa);}
        if(p.Count>1497)throw new ArgumentException("IIH too large");p[17]=(byte)(p.Count>>8);p[18]=(byte)p.Count;
        var f=new byte[Math.Max(60,17+p.Count)];Destination(h.Level).CopyTo(f,0);mac.CopyTo(f,6);CloudEthernetWire.W16(f,12,3+p.Count);
        f[14]=0xfe;f[15]=0xfe;f[16]=3;p.ToArray().CopyTo(f,17);return f;
    }
    internal static IsisLanHello? Decode(byte[] f,out string error,bool allowAuth=false)
    {
        error="Malformed IS-IS LAN Hello";
        if(f.Length<44||!TopologyEthernetFrames.Valid(f))return null;
        int length=CloudEthernetWire.R16(f,12);if(length is <30 or >1500||14+length>f.Length||f[14]!=0xfe||f[15]!=0xfe||f[16]!=3)return null;
        var p=f.AsSpan(17,length-3);if(p[0]!=0x83||p[1]!=27||p[2]!=1||p[3] is not (0 or 6)||p[5]!=1||p[6]!=0||p[7] is not (0 or 3))return null;
        int level=p[4]==15?1:p[4]==16?2:0;
        if(level==0){error="Only LAN IIH is supported; P2P/LSP/SNP pending";return null;}
        if(!f.AsSpan(0,6).SequenceEqual(Destination(level))||p[8] is <1 or >3||(p[8]&level)==0||(p[19]&0x80)!=0||CloudEthernetWire.R16(f,34)!=p.Length)return null;
        string system=Convert.ToHexString(p.Slice(9,6));if(system=="000000000000"||system=="FFFFFFFFFFFF")return null;
        ushort hold=(ushort)((p[15]<<8)|p[16]);if(hold==0)return null;
        var areas=new List<string>();var neighbors=new List<byte[]>();var ips=new List<uint>();bool ipv4=false;
        for(int at=27;at<p.Length;)
        {
            if(at+2>p.Length)return null;int type=p[at++],n=p[at++];if(at+n>p.Length)return null;var value=p.Slice(at,n);at+=n;
            if(type==10&&!allowAuth){error="Authenticated IS-IS Hellos unsupported";return null;}
            if(type==12){error="IIH checksum TLV unsupported";return null;}
            if(type==1){for(int a=0;a<n;){int count=value[a++];if(count is <1 or >13||a+count>n)return null;areas.Add(Convert.ToHexString(value.Slice(a,count)));a+=count;}}
            else if(type==6){if(n%6!=0)return null;for(int a=0;a<n;a+=6)neighbors.Add(value.Slice(a,6).ToArray());}
            else if(type==129){if(n==0)return null;ipv4|=value.Contains((byte)0xcc);}
            else if(type==132){if(n%4!=0)return null;for(int a=0;a<n;a+=4)ips.Add(((uint)value[a]<<24)|((uint)value[a+1]<<16)|((uint)value[a+2]<<8)|value[a+3]);}
            // Padding and unknown bounded TLVs are skipped, never installed.
        }
        if(areas.Count==0||areas.Count>3||!ipv4){error="Area addresses and IPv4 NLPID required";return null;}
        error="";return new(level,p[8],system,hold,areas.ToArray(),neighbors.ToArray(),ips.ToArray()){Priority=p[19],LanId=Convert.ToHexString(p.Slice(20,7))};
    }
}

internal static partial class TopologyIsisWire
{
    private sealed record Config(TopologyDevice Cloud,TopologyDevice Router,string Port,int Level,byte Circuit,string Area,string SystemId,string Mac,uint Address,int Interval,ushort Hold,bool Adjacency,bool Database,bool Originate,bool Wide,int Metric,bool Routes,uint Mask);
    private sealed class Peer{internal string SystemId="",Mac="";internal double Last;internal ushort Hold;internal bool ListsUs,ConfirmationSent,Up;internal byte Priority;internal string LanId="";internal uint[] Addresses=Array.Empty<uint>();}
    private sealed class Endpoint(Config c){internal Config Config=c;internal Database Db=new();internal LocalOrigin Local=new();internal LeafState Leaf=new();internal double Next;internal readonly Dictionary<string,Peer> Peers=new();internal long Sent,Received,Dropped,Ignored;internal string Last="Waiting for physical LAN IIH";}
    private sealed class Runtime{internal Func<double> Clock=()=>Stopwatch.GetTimestamp()/(double)Stopwatch.Frequency;internal readonly Dictionary<string,Endpoint> Endpoints=new();internal string[] Blocked=Array.Empty<string>();internal readonly Dictionary<string,uint> OriginSequences=new();}
    private static readonly ConditionalWeakTable<NetworkTopologyData,Runtime> States=new();
    internal static void SetClock(NetworkTopologyData t,Func<double> clock)=>States.GetOrCreateValue(t).Clock=clock;
    private static string Key(Config c)=>c.Cloud.Id+"|"+c.Router.Id+"|"+c.Port+"|"+c.Level;
    private static IEnumerable<Config> Configs(NetworkTopologyData t,List<string> blocked)
    {
        foreach(var cloud in TopologyCloudBridge.IsisClouds(t))
        foreach(var d in t.Devices.Where(d=>d.Kind is "Router" or "Layer3Switch"))
        {
            var s=d.Cli.RoutingFeatures.Isis;if(!s.Enabled||s.Vrf.Length>0)continue;
            foreach(var pair in d.Cli.Running.ToArray())
            {
                var n=pair.Value;string port=pair.Key;
                if(!n.IsisEnabled||n.IsisProcessTag.Length>0&&!n.IsisProcessTag.Equals(s.Tag,StringComparison.OrdinalIgnoreCase)||port.StartsWith("Loopback",StringComparison.OrdinalIgnoreCase)||!TopologyCloudBridge.OnLan(t,d,port,cloud))continue;
                string label=cloud.Name+"/"+d.DisplayHostname+"/"+port+": ";
                if(!TopologyDevicePower.Ready(d)||!TopologyLinkRuntime.IsOperational(t,d,port)||n.IsisPassive||s.PassiveInterfaces.Contains(port)){blocked.Add(label+"down or passive");continue;}
                if(!TopologyIsisRouting.ValidNet(s.Net,out string area,out string id)||id=="000000000000"||id=="FFFFFFFFFFFF"){blocked.Add(label+"invalid NET/system ID");continue;}
                if(n.IsisPointToPoint){blocked.Add(label+"point-to-point wire mode pending; use broadcast LAN");continue;}
                string level=n.IsisCircuitType.Length==0?s.Level:n.IsisCircuitType;
                bool l1=(s.Level is "level-1" or "level-1-2")&&(level is "level-1" or "level-1-2");
                bool l2=(s.Level is "level-2-only" or "level-1-2")&&(level is "level-2-only" or "level-1-2");
                byte circuit=(byte)((l1?1:0)|(l2?2:0));int interval=n.IsisHelloInterval??10,multiplier=n.IsisHelloMultiplier??3;
                if(interval is <1 or >65535||multiplier is <1 or >65535){blocked.Add(label+"invalid Hello timer");continue;}
                uint ip=TopologyDhcpServer.Unicast(n.Address,out uint value)?value:0;
                foreach(int l in new[]{1,2}.Where(l=>(circuit&l)!=0))
                {
                    var auth=TopologyIsisAuthentication.Settings(d,port,"L"+l,false);var lsp=TopologyIsisAuthentication.Settings(d,port,"L"+l,true);
                    if(auth.Mode.Length>0||auth.Chain.Length>0||lsp.Mode.Length>0||lsp.Chain.Length>0){blocked.Add(label+"L"+l+" authentication unsupported; no unprotected Hello sent");continue;}
                    yield return new(cloud,d,port,l,circuit,area,id,d.MacAddressFor(port),ip,interval,(ushort)Math.Min(65535,(long)interval*multiplier),cloud.Cli.Cloud.IsisLanAdjacencyPreview,cloud.Cli.Cloud.IsisLanAdjacencyPreview&&cloud.Cli.Cloud.IsisDatabasePreview,cloud.Cli.Cloud.IsisLanAdjacencyPreview&&cloud.Cli.Cloud.IsisDatabasePreview&&cloud.Cli.Cloud.IsisLspPreview,s.WideMetrics,(l==1?n.IsisMetricL1:n.IsisMetricL2)??n.IsisMetric??(d.ComponentModel=="CiscoNexus"?40:10),cloud.Cli.Cloud.IsisLanAdjacencyPreview&&cloud.Cli.Cloud.IsisDatabasePreview&&cloud.Cli.Cloud.IsisLspPreview&&cloud.Cli.Cloud.IsisRoutePreview,TopologyStaticRouting.ParseMask(n.Mask,out uint mask)?mask:0);
                }
            }
        }
    }
    private static void Log(NetworkTopologyData t,Endpoint e,Peer p,string reason)
    {
        string boundary=e.Config.Routes?"physical IPv4 leaf route preview; routing readiness requires confirmed inventory and reciprocal topology":e.Config.Adjacency?"physical LAN Hello adjacency; DIS/LSP synchronization/SPF/routes pending":"physical discovery only; adjacency/LSP synchronization/routes pending";
        string text=$"%ISIS-5-WIRE_HELLO: L{e.Config.Level} peer {p.SystemId} on {e.Config.Port}: {reason}; {boundary}";
        TopologyIsisRouting.RecordWire(t,e.Config.Router,text);
    }
    private static void ObserveState(NetworkTopologyData t,Endpoint e,Peer p)
    {
        bool up=e.Config.Adjacency&&p.ListsUs&&p.ConfirmationSent;
        if(up==p.Up)return;
        p.Up=up;Log(t,e,p,up?"UP-IIH: mutual LAN Hello confirmation":"INIT: remote no longer confirms our SNPA");
    }
    private static void Clear(NetworkTopologyData t,Endpoint e,string reason){if(States.TryGetValue(t,out var runtime))LocalWithdraw(t,runtime,e,reason);LeafClear(t,e,reason);foreach(var p in e.Peers.Values)Log(t,e,p,"lost: "+reason);e.Peers.Clear();}
    private static void Expire(NetworkTopologyData t,Runtime r,Endpoint e){foreach(var p in e.Peers.Values.Where(p=>r.Clock()-p.Last>=p.Hold).ToArray()){Log(t,e,p,"hold expired");e.Peers.Remove(p.SystemId);}}
    internal static void Poll(NetworkTopologyData t)
    {
        var blocked=new List<string>();var configs=Configs(t,blocked).ToArray();if(configs.Length==0&&blocked.Count==0&&!States.TryGetValue(t,out _))return;
        var r=States.GetOrCreateValue(t);r.Blocked=blocked.ToArray();var active=configs.ToDictionary(Key);
        foreach(var old in r.Endpoints.ToArray())if(!active.TryGetValue(old.Key,out var c)||c!=old.Value.Config){Clear(t,old.Value,"interface, bridge or IS-IS settings changed");r.Endpoints.Remove(old.Key);}
        foreach(var c in configs)if(!r.Endpoints.ContainsKey(Key(c)))r.Endpoints[Key(c)]=new(c);
        foreach(var c in configs)
        {
            var e=r.Endpoints[Key(c)];Expire(t,r,e);DatabasePoll(t,r,e);LocalPoll(t,r,e);LeafPoll(t,r,e);
            if(r.Clock()<e.Next)continue;e.Next=r.Clock()+c.Interval;
            var h=new IsisLanHello(c.Level,c.Circuit,c.SystemId,c.Hold,new[]{c.Area},c.Adjacency?e.Peers.Values.OrderBy(p=>p.Mac).Select(p=>Convert.FromHexString(p.Mac)).DistinctBy(Convert.ToHexString).ToArray():Array.Empty<byte[]>(),c.Address==0?Array.Empty<uint>():new[]{c.Address});
            if(c.Database&&e.Db.LanId.Length==14)h=h with{LanId=e.Db.LanId};
            if(TopologyCloudBridge.SendIsis(t,c.Cloud,c.Router,c.Port,TopologyIsisHelloWire.Frame(TopologyCloudDhcpWire.Mac(c.Mac),h)))
            {
                e.Sent++;
                // A later received Hello must still confirm us before local UP-IIH.
                if(c.Adjacency)foreach(var peer in e.Peers.Values)peer.ConfirmationSent=true;
            }
        }
    }
    internal static void Receive(NetworkTopologyData t,TopologyDevice cloud,TopologyEthernetFrames.Delivery d)
    {
        if(!cloud.Cli.Cloud.IsisHelloPreview||!States.TryGetValue(t,out var r)||d.Frame.Length<17)return;
        var f=d.Frame;if(f[14]!=0xfe||f[15]!=0xfe||f[16]!=3)return;
        foreach(var e in r.Endpoints.Values.Where(e=>e.Config.Cloud==cloud&&e.Config.Router==d.Device&&e.Config.Port==d.Port).ToArray())
        {
            var c=e.Config;if(!f.AsSpan(0,6).SequenceEqual(TopologyIsisHelloWire.Destination(c.Level)))continue;
            // LSP/SNP processing is a separate stage. Do not classify normal
            // synchronization traffic from an Up FRR neighbor as malformed IIH.
            if(f.Length>24&&f[17]==0x83&&f[21] is 18 or 20 or 24 or 25 or 26 or 27){DatabaseReceive(t,r,e,f);continue;}
            var h=TopologyIsisHelloWire.Decode(f,out string error);
            if(h==null){e.Dropped++;e.Last=error;continue;}
            if(h.SystemId==c.SystemId||t.Devices.Any(x=>x.Cli.Running.Keys.Any(p=>TopologyCloudDhcpWire.Mac(x.MacAddressFor(p)).AsSpan().SequenceEqual(f.AsSpan(6,6)))))continue;
            if(c.Level==1&&!h.Areas.Contains(c.Area,StringComparer.OrdinalIgnoreCase)){e.Dropped++;e.Last="L1 area mismatch";continue;}
            Expire(t,r,e);string mac=Convert.ToHexString(f.AsSpan(6,6));
            if((f[6]&1)!=0||mac=="000000000000"){e.Dropped++;e.Last="Invalid source SNPA";continue;}
            if(c.Adjacency&&e.Peers.Values.Any(p=>p.Mac==mac&&p.SystemId!=h.SystemId)){e.Dropped++;e.Last="Source SNPA already belongs to another system ID";continue;}
            if(!e.Peers.TryGetValue(h.SystemId,out var peer))
            {
                if(e.Peers.Count>=64){e.Dropped++;e.Last="Physical peer limit 64 reached";continue;}
                e.Peers[h.SystemId]=peer=new(){SystemId=h.SystemId,Mac=mac};Log(t,e,peer,"discovered");
            }
            else if(peer.Mac!=mac){e.Dropped++;e.Last="Duplicate system ID with different source MAC";continue;}
            peer.Last=r.Clock();peer.Hold=h.Hold;peer.Priority=h.Priority;peer.LanId=h.LanId;peer.Addresses=h.Addresses;peer.ListsUs=h.Neighbors.Any(n=>n.AsSpan().SequenceEqual(TopologyCloudDhcpWire.Mac(c.Mac)));e.Received++;e.Last="Compatible physical LAN IIH received";ObserveState(t,e,peer);DatabaseState(t,r,e);
        }
    }
    internal static void Disconnect(NetworkTopologyData t,TopologyDevice cloud){if(!States.TryGetValue(t,out var r))return;foreach(var e in r.Endpoints.Values.Where(e=>e.Config.Cloud==cloud).ToArray()){Clear(t,e,"bridge disconnected");r.Endpoints.Remove(Key(e.Config));}}
    private static IEnumerable<(Endpoint Endpoint, double Now)> DisplayEndpoints(NetworkTopologyData t, TopologyDevice router)
    {
        if (!States.TryGetValue(t, out var runtime)) yield break;
        var valid = Configs(t, new List<string>()).ToHashSet();
        double now = runtime.Clock();
        foreach (var endpoint in runtime.Endpoints.Values)
            if (endpoint.Config.Router == router && valid.Contains(endpoint.Config))
                yield return (endpoint, now);
    }

    internal static IEnumerable<(string Id, string Level, string Port, uint Address, string State)> DisplayNeighbors(
        NetworkTopologyData topology, TopologyDevice router)
    {
        foreach (var (endpoint, now) in DisplayEndpoints(topology, router))
        {
            if (!endpoint.Config.Adjacency) continue;
            foreach (var peer in endpoint.Peers.Values.Where(p => p.Last + p.Hold > now))
                yield return (peer.SystemId, "L" + endpoint.Config.Level, endpoint.Config.Port,
                    peer.Addresses.FirstOrDefault(), peer.Up ? "UP" : "INIT");
        }
    }

    internal static IEnumerable<(string Level, string Port, IsisLspEntry Entry, byte Flags, bool LanPseudonode)> DisplayDatabase(
        NetworkTopologyData topology, TopologyDevice router)
    {
        foreach (var (endpoint, now) in DisplayEndpoints(topology, router))
        {
            string level = "L" + endpoint.Config.Level;
            string port = endpoint.Config.Port;
            if (endpoint.Local.Entry is { } own && endpoint.Local.Pdu is { } pdu && endpoint.Local.Created + own.Lifetime > now)
                yield return (level, port, WithRemainingLife(own, endpoint.Local.Created + own.Lifetime, now), pdu[26], false);
            foreach (var lsp in endpoint.Db.Lsps.Values.Where(lsp => lsp.Purged ? now < lsp.RemoveAt : now < lsp.Expires))
                yield return (level, port, WithRemainingLife(lsp.Entry, lsp.Expires, now), lsp.Bytes[26],
                    !lsp.Purged && lsp.Entry.Id == endpoint.Db.LanId + "00");
        }
    }

    private static IsisLspEntry WithRemainingLife(IsisLspEntry entry, double expires, double now) =>
        entry with { Lifetime = entry.Lifetime == 0 ? (ushort)0 : (ushort)Math.Ceiling(expires - now) };

    internal static string Diagnostics(NetworkTopologyData t,TopologyDevice? router=null)
    {
        var lines=new List<string>{"IS-IS wire: LAN Hello discovery only (802.3 / LLC FE-FE-03). No established physical adjacency, DIS election, LSP/SNP synchronization or route exchange. Sent Hellos omit neighbor confirmation. Max 64 peers per interface/level. IPv4 profile; no P2P or authentication."};
        if(TopologyCloudBridge.IsisClouds(t).Any(c=>c.Cli.Cloud.IsisLanAdjacencyPreview))
            lines[0]="IS-IS wire: LAN Hello discovery and optional adjacency confirmation (802.3 / LLC FE-FE-03). UP-IIH means mutual LAN Hello confirmation only. No DIS operation, LSP/SNP database synchronization, SPF or route exchange. Max 64 peers per interface/level. IPv4 profile; no P2P or authentication.";
        if(TopologyCloudBridge.IsisClouds(t).Any(c=>c.Cli.Cloud.IsisHelloPreview&&c.Cli.Cloud.IsisLanAdjacencyPreview&&c.Cli.Cloud.IsisDatabasePreview))
            lines[0]="IS-IS wire: LAN adjacency and remote-DIS database acquisition preview. UP-IIH is Hello confirmation only. Remote LSP receive and CSNP/PSNP requests enabled; local DIS/LSP origination, flooding, SPF and route exchange pending.";
        if(TopologyCloudBridge.IsisClouds(t).Any(c=>c.Cli.Cloud.IsisHelloPreview&&c.Cli.Cloud.IsisLanAdjacencyPreview&&c.Cli.Cloud.IsisDatabasePreview&&c.Cli.Cloud.IsisLspPreview))
            lines[0]="IS-IS wire: remote-DIS acquisition and local topology LSP exchange preview. Local overload forced; no IP prefix advertisements, transit flooding, local DIS, SPF or physical routes. UP-IIH is Hello confirmation only; DIS inventory confirmation is not full LSDB synchronization.";
        if(TopologyCloudBridge.IsisClouds(t).Any(c=>c.Cli.Cloud.IsisHelloPreview&&c.Cli.Cloud.IsisLanAdjacencyPreview&&c.Cli.Cloud.IsisDatabasePreview&&c.Cli.Cloud.IsisLspPreview&&c.Cli.Cloud.IsisRoutePreview))
            lines[0]="IS-IS wire: IPv4 leaf route exchange preview; plain remote-DIS prefixes on two-router LANs; direct DIS default also supported with additional LAN peers or LSPs; selected passive prefixes and filtered internal EIGRP/OSPF exports. Overload forced; no transit SPF, local DIS, other redistribution or fragmented LSP support. UP-IIH/CSNP confirmation alone is not routing readiness.";
        if(!States.TryGetValue(t,out var r)){lines.Add("Disabled or bridge not connected.");return string.Join("\n",lines);}
        lines.AddRange(r.Blocked);
        foreach(var e in r.Endpoints.Values.Where(e=>router==null||e.Config.Router==router))
        {
            Expire(t,r,e);var c=e.Config;lines.Add($"{c.Cloud.Name}/{c.Router.DisplayHostname}/{c.Port} L{c.Level}: system {c.SystemId}, area {c.Area}, Hello {c.Interval}s hold {c.Hold}s; peers {e.Peers.Count}; sent {e.Sent}, received {e.Received}, dropped {e.Dropped}; ignored LSP/SNP {e.Ignored}; mode {(c.Adjacency?"LAN adjacency confirmation":"discovery only")}; {e.Last}");
            foreach(var p in e.Peers.Values.OrderBy(p=>p.SystemId))lines.Add($"  {p.SystemId} {(c.Adjacency?(p.Up?"UP-IIH":"INIT"):"HELLO")} SNPA {p.Mac}; hold {Math.Max(0,(int)Math.Ceiling(p.Hold-(r.Clock()-p.Last)))}s; remote lists our SNPA {p.ListsUs}; {(c.Adjacency?$"local confirmation sent {p.ConfirmationSent}; database sync {(c.Database?"acquisition preview":"pending")}":"discovery only")}");
            if(c.Database)foreach(var peer in e.Peers.Values.OrderBy(p=>p.SystemId))lines.Add($"    Remote DIS fields: {peer.SystemId} priority {peer.Priority}, LAN ID {peer.LanId}");
            lines.AddRange(DatabaseDiagnostics(t,r,e));lines.AddRange(LocalDiagnostics(r,e));lines.AddRange(LeafDiagnostics(t,r,e));
        }
        if(r.Endpoints.Count==0)lines.Add("No eligible physical LAN Hello interfaces.");return string.Join("\n",lines);
    }
}

internal static partial class TopologyIsisRouting
{
    internal static void RecordWire(NetworkTopologyData t,TopologyDevice d,string text)
    {
        var state=Observed.GetOrCreateValue(t);string stamp=DateTime.Now.ToString("MMM d HH:mm:ss.fff",System.Globalization.CultureInfo.InvariantCulture);
        state.Logs.Add((++state.Sequence,d.Id,"*"+stamp+": "+text));if(state.Logs.Count>2000)state.Logs.RemoveRange(0,state.Logs.Count-2000);
        ProtocolEventJournal.Record(t,d,"IS-IS",text);TopologySyslog.Emit(t,d,text);
    }
}
