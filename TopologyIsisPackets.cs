using System.Net;
using System.Net.Sockets;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Diagnostics;
using System.Runtime.CompilerServices;

namespace CertExamStudio_V2._0;

// Internal encoded-PDU transport only. No Cloud/Npcap send or receive calls.
internal static class IsisPacketCodec
{
    internal sealed record Hello(string System,ushort Hold,byte State,uint Circuit,string Neighbor,uint NeighborCircuit,uint Address,string Area,int Level);
    internal static byte[] HelloPdu(string system,ushort hold,byte state,uint circuit,string neighbor,uint neighborCircuit,string area="490001",uint address=0x0a000001,int level=2)
    {
        var p=new List<byte>{0x83,20,1,0,17,1,0,3,(byte)level};p.AddRange(Convert.FromHexString(system));p.Add((byte)(hold>>8));p.Add((byte)hold);p.AddRange(new byte[3]);
        var areaBytes=Convert.FromHexString(area);p.Add(1);p.Add((byte)(areaBytes.Length+1));p.Add((byte)areaBytes.Length);p.AddRange(areaBytes);
        p.AddRange(new byte[]{132,4,(byte)(address>>24),(byte)(address>>16),(byte)(address>>8),(byte)address});
        p.AddRange(new byte[]{129,1,0xcc,240,(byte)(neighbor.Length==0?5:15),state});Put32(p,circuit);
        if(neighbor.Length>0){p.AddRange(Convert.FromHexString(neighbor));Put32(p,neighborCircuit);}
        p[17]=(byte)(p.Count>>8);p[18]=(byte)p.Count;p[19]=(byte)circuit;return p.ToArray();
    }
    internal static Hello? DecodeHello(byte[] p,bool allowAuth=false)
    {
        if(p.Length<30||p.Length>1490||p[0]!=0x83||p[1]!=20||p[2]!=1||p[3]!=0||p[4]!=17||p[5]!=1||p[6]!=0||p[7]!=3||p[8] is not (1 or 2)||((p[17]<<8)|p[18])!=p.Length)return null;
        string id=Convert.ToHexString(p.AsSpan(9,6));ushort hold=(ushort)((p[15]<<8)|p[16]);if(hold==0||id is "000000000000" or "FFFFFFFFFFFF")return null;
        Hello? h=null;bool ipv4=false;string area="";uint address=0;
        for(int at=20;at<p.Length;){if(at+2>p.Length)return null;int k=p[at++],n=p[at++];if(at+n>p.Length)return null;
            if(k==10&&!allowAuth)return null;
            if(k==1){if(area.Length!=0||n<2||p[at]<1||p[at]>13||p[at]+1!=n)return null;area=Convert.ToHexString(p.AsSpan(at+1,n-1));}
            if(k==132){if(address!=0||n!=4)return null;address=IsisDatabaseCodec.U32(p,at);if(!IsisLeafCodec.Unicast(address))return null;}
            if(k==129){if(n!=1||p[at]!=0xcc)return null;ipv4=true;}
            if(k==240){if(h!=null||n is not(5 or 15)||p[at]>2)return null;uint circuit=IsisDatabaseCodec.U32(p,at+1);if(circuit==0)return null;
                h=new(id,hold,p[at],circuit,n==15?Convert.ToHexString(p.AsSpan(at+5,6)):"",n==15?IsisDatabaseCodec.U32(p,at+11):0,0,"",p[8]);}
            at+=n;
        }
        return ipv4&&area.Length>0&&address!=0&&h!=null?h with {Address=address,Area=area}:null;
    }
    internal static void Put32(List<byte> p,uint v)=>p.AddRange(new[]{(byte)(v>>24),(byte)(v>>16),(byte)(v>>8),(byte)v});
    internal static byte[] Frame(byte[] p,int level=2)
    {
        var f=new byte[Math.Max(60,p.Length+17)];TopologyIsisHelloWire.Destination(level).CopyTo(f,0);f[6]=2;f[11]=1;
        CloudEthernetWire.W16(f,12,p.Length+3);f[14]=f[15]=0xfe;f[16]=3;p.CopyTo(f,17);return f;
    }
    internal static byte[] Lsp(string system,uint sequence,int lifetime,bool overload,IEnumerable<(string Id,int Metric)> links,IsisLeafPrefix[] prefixes,string area="490001",byte pseudonode=0,int level=2,bool attached=false,IsisIpv6Prefix[]? ipv6Prefixes=null,byte fragment=0)
    {
        var p=new List<byte>{0x83,27,1,0,(byte)(level==1?18:20),1,0,3,0,0,(byte)(lifetime>>8),(byte)lifetime};p.AddRange(Convert.FromHexString(system));p.Add(pseudonode);p.Add(fragment);Put32(p,sequence);p.AddRange(new byte[]{0,0,(byte)(3|(overload?4:0)|(attached?16:0)),129,(byte)(ipv6Prefixes==null?1:2),0xcc});
        if(ipv6Prefixes!=null)p.Add(0x8e);
        var aBytes=Convert.FromHexString(area);p.Add(1);p.Add((byte)(aBytes.Length+1));p.Add((byte)aBytes.Length);p.AddRange(aBytes);
        foreach(var chunk in links.OrderBy(x=>x.Id,StringComparer.Ordinal).Chunk(23))
        {p.Add(22);p.Add((byte)(chunk.Length*11));foreach(var link in chunk){p.AddRange(Convert.FromHexString(link.Id.Length==12?link.Id+"00":link.Id));p.Add((byte)(link.Metric>>16));p.Add((byte)(link.Metric>>8));p.Add((byte)link.Metric);p.Add(0);}}
        p.AddRange(IsisLeafCodec.EncodePrefixes(prefixes));
        if(ipv6Prefixes!=null)p.AddRange(IsisLeafCodec.EncodeIpv6Prefixes(ipv6Prefixes));
        if(p.Count>1490)throw new ArgumentException("Single-fragment PDU limit exceeded");
        p[8]=(byte)(p.Count>>8);p[9]=(byte)p.Count;
        var bytes=p.ToArray();SetLspChecksum(bytes);return bytes;
    }
    internal static void SetLspChecksum(byte[] bytes)
    {
        bytes[24]=bytes[25]=0;
        int a=0,b=0;
        foreach(byte value in bytes.AsSpan(12)){a=(a+value)%255;b=(b+a)%255;}
        int x=((bytes.Length-25)*a-b)%255;if(x<=0)x+=255;
        int y=510-a-x;if(y>255)y-=255;
        bytes[24]=(byte)x;bytes[25]=(byte)y;
    }
    internal static byte[] Snp(string system,bool complete,IEnumerable<IsisLspEntry> entries,int level=2)
    {
        var p=new List<byte>{0x83,(byte)(complete?33:17),1,0,(byte)(complete?(level==1?24:25):(level==1?26:27)),1,0,3,0,0};p.AddRange(Convert.FromHexString(system));p.Add(0);
        if(complete){p.AddRange(new byte[8]);p.AddRange(Enumerable.Repeat((byte)255,8));}
        foreach(var chunk in entries.OrderBy(x=>x.Id,StringComparer.Ordinal).Chunk(15))
        {p.Add(9);p.Add((byte)(chunk.Length*16));foreach(var e in chunk){p.Add((byte)(e.Lifetime>>8));p.Add((byte)e.Lifetime);p.AddRange(Convert.FromHexString(e.Id));Put32(p,e.Sequence);p.Add((byte)(e.Checksum>>8));p.Add((byte)e.Checksum);}}
        p[8]=(byte)(p.Count>>8);p[9]=(byte)p.Count;return p.ToArray();
    }
}

internal static partial class TopologyIsisRouting
{
    // Keep a full CSNP within 1490 bytes even with a maximum-length text authentication TLV.
    private const int PacketDatabaseLimit = 74;
    private const int PacketPrefixesPerFragment = 64;

    private sealed class PacketEntry(byte[] p,double now)
    {
        internal byte[] Pdu=p;
        internal IsisLspEntry Entry=IsisDatabaseCodec.Decode(IsisPacketCodec.Frame(p,p[4]==18?1:2),p[4]==18?1:2,out _,allowAuth:true)!.Entries.Single();
        internal double Expires=now+((p[10]<<8)|p[11]),Remove=now+60;
        internal bool Purged=>Entry.Lifetime==0;
        internal IsisLspEntry At(double now)=>Entry with {Lifetime=(ushort)(Purged?0:Math.Clamp((int)Math.Ceiling(Expires-now),0,65535))};
        internal byte[] Bytes(double now){var p=Pdu.ToArray();var life=At(now).Lifetime;p[10]=(byte)(life>>8);p[11]=(byte)life;return p;}
    }
    private sealed class PacketPeer
    {
        internal byte State=2;internal double Expires,NextHello,NextCsnp;internal uint RemoteCircuit,NextHop;internal byte Priority;
        internal readonly Dictionary<string,(PacketEntry Entry,double Next)> Pending=new();
    }
    private sealed class PacketNode(TopologyDevice d,string system,string area,int level,string tag,string vrf)
    {
        internal readonly string Vrf=vrf;
        internal string Tag=tag;
        internal TopologyIsisSettings Settings => Device.Cli.RoutingFeatures.FindIsisProcess(Tag)!;
        internal int Level=level;
        internal string LevelName=>"L"+Level;
        internal string Area=area;
        internal string SequenceKey(string id)=>PacketNodeKey(Device.Id,Level,Tag)+"|"+Vrf.ToUpperInvariant()+"|"+id;
        internal TopologyDevice Device=d;internal string System=system,Signature="";
        internal int Generation=d.PowerGeneration;internal double NextRefresh;
        internal readonly Dictionary<string,PacketEntry> Db=new();
        internal readonly Dictionary<string,PacketPeer> Peers=new();
        internal readonly Dictionary<string,(string Signature,double Refresh)> LanOrigins=new();
    }
    private sealed record PacketLink(PacketNode From,string Port,PacketNode To,string Remote,uint Hop,int Metric,uint Circuit,uint RemoteCircuit,bool Lan)
    {internal string Key=>Port+"|"+To.System+"|"+Remote;}
    private sealed record PacketDelivery(PacketLink Link,byte[] Pdu,string Kind);
    private sealed class PacketRuntime
    {
        internal bool? ModeOverride;
        internal bool Busy;internal string Blocked="";
        internal string ProfileBlock="";
        internal Dictionary<(TopologyDevice Device,string Tag),string> ProcessBlocks=new();
        internal TopologyDevice? ProfileBlockDevice;
        internal Func<double> Clock=()=>Stopwatch.GetTimestamp()/(double)Stopwatch.Frequency;
        internal int Lifetime=1200,Refresh=900;
        internal readonly Dictionary<string,PacketNode> Nodes=new();
        internal readonly Dictionary<string,uint> Sequences=new();
        internal readonly Dictionary<string,string> Faults=new();
        internal readonly Queue<PacketDelivery> Queue=new();
        internal long Sent,Accepted,Rejected,Dropped,Retries,Requests,Expired;
    }
    private static readonly ConditionalWeakTable<NetworkTopologyData,PacketRuntime> PacketStates=new();
    internal static bool PacketEnabled(NetworkTopologyData t)
    {
        if(PacketStates.TryGetValue(t,out var runtime)&&runtime.ModeOverride is bool enabled)return enabled;
        return t.Devices.Any(device=>device.PoweredOn&&!device.Cli.IsBooting&&
            (device.Cli.RoutingFeatures.AdditionalIsisProcesses.Count>0||device.Cli.RoutingFeatures.Isis.Vrf.Length>0||
             device.Cli.RoutingFeatures.Isis.Enabled&&Ipv6RoutingEnabled(device)&&
             device.Cli.Running.Values.Any(port=>port.IsisEnabled&&port.IsisIpv6Enabled)));
    }
    internal static void PacketClock(NetworkTopologyData t,Func<double> clock){PacketStates.GetOrCreateValue(t).Clock=clock;}
    internal static string PacketMode(NetworkTopologyData t,bool enabled)
    {
        var r=PacketStates.GetOrCreateValue(t);r.ModeOverride=enabled;r.Lifetime=1200;r.Refresh=900;r.Sent=r.Accepted=r.Rejected=r.Dropped=r.Retries=r.Requests=r.Expired=0;r.Sequences.Clear();r.Nodes.Clear();r.Queue.Clear();r.Faults.Clear();r.Blocked="";r.ProfileBlock="";r.ProcessBlocks.Clear();r.ProfileBlockDevice=null;
        if(enabled)PacketTick(t);
        return enabled?"Internal IS-IS packet simulation enabled: IPv4/IPv6 L1/L2 wide/P2P+LAN; per-router received LSDB SPF. "+r.Blocked:"Internal IS-IS packet simulation disabled; topology model restored.";
    }
    internal static string PacketFault(NetworkTopologyData t,TopologyDevice d,string port,string kind,string action)
    {
        if(!PacketEnabled(t)||!d.Cli.Running.ContainsKey(port)||kind is not("iih" or "lsp" or "csnp" or "psnp")||action is not("drop" or "corrupt" or "none"))return "% Enable packet simulation and specify an existing interface, iih/lsp/csnp/psnp, and drop/corrupt/none.";
        var r=PacketStates.GetOrCreateValue(t);string key=d.Id+"|"+port+"|"+kind;
        if(action!="none"&&r.Faults.Count>=256&&!r.Faults.ContainsKey(key))return "% Simulator fault limit 256 reached.";
        if(action=="none")r.Faults.Remove(key);else r.Faults[key]=action;
        return "Simulator packet fault "+port+" "+kind+" "+action;
    }
    internal static string PacketTimers(NetworkTopologyData t,int life,int refresh)
    {
        if(!PacketEnabled(t)||life<10||life>65535||refresh<1||refresh>=life)return "% Simulator lifetime must be 10..65535 and refresh 1..lifetime-1.";
        var r=PacketStates.GetOrCreateValue(t);r.Lifetime=life;r.Refresh=refresh;foreach(var n in r.Nodes.Values)
        {
            n.Signature="";
            foreach(string id in n.LanOrigins.Keys.ToArray())
                n.LanOrigins[id]=(n.LanOrigins[id].Signature,0);
        }
        return "Simulator LSP timers updated.";
    }
    private static string DeviceLabel(TopologyDevice device) => device.Name==device.DisplayHostname
        ? device.Name : $"{device.Name} (CLI: {device.DisplayHostname})";

    private static string PacketProfile(NetworkTopologyData t,out TopologyDevice? source, Dictionary<(TopologyDevice Device,string Tag),string> processBlocks)
    {
        var all=t.Devices.Where(d=>d.PoweredOn&&!d.Cli.IsBooting&&d.Cli.RoutingFeatures.Isis.Enabled).ToArray();
        source=all.FirstOrDefault();
        if(all.Length>64)return "Blocked: maximum 64 packet routers.";
        foreach(var d in all)
        foreach(var s in d.Cli.RoutingFeatures.IsisProcesses())
        {
            source=d;
            string problem = Validate(d,s,out _);
            if (problem.Length!=0)
            {
                if(d.Cli.RoutingFeatures.AdditionalIsisProcesses.Count==0)return problem;
                processBlocks[(d,s.Tag)]=problem;
                continue;
            }
        }
        return "";

        static string Validate(TopologyDevice d,TopologyIsisSettings s,out RouterInfo info)
        {
            info=new();
            if(d.Kind is not ("Router" or "Layer3Switch"))
                return $"Blocked: {DeviceLabel(d)} must be a router or Layer 3 switch.";
            if(!Info(d,out info,s))
                return $"Blocked: {DeviceLabel(d)} requires a valid IS-IS NET.";
            if(!s.WideMetrics)
                return $"Blocked: {DeviceLabel(d)} requires IS-IS wide metrics.";
            if(d.Kind=="Layer3Switch"&&!d.Cli.IpRouting)
                return $"Blocked: {DeviceLabel(d)} requires Layer 3 switch IP routing.";
            foreach(var p in d.Cli.Running.Where(x=>x.Value.IsisEnabled&&
                d.Cli.RoutingFeatures.BoundIsisTag(x.Value.IsisProcessTag).Equals(s.Tag,StringComparison.OrdinalIgnoreCase)))
            {
                foreach(string levelName in new[]{"L1","L2"})
                {
                    if(InterfaceMetric(d,p.Key,levelName) is <0 or >16777214||InterfaceMetric(d,p.Key,levelName,true) is <0 or >16777214)
                        return $"Blocked: {DeviceLabel(d)} {p.Key} ({levelName}) requires supported IS-IS wide metrics.";
                }
            }
            return "";
        }
    }
    private static string PacketNodeKey(string deviceId,int level,string tag)=>deviceId+"|"+level+"|"+tag.ToUpperInvariant();

    private static bool PacketPortLevel(PacketNode node,TopologyCliInterface port)
    {
        var levels=PortLevels(node.Device,port);
        return port.Vrf.Equals(node.Settings.Vrf,StringComparison.OrdinalIgnoreCase)&&node.Device.Cli.RoutingFeatures.BoundIsisTag(port.IsisProcessTag).Equals(node.Tag,StringComparison.OrdinalIgnoreCase)&&(node.Level==1?levels.L1:levels.L2);
    }

    private static List<PacketLink> PacketLinks(NetworkTopologyData t,PacketRuntime r)
    {
        var links=new List<PacketLink>();
        foreach(var n in r.Nodes.Values)
        foreach(var p in n.Device.Cli.Running.Where(x=>x.Value.IsisEnabled&&PacketPortLevel(n,x.Value)&&!Passive(n.Device,x.Key)&&!x.Key.StartsWith("Loopback",StringComparison.OrdinalIgnoreCase)&&PortUp(n.Device,x.Key,t,out _)))
        foreach(var ep in TopologyOspfBroadcast.Layer2Peers(n.Device,p.Key,t))
        {
            if(!ep.Device.Cli.Running.TryGetValue(ep.Port,out var c)||!c.IsisEnabled||!r.Nodes.TryGetValue(PacketNodeKey(ep.Device.Id,n.Level,ep.Device.Cli.RoutingFeatures.BoundIsisTag(c.IsisProcessTag)),out var other)||!PacketPortLevel(other,c)||!n.Settings.Vrf.Equals(other.Settings.Vrf,StringComparison.OrdinalIgnoreCase)||n.Level==1&&n.Area!=other.Area||Passive(other.Device,ep.Port)||!PortUp(other.Device,ep.Port,t,out _)||
                !TopologyStaticRouting.ParseIp(c.Address,out uint hop)||!TopologyStaticRouting.ParseIp(p.Value.Address,out uint ip)||!TopologyStaticRouting.ParseMask(c.Mask,out uint mask)||!TopologyStaticRouting.ParseMask(p.Value.Mask,out uint localMask)||mask!=localMask||(ip&mask)!=(hop&mask)||hop==ip)continue;
            uint Circuit(TopologyDevice d,string port)=>(uint)(Array.IndexOf(d.Cli.Running.Keys.OrderBy(x=>x,StringComparer.Ordinal).ToArray(),port)+1);
            if(c.IsisPointToPoint!=p.Value.IsisPointToPoint)continue;
            uint local=Circuit(n.Device,p.Key), remote=Circuit(other.Device,ep.Port);
            if(!c.IsisPointToPoint&&(local>255||remote>255)){r.Blocked="Blocked: LAN circuit ID exceeds 255.";return new();}
            links.Add(new(n,p.Key,other,ep.Port,hop,InterfaceMetric(n.Device,p.Key,n.LevelName),local,remote,!c.IsisPointToPoint));
        }
        if(links.Where(l=>!l.Lan).GroupBy(l=>(l.From.Device.Id,l.Port,l.From.Level)).Any(g=>g.Count()>1)){r.Blocked="Blocked: a point-to-point interface has multiple peers.";return new();}
        if(links.Count>256){r.Blocked="Blocked: maximum 256 directed packet links.";return new();}return links;
    }
    private static (TopologyDevice? Device,string Reason) PacketDuplicateSystem(
        IEnumerable<PacketNode> nodes,List<PacketLink> links)
    {
        var peers=links.ToLookup(link=>link.From,link=>link.To);
        var visited=new HashSet<PacketNode>();
        foreach(var root in nodes)
        {
            if(!visited.Add(root))continue;
            var owners=new Dictionary<string,PacketNode>();
            var pending=new Queue<PacketNode>();
            pending.Enqueue(root);
            while(pending.TryDequeue(out var node))
            {
                if(owners.TryGetValue(node.System,out var owner))
                    return (node.Device,$"Blocked: duplicate IS-IS system ID {node.System} on {DeviceLabel(owner.Device)} and {DeviceLabel(node.Device)}. Configure unique NETs.");
                owners.Add(node.System,node);
                foreach(var peer in peers[node])
                    if(visited.Add(peer))pending.Enqueue(peer);
            }
        }
        return (null,"");
    }

    private static PacketPeer Peer(PacketLink link)=>link.From.Peers.TryGetValue(link.Key,out var p)?p:link.From.Peers[link.Key]=new();
    private static bool PacketUp(PacketLink link,double now)=>Peer(link).State==0&&Peer(link).Expires>now;
    private static void PacketEvent(NetworkTopologyData t,PacketNode n,string detail)=>ProtocolEventJournal.Record(t,n.Device,"IS-IS","PACKET_SIM "+detail);
    private static void PacketAdj(NetworkTopologyData t,PacketLink l,byte state,string reason)
    {
        var p=Peer(l);byte old=p.State;p.State=state;if(old==state)return;
        PacketEvent(t,l.From,$"IIH adjacency {l.To.Device.DisplayHostname}/{l.Port} {(state==0?"UP":state==1?"INIT":"DOWN")}; {reason}");
        if((old==0||state==0)&&l.From.Settings.LogAdjacency)
        {
            string msg=$"%CLNS-5-ADJCHANGE: ISIS: Adjacency to {l.To.Device.DisplayHostname} ({l.Port}) {(state==0?"Up":"Down")}, {reason} (internal packet simulation)";
            TopologySyslog.Emit(t,l.From.Device,msg);var logs=Observed.GetValue(t,_=>new());logs.Logs.Add((++logs.Sequence,l.From.Device.Id,msg));if(logs.Logs.Count>2000)logs.Logs.RemoveRange(0,logs.Logs.Count-2000);
        }
        p.NextHello=0;if(state!=0)p.Pending.Clear();else p.NextCsnp=0;
    }
    private static string PacketSummary(string kind,byte[] bytes,int level)
    {
        if(kind=="iih")
        {
            if(bytes.Length>4&&bytes[4] is 15 or 16)
            {
                var lan=TopologyIsisHelloWire.Decode(IsisPacketCodec.Frame(bytes,level),out _,allowAuth:true);
                return lan==null?"invalid LAN IIH":$"L{level} LAN IIH system {lan.SystemId}; priority {lan.Priority}; LAN ID {lan.LanId}; hold {lan.Hold}s; neighbors {lan.Neighbors.Length}";
            }
            var h=IsisPacketCodec.DecodeHello(bytes,allowAuth:true);return h==null?"invalid IIH":$"system {h.System}; state {h.State}; circuit {h.Circuit}; neighbor {h.Neighbor}; hold {h.Hold}s; IPv4 {TopologyStaticRouting.Format(h.Address)}";}
        var p=IsisDatabaseCodec.Decode(IsisPacketCodec.Frame(bytes,level),level,out string error,allowAuth:true);
        return p==null?"decoder reject: "+error:p.Type is 18 or 20?$"LSP {p.Entries[0].Id}; seq {p.Entries[0].Sequence:X8}; checksum {p.Entries[0].Checksum:X4} valid; lifetime {p.Entries[0].Lifetime}s":$"source {p.Source}; entries {p.Entries.Length}";
    }
    private static bool HasAuthTlv(byte[] pdu)
    {
        for(int i=pdu[1];i+2<=pdu.Length;i+=2+pdu[i+1])
            if(pdu[i]==10)return true;
        return false;
    }
    private static void PacketSend(NetworkTopologyData t,PacketRuntime r,PacketLink link,string kind,byte[] pdu)
    {
        var device=link.From.Device;
        bool database=kind!="iih";
        if(kind!="lsp")
        {
            var authenticated=TopologyIsisAuthentication.Protect(device,link.Port,link.From.LevelName,database,pdu,link.From.Settings);
            if(authenticated==null){r.Dropped++;return;}
            pdu=authenticated;
        }
        if(r.Queue.Count>=8192){r.Dropped++;return;}
        r.Sent++;string fault=r.Faults.GetValueOrDefault(link.From.Device.Id+"|"+link.Port+"|"+kind,"");
        var bytes=pdu.ToArray();if(fault=="corrupt"&&bytes.Length>0)bytes[^1]^=0x80;
        string desc=$"internal encoded {kind.ToUpperInvariant()} PDU {bytes.Length} bytes; {(fault.Length==0?"TX":fault.ToUpperInvariant())}; {PacketSummary(kind,bytes,link.From.Level)}; {(TopologyIsisAuthentication.HasPacketAuthentication(device,link.Port,link.From.LevelName,database)||kind=="lsp"&&HasAuthTlv(bytes)?"PDU bytes omitted":$"hex {Convert.ToHexString(bytes)}")}";
        SimulatedSpanJournal.Observe(t,link.From.Device,link.Port,link.To.Device,link.Remote,"IS-IS",link.From.Device.Cli.Running[link.Port].Address,link.To.Device.Cli.Running[link.Remote].Address,desc);
        if(fault=="drop"){r.Dropped++;return;}r.Queue.Enqueue(new(link,bytes,kind));
    }
    // Retransmission state belongs to an LSP identity/version on a circuit, not an obsolete byte snapshot.
    private static int PacketVersion(IsisLspEntry a,IsisLspEntry b)
    {
        int c=a.Sequence.CompareTo(b.Sequence);if(c!=0)return c;
        c=a.Checksum.CompareTo(b.Checksum);if(c!=0)return c;
        return (a.Lifetime==0).CompareTo(b.Lifetime==0);
    }
    private static void PacketQueueLsp(PacketLink link,PacketEntry entry)
    {
        var p=Peer(link);
        if(p.Pending.TryGetValue(entry.Entry.Id,out var prior)&&PacketVersion(prior.Entry.Entry,entry.Entry)>=0)return;
        p.Pending[entry.Entry.Id]=(entry,0);
    }
    private static byte[] PacketMac(PacketNode node,string port) =>
        Convert.FromHexString(new string(node.Device.MacAddressFor(port).Where(Uri.IsHexDigit).ToArray()));

    private static string PacketLanDis(PacketLink local,IEnumerable<PacketLink> links,double now)
    {
        var candidates=links.Where(l=>l.Lan&&l.From==local.From&&l.Port==local.Port&&PacketUp(l,now))
            .Select(l=>(Id:l.To.System+l.RemoteCircuit.ToString("X2"),Priority:(int)Peer(l).Priority,Mac:Convert.ToHexString(PacketMac(l.To,l.Remote))))
            .Append((Id:local.From.System+local.Circuit.ToString("X2"),Priority:LanPriority(local.From.Device,local.Port,local.From.LevelName),Mac:Convert.ToHexString(PacketMac(local.From,local.Port))));
        return candidates.OrderByDescending(c=>c.Priority).ThenByDescending(c=>c.Mac,StringComparer.Ordinal).First().Id;
    }

    private static void PacketLanOriginate(NetworkTopologyData t,PacketRuntime r,PacketNode node,List<PacketLink> links,double now)
    {
        var outgoing=links.Where(l=>l.From==node&&PacketUp(l,now)).ToArray();
        var owned=new HashSet<string>();
        foreach(var group in outgoing.Where(l=>l.Lan).GroupBy(l=>l.Port))
        {
            var local=group.First();
            string lanId=PacketLanDis(local,links,now);
            if(lanId[..12]!=node.System)continue;
            owned.Add(lanId);
            var members=group.Select(l=>l.To.System).Append(node.System).Distinct().OrderBy(x=>x,StringComparer.Ordinal).ToArray();
            string signature=string.Join("|",members);
            if(node.LanOrigins.TryGetValue(lanId,out var prior)&&prior.Signature==signature&&prior.Refresh>now&&node.Db.TryGetValue(lanId+"00",out var live)&&!live.Purged&&TopologyIsisAuthentication.Accepts(node.Device,"",node.LevelName,true,live.Pdu,send:true,process:node.Settings))continue;
            string sequenceKey=node.SequenceKey(lanId);
            uint sequence=r.Sequences.GetValueOrDefault(sequenceKey);
            if(sequence==uint.MaxValue||r.Sequences.Count>=512&&!r.Sequences.ContainsKey(sequenceKey)||node.Db.Count>=PacketDatabaseLimit&&!node.Db.ContainsKey(lanId+"00"))
            {r.Blocked="Blocked: pseudonode sequence or database limit reached.";return;}
            Info(node.Device,out var info,node.Settings);
            var pdu=TopologyIsisAuthentication.Protect(node.Device,"",node.LevelName,true,IsisPacketCodec.Lsp(node.System,sequence+1,r.Lifetime,false,members.Select(id=>(id,0)),Array.Empty<IsisLeafPrefix>(),info.Area,(byte)local.Circuit,node.Level),node.Settings);
            if(pdu==null)continue;
            var entry=new PacketEntry(pdu,now);
            r.Sequences[sequenceKey]=sequence+1;
            node.LanOrigins[lanId]=(signature,now+r.Refresh);
            node.Db[entry.Entry.Id]=entry;
            foreach(var link in outgoing)PacketQueueLsp(link,entry);
            PacketEvent(t,node,"LAN DIS ORIGIN "+entry.Entry.Id+" seq "+entry.Entry.Sequence.ToString("X8"));
        }
        foreach(string id in node.LanOrigins.Keys.Where(id=>!owned.Contains(id)).ToArray())
        {
            node.LanOrigins.Remove(id);
            if(!node.Db.TryGetValue(id+"00",out var current)||current.Purged)continue;
            byte[] bytes=current.Bytes(now);
            bytes[10]=bytes[11]=0;
            var purge=new PacketEntry(bytes,now);
            node.Db[purge.Entry.Id]=purge;
            foreach(var link in outgoing)PacketQueueLsp(link,purge);
            PacketEvent(t,node,"LAN DIS PURGE "+purge.Entry.Id);
        }
    }

    private static void PacketOriginate(NetworkTopologyData t,PacketRuntime r,PacketNode n,List<PacketLink> links,double now,bool force=false)
    {
        var outgoing=links.Where(l=>l.From==n&&PacketUp(l,now)).ToArray();
        var adj=outgoing.GroupBy(l=>l.Lan?PacketLanDis(l,links,now):l.To.System+"00").Select(g=>(Id:g.Key,Metric:g.Min(l=>l.Metric))).ToArray();
        var native=Prefixes(n.Device,t,n.LevelName,n.Tag,n.Settings.Vrf).Select(x=>new Advertisement(x.Network,x.Mask,x.Metric))
            .Concat(n.Settings.Vrf.Length==0?Imported(n.Device,t,n.LevelName,n.Settings):Array.Empty<Advertisement>());
        var prefixes=native.Select(x=>new IsisLeafPrefix(x.Network,x.Mask,(uint)x.Metric){External=x.External})
            .Concat(PacketInterlevel(n,r,links,now).Select(x=>new IsisLeafPrefix(x.Network,x.Mask,(uint)x.Metric){Down=n.Level==1,External=x.External}))
            .GroupBy(x=>(x.Network,x.Mask)).Select(g=>g.OrderBy(x=>x.Down).ThenBy(x=>x.Metric).ThenBy(x=>x.External).First())
            .OrderBy(x=>x.Network).ThenBy(x=>x.Mask).ToArray();
        var ipv6Advertisements = Ipv6Prefixes(n,t).Concat(PacketIpv6Interlevel(n,r,links,now))
            .Concat(ImportedIpv6(t, n))
            .GroupBy(prefix=>(prefix.Network,prefix.Length))
            .Select(group=>group.OrderBy(prefix=>prefix.External).ThenBy(prefix=>prefix.Down).ThenBy(prefix=>prefix.Metric).First())
            .OrderBy(p=>p.Network.ToString(),StringComparer.Ordinal).ThenBy(p=>p.Length).ToArray();
        bool attached=n.Level==1&&PacketAttached(n,r,links,now);
        if(prefixes.Length>2*PacketPrefixesPerFragment||adj.Length>32||prefixes.Any(p=>p.Mask==0||!IsisLeafCodec.Unicast(p.Network))){r.Blocked="Blocked: maximum 128 supported unicast prefixes and 32 links per node.";return;}
        string signature=string.Join(";",adj.OrderBy(x=>x.Id).Select(x=>x.Id+":"+x.Metric))+"|"+string.Join(";",prefixes)+"|"+n.Settings.Overload+"|"+n.Settings.Net+"|"+attached+"|"+string.Join(";",ipv6Advertisements.AsEnumerable());
        string sequenceKey=n.SequenceKey(n.System);
        if(r.Sequences.Count>=512&&!r.Sequences.ContainsKey(sequenceKey)){r.Blocked="Blocked: sequence history limit 512 reached; restart packet session.";return;}
        uint high=r.Sequences.GetValueOrDefault(sequenceKey);
        if(high==uint.MaxValue){r.Blocked="Blocked: LSP sequence exhausted; packet session restart required.";return;}
        if(!force&&n.Signature==signature&&now<n.NextRefresh&&n.Db.TryGetValue(n.System+"0000",out var local)&&
            !local.Purged&&TopologyIsisAuthentication.Accepts(n.Device,"",n.LevelName,true,local.Pdu,send:true,process:n.Settings))return;
        Info(n.Device,out var info,n.Settings);
        var originated = new List<(PacketEntry Entry, int Ipv4Count, int Ipv6Count)>();
        var overflow = prefixes.Skip(PacketPrefixesPerFragment).ToArray();
        try
        {
            for (byte fragment = 0; fragment < (overflow.Length == 0 ? 1 : 2); fragment++)
            {
                var ipv4 = fragment == 0 ? prefixes.Take(PacketPrefixesPerFragment).ToArray() : overflow;
                var ipv6 = fragment == 0 && ipv6Advertisements.Length != 0 ? ipv6Advertisements : null;
                var pdu = IsisPacketCodec.Lsp(n.System, high+1, r.Lifetime,
                    fragment == 0 && n.Settings.Overload,
                    fragment == 0 ? adj : Array.Empty<(string Id,int Metric)>(), ipv4, info.Area,
                    level:n.Level, attached:fragment == 0 && attached, ipv6Prefixes:ipv6, fragment:fragment);
                var signed = TopologyIsisAuthentication.Protect(n.Device, "", n.LevelName, true, pdu,n.Settings);
                if (signed == null) return;
                originated.Add((new PacketEntry(signed, now), ipv4.Length, ipv6?.Length ?? 0));
            }
            if (overflow.Length == 0 && n.Db.TryGetValue(n.System+"0001", out var obsolete) && !obsolete.Purged)
            {
                var pdu = IsisPacketCodec.Lsp(n.System, high+1, 0, false,
                    Array.Empty<(string Id,int Metric)>(), Array.Empty<IsisLeafPrefix>(), info.Area, level:n.Level, fragment:1);
                var signed = TopologyIsisAuthentication.Protect(n.Device, "", n.LevelName, true, pdu,n.Settings);
                if (signed == null) return;
                originated.Add((new PacketEntry(signed, now), 0, 0));
            }
        }
        catch (ArgumentException)
        {
            r.Blocked="Blocked: encoded IS-IS LSP exceeds the supported PDU limit.";
            return;
        }
        if (n.Db.Count + originated.Count(item => !n.Db.ContainsKey(item.Entry.Entry.Id)) > PacketDatabaseLimit)
        {
            r.Blocked="Blocked: IS-IS packet database limit reached.";
            return;
        }
        r.Sequences[sequenceKey]=high+1;
        n.Signature=signature;
        n.NextRefresh=now+r.Refresh;
        foreach (var (entry, ipv4Count, ipv6Count) in originated)
        {
            n.Db[entry.Entry.Id]=entry;
            foreach(var link in outgoing)PacketQueueLsp(link,entry);
            PacketEvent(t,n,$"LSP ORIGIN {entry.Entry.Id} seq {entry.Entry.Sequence:X8} checksum {entry.Entry.Checksum:X4}; prefixes {ipv4Count}; IPv6 prefixes {ipv6Count}"+(ipv6Count>0?"; IPv6 reachability":""));
        }
    }
    private static void PacketReceive(NetworkTopologyData t,PacketRuntime r,PacketDelivery delivery,List<PacketLink> links,double now)
    {
        var link=delivery.Link;var reverse=links.FirstOrDefault(l=>l.From==link.To&&l.To==link.From&&l.Port==link.Remote&&l.Remote==link.Port);
        if(reverse==null){r.Rejected++;return;}var target=link.To;var peer=Peer(reverse);var bytes=delivery.Pdu;
        if(!TopologyIsisAuthentication.Accepts(target.Device,reverse.Port,target.LevelName,delivery.Kind!="iih",bytes,process:target.Settings))
        {
            r.Rejected++;
            PacketEvent(t,target,"PDU REJECT authentication "+delivery.Kind.ToUpperInvariant());
            return;
        }
        int level=target.Level;
        int lspType=level==1?18:20, csnpType=level==1?24:25, psnpType=level==1?26:27;
        string sequenceKey=target.SequenceKey(target.System);
        if(delivery.Kind=="iih")
        {
            if(link.Lan)
            {
                var frame=IsisPacketCodec.Frame(bytes,level);
                PacketMac(link.From,link.Port).CopyTo(frame,6);
                var lan=TopologyIsisHelloWire.Decode(frame,out _,allowAuth:true);
                if(lan==null||lan.Level!=level||level==1&&!lan.Areas.Contains(target.Area)||lan.SystemId!=link.From.System||!lan.Addresses.Contains(reverse.Hop))
                {r.Rejected++;return;}
                bool listsUs=lan.Neighbors.Any(mac=>mac.SequenceEqual(PacketMac(target,reverse.Port)));
                peer.Priority=lan.Priority;
                peer.NextHop=reverse.Hop;
                peer.Expires=now+lan.Hold;
                if(peer.State==2)peer.NextHello=0;
                PacketAdj(t,reverse,listsUs?(byte)0:(byte)1,"received LAN IIH");
                r.Accepted++;
                return;
            }
            var h=IsisPacketCodec.DecodeHello(bytes,allowAuth:true);
            if(h==null||h.Level!=level||level==1&&h.Area!=target.Area||h.System!=link.From.System||h.Circuit!=reverse.RemoteCircuit||h.Address!=reverse.Hop||h.Neighbor.Length>0&&(h.Neighbor!=target.System||h.NeighborCircuit!=reverse.Circuit)){r.Rejected++;return;}
            if(peer.RemoteCircuit!=0&&peer.RemoteCircuit!=h.Circuit)PacketAdj(t,reverse,2,"remote circuit changed");
            peer.RemoteCircuit=h.Circuit;peer.NextHop=h.Address;peer.Expires=now+h.Hold;
            byte state=h.State==2?(byte)1:h.State==1?(byte)0:peer.State==2?(byte)2:(byte)0;
            PacketAdj(t,reverse,state,"received validated three-way IIH");r.Accepted++;return;
        }
        if(!PacketUp(reverse,now)){r.Rejected++;return;}
        var pdu=IsisDatabaseCodec.Decode(IsisPacketCodec.Frame(bytes,level),level,out string error,allowAuth:true);
        if(pdu==null||pdu.Type!=lspType&&pdu.Source!=link.From.System+"00"){r.Rejected++;PacketEvent(t,target,"PDU REJECT "+error);return;}
        if(delivery.Kind=="lsp"&&pdu.Type!=lspType||delivery.Kind=="csnp"&&pdu.Type!=csnpType||delivery.Kind=="psnp"&&pdu.Type!=psnpType){r.Rejected++;return;}
        if(pdu.Type==lspType)
        {
            var e=pdu.Entries.Single();var decoded=IsisLeafCodec.Decode(pdu.Bytes,out _,allowDown:true,allowAuth:true);
            if(decoded==null||!decoded.Ipv4||decoded.Prefixes.Length>64||decoded.Links.Count>32||e.Id[14..]!="00"&&(e.Id[12..]!="0001"||decoded.Links.Count!=0||decoded.Ipv6Prefixes.Length!=0)
                ||e.Id[12..14]!="00"&&(decoded.Prefixes.Length!=0||decoded.Ipv6Prefixes.Length!=0||decoded.Links.Any(x=>!x.Key.EndsWith("00")||x.Value!=0))){r.Rejected++;return;}
            if(e.Id[..12]==target.System&&e.Id[12..14]!="00")
            {
                if(target.Db.TryGetValue(e.Id,out var local))
                {
                    int version=PacketVersion(local.Entry,e);
                    if(version>0)PacketQueueLsp(reverse,local);
                    else if(version==0)
                    {
                        peer.Pending.Remove(e.Id);
                        if(!reverse.Lan)PacketSend(t,r,reverse,"psnp",IsisPacketCodec.Snp(target.System,false,new[]{e},level));
                    }
                }
                r.Accepted++;
                return;
            }
            if(e.Id[..12]==target.System)
            {
                if(e.Sequence>r.Sequences.GetValueOrDefault(sequenceKey)||target.Db.TryGetValue(e.Id,out var own)&&e.Sequence==own.Entry.Sequence&&(e.Checksum!=own.Entry.Checksum||e.Lifetime==0))
                {r.Sequences[sequenceKey]=e.Sequence;PacketOriginate(t,r,target,links,now,true);PacketEvent(t,target,"LSP self-originated fightback");}
                // A peer may retransmit our current or an obsolete self LSP. Send our authoritative
                // version for an older copy; acknowledge an identical copy so its queue can drain.
                if(target.Db.TryGetValue(e.Id,out var self))
                {
                    int version=PacketVersion(self.Entry,e);
                    if(version>0)PacketQueueLsp(reverse,self);
                    else if(version==0)
                    {
                        peer.Pending.Remove(e.Id);
                        PacketSend(t,r,reverse,"psnp",IsisPacketCodec.Snp(target.System,false,new[]{e},level));
                    }
                }
                r.Accepted++;return;
            }
            target.Db.TryGetValue(e.Id,out var old);
            bool newer=old==null||e.Sequence>old.Entry.Sequence||e.Sequence==old.Entry.Sequence&&(e.Checksum>old.Entry.Checksum||e.Checksum==old.Entry.Checksum&&e.Lifetime==0&&!old.Purged);
            if(newer)
            {
                if(target.Db.Count>=PacketDatabaseLimit&&!target.Db.ContainsKey(e.Id)){r.Rejected++;return;}
                var entry=new PacketEntry(bytes,now);target.Db[e.Id]=entry;
                // The sender already holds this newer instance: clear SRM on the incoming circuit.
                peer.Pending.Remove(e.Id);
                foreach(var l in links.Where(l=>l.From==target&&PacketUp(l,now)&&l.Key!=reverse.Key&&(!reverse.Lan||l.Port!=reverse.Port)))PacketQueueLsp(l,entry);
                PacketEvent(t,target,$"LSP {(entry.Purged?"PURGE":"INSTALL")} {e.Id} seq {e.Sequence:X8} checksum {e.Checksum:X4}; IPv4 prefixes {decoded.Prefixes.Length}; IPv6 prefixes {decoded.Ipv6Prefixes.Length}"+(decoded.Ipv6Prefixes.Length>0?"; IPv6 reachability":""));
            }
            else if(old!=null&&PacketVersion(old.Entry,e)==0)
            {
                peer.Pending.Remove(e.Id);
                if(!old.Purged)old.Expires=Math.Min(old.Expires,now+e.Lifetime);
            }
            if(old!=null&&(old.Entry.Sequence>e.Sequence||old.Entry.Sequence==e.Sequence&&(old.Entry.Checksum>e.Checksum||old.Entry.Checksum==e.Checksum&&old.Purged&&e.Lifetime>0)))PacketQueueLsp(reverse,old);
            else if(!reverse.Lan)PacketSend(t,r,reverse,"psnp",IsisPacketCodec.Snp(target.System,false,new[]{e},level));
            r.Accepted++;return;
        }
        if(pdu.Type!=csnpType&&pdu.Type!=psnpType){r.Rejected++;return;}
        var listed=pdu.Entries.ToDictionary(x=>x.Id);r.Accepted++;
        foreach(var e in pdu.Entries)
        {
            if(e.Sequence==0&&e.Checksum==0)
            {if(target.Db.TryGetValue(e.Id,out var requested))PacketQueueLsp(reverse,requested);continue;}
            if(peer.Pending.TryGetValue(e.Id,out var pending)&&e.Sequence==pending.Entry.Entry.Sequence&&e.Checksum==pending.Entry.Entry.Checksum&&(e.Lifetime==0)==pending.Entry.Purged)peer.Pending.Remove(e.Id);
            if(!target.Db.TryGetValue(e.Id,out var own)||own.Entry.Sequence<e.Sequence||own.Entry.Sequence==e.Sequence&&own.Entry.Checksum<e.Checksum||own.Entry.Sequence==e.Sequence&&own.Entry.Checksum==e.Checksum&&!own.Purged&&e.Lifetime==0)
            {
                if(e.Id[..12]==target.System&&e.Id[12..14]=="00"){r.Sequences[sequenceKey]=Math.Max(r.Sequences.GetValueOrDefault(sequenceKey),e.Sequence);PacketOriginate(t,r,target,links,now,true);}
                else if(e.Id[..12]!=target.System){r.Requests++;PacketSend(t,r,reverse,"psnp",IsisPacketCodec.Snp(target.System,false,new[]{e with {Sequence=0,Checksum=0,Lifetime=0}},level));}
            }
            else if(own.Entry.Sequence>e.Sequence||own.Entry.Sequence==e.Sequence&&(own.Entry.Checksum>e.Checksum||own.Entry.Checksum==e.Checksum&&own.Purged&&e.Lifetime>0))PacketQueueLsp(reverse,own);
        }
        if(pdu.Type==csnpType)foreach(var entry in target.Db.Values.Where(e=>!listed.ContainsKey(e.Entry.Id)))PacketQueueLsp(reverse,entry);
    }
    internal static bool PacketTickInProgress(NetworkTopologyData t)=>PacketStates.TryGetValue(t,out var runtime)&&runtime.Busy;

    internal static void PacketTick(NetworkTopologyData t)
    {
        if(!PacketEnabled(t))return;
        var r=PacketStates.GetOrCreateValue(t);
        if(r.Busy)return;
        // Refresh OSPF before entering the packet flood. When OSPF polls
        // its reverse imports, the nested tick uses the in-progress poll's
        // native reachability and cannot start another OSPF poll.
        if(!TopologyOspfLsdb.Building&&t.Devices.Any(d=>d.Cli.OspfEnabled&&d.Cli.RoutingFeatures.OspfIsisImport!=null))
            TopologyOspfLsdb.Poll(t);
        r.Busy=true;
        try
        {
            var processBlocks=new Dictionary<(TopologyDevice Device,string Tag),string>();
            string blocked=PacketProfile(t,out var source,processBlocks);
            foreach(var (key,reason) in processBlocks)
                if(r.ProcessBlocks.GetValueOrDefault(key)!=reason)
                    ProtocolEventJournal.Record(t,key.Device,"IS-IS",$"PACKET_SIM process {key.Tag}: {reason}");
            foreach(var (key,reason) in r.ProcessBlocks)
                if(!processBlocks.ContainsKey(key))
                    ProtocolEventJournal.Record(t,key.Device,"IS-IS",$"PACKET_SIM process {key.Tag}: configuration block cleared; {reason}");
            r.ProcessBlocks=processBlocks;
            r.Blocked=blocked;
            if(blocked.Length>0){ReportProfileBlock();r.Nodes.Clear();r.Queue.Clear();return;}
            var active=new Dictionary<string,PacketNode>();
            foreach(var device in t.Devices)
            foreach(var process in device.Cli.RoutingFeatures.IsisProcesses())
            {
                if(processBlocks.ContainsKey((device,process.Tag))||!Info(device,out var info,process))continue;
                for(int level=1;level<=2;level++)
                {
                    if(level==1?!info.Level1:!info.Level2)continue;
                    string key=PacketNodeKey(device.Id,level,process.Tag);
                    if(r.Nodes.TryGetValue(key,out var previous)&&previous.Generation==device.PowerGeneration&&
                        previous.System==info.SystemId&&previous.Area==info.Area&&previous.Vrf.Equals(process.Vrf,StringComparison.OrdinalIgnoreCase))
                        active.Add(key,previous);
                    else active.Add(key,new(device,info.SystemId,info.Area,level,process.Tag,process.Vrf));
                }
            }
            r.Nodes.Clear();
            foreach(var pair in active)r.Nodes.Add(pair.Key,pair.Value);
            double now=r.Clock();var links=PacketLinks(t,r);
            if(r.Blocked.Length==0)
            {
                (source,blocked)=PacketDuplicateSystem(r.Nodes.Values,links);
                r.Blocked=blocked;
            }
            ReportProfileBlock();
            if(r.Blocked.Length>0){r.Nodes.Clear();r.Queue.Clear();return;}

            void ReportProfileBlock()
            {
                if(blocked!=r.ProfileBlock || (blocked.Length>0&&source!=r.ProfileBlockDevice))
                {
                    if(blocked.Length>0&&source!=null)
                        ProtocolEventJournal.Record(t,source,"IS-IS","PACKET_SIM "+blocked);
                    else if(r.ProfileBlockDevice is { } previousDevice)
                        ProtocolEventJournal.Record(t,previousDevice,"IS-IS","PACKET_SIM configuration block cleared; "+r.ProfileBlock);
                    r.ProfileBlock=blocked;
                    r.ProfileBlockDevice=blocked.Length>0?source:null;
                }
            }

            foreach(var n in r.Nodes.Values)
            {
                foreach(var key in n.Peers.Keys.Where(key=>!links.Any(l=>l.From==n&&l.Key==key)).ToArray())
                {
                    if(n.Peers[key].State==0)
                    {
                        PacketEvent(t,n,"IIH adjacency DOWN; interface or peer unavailable: "+key);
                        if(n.Settings.LogAdjacency)
                        {
                            var fields=key.Split('|');string name=r.Nodes.Values.FirstOrDefault(x=>x.System==fields[1])?.Device.DisplayHostname??fields[1];
                            string message=$"%CLNS-5-ADJCHANGE: ISIS: Adjacency to {name} ({fields[0]}) Down, interface or peer unavailable (internal packet simulation)";
                            TopologySyslog.Emit(t,n.Device,message);var logs=Observed.GetValue(t,_=>new());logs.Logs.Add((++logs.Sequence,n.Device.Id,message));if(logs.Logs.Count>2000)logs.Logs.RemoveRange(0,logs.Logs.Count-2000);
                        }
                    }
                    n.Peers.Remove(key);n.Signature="";
                }
                foreach(var entry in n.Db.Values.ToArray())
                {
                    if(!TopologyIsisAuthentication.Accepts(n.Device,"",n.LevelName,true,entry.Pdu,send:entry.Entry.Id.StartsWith(n.System,StringComparison.Ordinal),process:n.Settings))
                    {
                        n.Db.Remove(entry.Entry.Id);
                        foreach(var peer in n.Peers.Values)peer.Pending.Remove(entry.Entry.Id);
                        continue;
                    }
                    if(!entry.Purged&&entry.Expires<=now)
                    {
                        var purge=entry.Bytes(now);purge[10]=purge[11]=0;var tomb=new PacketEntry(purge,now);n.Db[entry.Entry.Id]=tomb;r.Expired++;
                        foreach(var l in links.Where(l=>l.From==n&&PacketUp(l,now)))PacketQueueLsp(l,tomb);
                        PacketEvent(t,n,"LSP EXPIRE/PURGE "+entry.Entry.Id);
                    }
                    else if(entry.Purged&&entry.Remove<=now&&!n.Peers.Values.Any(p=>p.Pending.ContainsKey(entry.Entry.Id)))n.Db.Remove(entry.Entry.Id);
                }
            }
            // Bounded rounds carry encoded messages through links, never copy another node's LSDB.
            for(int round=0;round<8;round++)
            {
                foreach(var l in links)
                {
                    var p=Peer(l);
                    if(p.State!=2&&p.Expires<=now)PacketAdj(t,l,2,"IIH hold expired");
                    if(p.NextHello<=now)
                    {
                        int interval=l.From.Device.Cli.Running[l.Port].IsisHelloInterval??10,multi=l.From.Device.Cli.Running[l.Port].IsisHelloMultiplier??3;
                        if(l.Lan)
                        {
                            ValidNet(l.From.Settings.Net,out string lanArea,out _);
                            var neighbors=links.Where(x=>x.Lan&&x.From==l.From&&x.Port==l.Port&&Peer(x).Expires>now)
                                .Select(x=>PacketMac(x.To,x.Remote)).ToArray();
                            var hello=new IsisLanHello(l.From.Level,(byte)l.From.Level,l.From.System,(ushort)Math.Min(65535,(long)interval*multi),
                                new[]{lanArea},neighbors,new[]{TopologyStaticRouting.ParseIp(l.From.Device.Cli.Running[l.Port].Address,out uint lanIp)?lanIp:0})
                            {
                                Priority=(byte)LanPriority(l.From.Device,l.Port,l.From.LevelName),
                                LanId=PacketLanDis(l,links,now)
                            };
                            var frame=TopologyIsisHelloWire.Frame(PacketMac(l.From,l.Port),hello);
                            PacketSend(t,r,l,"iih",frame.AsSpan(17,CloudEthernetWire.R16(frame,12)-3).ToArray());
                            p.NextHello=now+interval;
                            continue;
                        }
                        PacketSend(t,r,l,"iih",IsisPacketCodec.HelloPdu(l.From.System,(ushort)Math.Min(65535,(long)interval*multi),p.State,l.Circuit,p.State==2?"":l.To.System,p.RemoteCircuit,ValidNet(l.From.Settings.Net,out string area,out _)?area:"490001",TopologyStaticRouting.ParseIp(l.From.Device.Cli.Running[l.Port].Address,out uint ip)?ip:0,l.From.Level));p.NextHello=now+interval;
                    }
                }
                foreach(var n in r.Nodes.Values)
                {
                    PacketLanOriginate(t,r,n,links,now);
                    PacketOriginate(t,r,n,links,now);
                }
                foreach(var l in links.Where(l=>PacketUp(l,now)))
                {
                    var peer=Peer(l);
                    if(peer.NextCsnp<=now&&(!l.Lan||PacketLanDis(l,links,now)[..12]==l.From.System)){PacketSend(t,r,l,"csnp",IsisPacketCodec.Snp(l.From.System,true,l.From.Db.Values.Select(e=>e.At(now)),l.From.Level));peer.NextCsnp=now+10;}
                    foreach(var pair in peer.Pending.Where(x=>x.Value.Next<=now).ToArray())
                    {
                        if(!l.From.Db.TryGetValue(pair.Key,out var current)){peer.Pending.Remove(pair.Key);continue;}
                        var entry=PacketVersion(current.Entry,pair.Value.Entry.Entry)>=0?current:pair.Value.Entry;
                        if(pair.Value.Next>0)r.Retries++;
                        PacketSend(t,r,l,"lsp",entry.Bytes(now));
                        if(l.Lan)peer.Pending.Remove(pair.Key);
                        else peer.Pending[pair.Key]=(entry,now+3);
                    }
                }
                int count=r.Queue.Count;if(count==0)break;
                for(int j=0;j<count;j++)PacketReceive(t,r,r.Queue.Dequeue(),links,now);
            }
            if(r.Blocked.Length>0)r.Queue.Clear();
        }
        finally {r.Busy=false;}
    }
    private static List<Adjacency> PacketNeighbors(TopologyDevice d,NetworkTopologyData t)
    {
        PacketTick(t);var r=PacketStates.GetOrCreateValue(t);if(r.Blocked.Length>0)return new();
        return PacketLinks(t,r).Where(l=>l.From.Device==d&&PacketUp(l,r.Clock())).Select(l=>new Adjacency{Peer=l.To.Device,Local=l.Port,Remote=l.Remote,NextHop=Peer(l).NextHop,Level=l.From.LevelName,PeerSystem=l.To.System}).ToList();
    }
    private static IEnumerable<LearnedRoute> PacketRoutes(TopologyDevice source,NetworkTopologyData t,string vrf,TopologyIsisSettings? process=null)
    {
        PacketTick(t);
        var runtime=PacketStates.GetOrCreateValue(t);
        if(runtime.Blocked.Length>0)return Array.Empty<LearnedRoute>();
        var links=PacketLinks(t,runtime);
        double now=runtime.Clock();
        var candidates=new List<LearnedRoute>();
        foreach(var node in runtime.Nodes.Values.Where(n=>n.Device==source&&n.Settings.Vrf.Equals(vrf,StringComparison.OrdinalIgnoreCase)&&(process==null||n.Settings==process)))
        {
            candidates.AddRange(PacketCandidates(node,links,now,!runtime.Nodes.ContainsKey(PacketNodeKey(source.Id,2,node.Tag))));
            foreach(var summary in PacketInterlevel(node,runtime,links,now).Where(x=>x.IsSummary))
                candidates.Add(new(){Network=summary.Network,Mask=summary.Mask,Port="Null0",Metric=summary.Metric,Level=node.Level==1?"ia":node.LevelName,Down=node.Level==1});
        }
        return candidates.GroupBy(x=>(x.Network,x.Mask)).SelectMany(group=>
        {
            int preference=group.Min(PacketPreference);
            var preferred=group.Where(x=>PacketPreference(x)==preference);
            int metric=preferred.Min(x=>x.Metric);
            return preferred.Where(x=>x.Metric==metric).DistinctBy(x=>(x.NextHop,x.Port))
                .OrderBy(x=>x.NextHop).ThenBy(x=>x.Port,StringComparer.Ordinal).Take(MaximumPaths(source));
        });
    }

    private static int PacketPreference(LearnedRoute route)=>route.Down?2:route.Level=="L1"?0:1;

    private static IEnumerable<(PacketEntry Entry,IsisLeafNode Decoded,PacketLink First,int Cost)> PacketPaths(
        PacketNode node,List<PacketLink> links,double now,bool ipv6=false)
    {
        var db=node.Db.Values.Where(e=>!e.Purged&&e.Expires>now&&e.Entry.Id.EndsWith("00",StringComparison.Ordinal))
            .ToDictionary(e=>e.Entry.Id[..14]);
        var fragments = ipv6 ? new Dictionary<string,PacketEntry>() : node.Db.Values
            .Where(e=>!e.Purged&&e.Expires>now&&e.Entry.Id.EndsWith("0001",StringComparison.Ordinal))
            .ToDictionary(e=>e.Entry.Id[..14]);
        var decoded=db.ToDictionary(x=>x.Key,x=>IsisLeafCodec.Decode(x.Value.Pdu,out _,allowDown:true,allowAuth:true)!);
        string root=node.System+"00";
        var ipv6Edges=new HashSet<(string From,string To)>();
        if(ipv6)
        {
            foreach(var link in links.Where(l=>l.From.Level==node.Level&&l.From.Vrf.Equals(node.Vrf,StringComparison.OrdinalIgnoreCase)&&PacketUp(l,now)&&Ipv6Link(l)))
            {
                string from=link.From.System+"00";
                string to=link.Lan?PacketLanDis(link,links,now):link.To.System+"00";
                ipv6Edges.Add((from,to));
                if(link.Lan)ipv6Edges.Add((to,from));
            }
        }
        foreach(var first in links.Where(l=>l.From==node&&PacketUp(l,now)))
        {
            // First-hop validation uses the local received database and received IIH only.
            string hop=first.To.System+"00";
            string circuit=first.Lan?PacketLanDis(first,links,now):hop;
            if(ipv6&&!Ipv6Link(first)||!decoded.TryGetValue(root,out var own)||!own.Links.TryGetValue(circuit,out int seed)||
                !decoded.TryGetValue(circuit,out var segment)||!segment.Links.ContainsKey(root)||
                !decoded.TryGetValue(hop,out var peer)||!peer.Links.ContainsKey(first.Lan?circuit:root)||
                first.Lan&&!segment.Links.ContainsKey(hop))continue;
            var costs=new Dictionary<string,long>{{hop,ipv6?first.Metric:seed}};
            var pending=new HashSet<string>(decoded.Keys.Where(id=>id!=root&&(!first.Lan||id!=circuit)));
            while(pending.Count>0)
            {
                string? id=pending.Where(costs.ContainsKey).OrderBy(id=>costs[id]).FirstOrDefault();if(id==null)break;pending.Remove(id);
                if((db[id].Pdu[26]&4)!=0)continue;
                foreach(var link in decoded[id].Links)
                {
                    string next=link.Key;if(!pending.Contains(next)||!decoded.TryGetValue(next,out var target)||ipv6&&(!ipv6Edges.Contains((id,next))||!target.Ipv6&&!IsPacketPseudonode(next))||!target.Links.ContainsKey(id)||link.Value>=16777215)continue;
                    long cost=costs[id]+link.Value;if(cost<=int.MaxValue&&(!costs.TryGetValue(next,out long old)||cost<old))costs[next]=cost;
                }
            }
            foreach(var pair in costs)
            {
                yield return (db[pair.Key],decoded[pair.Key],first,(int)pair.Value);
                if (fragments.TryGetValue(pair.Key, out var fragment) &&
                    IsisLeafCodec.Decode(fragment.Pdu, out _, allowDown:true, allowAuth:true) is { } reachability)
                    yield return (fragment,reachability,first,(int)pair.Value);
            }
        }
    }

    private static bool IsPacketPseudonode(string id) => id[12..] != "00";

    internal static bool ParseIpv6Address(string text,out IPAddress address,out int length)
    {
        var parts=text.Split('/');
        address=IPAddress.IPv6None;
        length=0;
        if(parts.Length!=2||!int.TryParse(parts[1],out length)||length is <1 or >128||
            !IPAddress.TryParse(parts[0],out var ip)||ip.AddressFamily!=AddressFamily.InterNetworkV6||
            ip.ScopeId!=0||ip.IsIPv4MappedToIPv6||ip.IsIPv6LinkLocal||ip.IsIPv6Multicast||
            ip.Equals(IPAddress.IPv6Any)||ip.Equals(IPAddress.IPv6Loopback))return false;
        address=ip;
        return true;
    }

    private static bool Ipv6RoutingEnabled(TopologyDevice device) =>
        (device.ComponentModel == "CiscoNexus" && device.Kind == "Layer3Switch") || device.Cli.Ipv6UnicastRouting;

    private static IEnumerable<IsisIpv6Prefix> Ipv6Prefixes(PacketNode node,NetworkTopologyData topology)
    {
        if(!Ipv6RoutingEnabled(node.Device))yield break;
        foreach(var (port,config) in node.Device.Cli.Running)
        {
            if(!config.Vrf.Equals(node.Vrf,StringComparison.OrdinalIgnoreCase)||!config.IsisEnabled||!node.Device.Cli.RoutingFeatures.BoundIsisTag(config.IsisProcessTag).Equals(node.Tag,StringComparison.OrdinalIgnoreCase)||!config.IsisIpv6Enabled||!PortUp(node.Device,port,topology,out _)||
                !ParseIpv6Address(config.Ipv6Address,out var address,out int length))continue;
            var levels=PortLevels(node.Device,config);
            if(node.Level==1?!levels.L1:!levels.L2)continue;
            yield return new(IsisLeafCodec.Ipv6Network(address.GetAddressBytes(),length),length,
                (uint)InterfaceMetric(node.Device,port,node.LevelName,true));
        }
    }

    private static IEnumerable<IsisIpv6Prefix> PacketIpv6Interlevel(
        PacketNode node,PacketRuntime runtime,List<PacketLink> links,double now)
    {
        var device=node.Device;
        var settings=node.Settings;
        bool upward=node.Level==2;
        string? policy=upward?settings.Ipv6UpPolicy:settings.Ipv6DownPolicy;
        if(!Ipv6RoutingEnabled(device)||settings.Overload||(!upward&&policy==null)||
            !runtime.Nodes.TryGetValue(PacketNodeKey(device.Id,upward?1:2,node.Tag),out var other))yield break;

        foreach(var path in PacketPaths(other,links,now,ipv6:true))
            foreach(var prefix in path.Decoded.Ipv6Prefixes)
            {
                if(prefix.Down||prefix.Length==0)continue;
                var decision=TopologyRedistribution.EvaluateIsisIpv6(device.Cli,policy??"",prefix);
                long metric=decision.Metric??(path.Cost+(long)prefix.Metric);
                if(decision.Permit&&metric<=16777214)
                    yield return prefix with {Metric=(uint)metric,Down=!upward};
            }
    }

    private static bool Ipv6Link(PacketLink link)
    {
        var local=link.From.Device.Cli.Running[link.Port];
        var remote=link.To.Device.Cli.Running[link.Remote];
        return Ipv6RoutingEnabled(link.From.Device)&&Ipv6RoutingEnabled(link.To.Device)&&
            local.IsisIpv6Enabled&&remote.IsisIpv6Enabled&&
            ParseIpv6Address(local.Ipv6Address,out var a,out int length)&&
            ParseIpv6Address(remote.Ipv6Address,out var b,out int remoteLength)&&length==remoteLength&&
            IsisLeafCodec.Ipv6Network(a.GetAddressBytes(),length).Equals(IsisLeafCodec.Ipv6Network(b.GetAddressBytes(),length));
    }

    private sealed record Ipv6Route(IsisIpv6Prefix Prefix,PacketLink Link,long Metric);
    private static IEnumerable<Ipv6Route> Ipv6Routes(TopologyDevice source,PacketRuntime runtime,List<PacketLink> links,double now,string vrf) =>
        runtime.Nodes.Values.Where(node=>node.Device==source&&node.Vrf.Equals(vrf,StringComparison.OrdinalIgnoreCase))
            .SelectMany(node=>PacketPaths(node,links,now,ipv6:true).SelectMany(path=>
            {
                var routes=path.Decoded.Ipv6Prefixes.Select(prefix=>new Ipv6Route(prefix,path.First,path.Cost+(long)prefix.Metric));
                if(node.Level==1&&!runtime.Nodes.ContainsKey(PacketNodeKey(source.Id,2,node.Tag))&&
                    path.Decoded.Ipv6&&(path.Entry.Pdu[26]&20)==16)
                    routes=routes.Append(new Ipv6Route(new IsisIpv6Prefix(IPAddress.IPv6Any,0,0),path.First,path.Cost));
                return routes;
            }))
            .Where(route=>route.Metric<=int.MaxValue)
            .GroupBy(route=>(route.Prefix.Network,route.Prefix.Length))
            .SelectMany(group=>
            {
                int level=group.Min(route=>route.Link.From.Level);
                var preferred=group.Where(route=>route.Link.From.Level==level);
                bool external = preferred.All(route => route.Prefix.External);
                preferred = preferred.Where(route => route.Prefix.External == external);
                long metric=preferred.Min(route=>route.Metric);
                return preferred.Where(route=>route.Metric==metric).DistinctBy(route=>route.Link)
                    .OrderBy(route=>route.Link.Port,StringComparer.Ordinal)
                    .ThenBy(route=>route.Link.To.System,StringComparer.Ordinal)
                    .ThenBy(route=>route.Link.Remote,StringComparer.Ordinal);
            });

    private static IEnumerable<IsisIpv6Prefix> ImportedIpv6(NetworkTopologyData topology, PacketNode node)
    {
        var settings = node.Settings;
        if (node.Level != 2 || settings.Vrf.Length != 0 || !Ipv6RoutingEnabled(node.Device)) yield break;
        IEnumerable<(IsisIpv6Prefix Prefix, string Map)> candidates = Array.Empty<(IsisIpv6Prefix, string)>();
        if (settings.EigrpIpv6ImportAsn > 0)
            candidates = TopologyEigrpIpv6.NativePrefixes(topology, node.Device, settings.EigrpIpv6ImportAsn)
                .Select(prefix => (prefix, settings.EigrpIpv6ImportMap));
        if (settings.Ospfv3ImportProcess.Length > 0)
            candidates = candidates.Concat(TopologyOspfv3.NativePrefixes(topology, node.Device, settings.Ospfv3ImportProcess)
                .Select(prefix => (prefix, settings.Ospfv3ImportMap)));
        if (settings.StaticIpv6ImportMap.Length > 0)
            candidates = candidates.Concat(TopologyIpv6StaticForwarding.NativeStaticPrefixes(topology, node.Device)
                .Select(prefix => (prefix, settings.StaticIpv6ImportMap)));
        foreach (var prefix in ImportedRipngIpv6(topology, node.Device, settings).Concat(ImportedBgpIpv6(topology, node.Device, settings)))
            yield return prefix;
        foreach (var (prefix, map) in candidates)
        {
            var policy = TopologyRedistribution.EvaluateIsisIpv6(node.Device.Cli, map, prefix);
            if (policy.Permit) yield return prefix with { External = true, Metric = (uint)(policy.Metric ?? 20) };
        }
    }

    private static IEnumerable<IsisIpv6Prefix> ImportedRipngIpv6(NetworkTopologyData topology,
        TopologyDevice device, TopologyIsisSettings settings)
    {
        if (settings.RipngImportProcess.Length == 0 || settings.Level == "level-1" || settings.Vrf.Length != 0)
            yield break;
        foreach (var prefix in TopologyRipng.NativePrefixes(topology, device, settings.RipngImportProcess))
        {
            var policy = TopologyRedistribution.EvaluateIsisIpv6(device.Cli, settings.RipngImportMap, prefix);
            if (policy.Permit) yield return prefix with { External = true, Metric = (uint)(policy.Metric ?? 20) };
        }
    }

    private static IEnumerable<IsisIpv6Prefix> ImportedBgpIpv6(NetworkTopologyData topology,
        TopologyDevice device, TopologyIsisSettings settings)
    {
        if (settings.BgpIpv6ImportAsn == 0 || settings.Level == "level-1" || settings.Vrf.Length != 0)
            yield break;
        foreach (var prefix in TopologyBgpIpv6.NativeInternalPrefixes(topology, device, settings.BgpIpv6ImportAsn))
        {
            var policy = TopologyRedistribution.EvaluateIsisIpv6(device.Cli, settings.BgpIpv6ImportMap, prefix);
            if (policy.Permit) yield return prefix with { External = true, Metric = (uint)(policy.Metric ?? 20) };
        }
    }

    private static IEnumerable<Ipv6Route> ReceivedIpv6Routes(NetworkTopologyData topology, TopologyDevice device, string vrf)
    {
        if (!PacketEnabled(topology) || !PacketStates.TryGetValue(topology, out var runtime) || runtime.Blocked.Length > 0)
            return Array.Empty<Ipv6Route>();
        return Ipv6Routes(device, runtime, PacketLinks(topology, runtime), runtime.Clock(), vrf);
    }

    internal static IEnumerable<IsisIpv6Prefix> NativeIpv6Prefixes(NetworkTopologyData topology, TopologyDevice device, string tag)
    {
        if (!PacketEnabled(topology) || !PacketStates.TryGetValue(topology, out var runtime) || runtime.Blocked.Length > 0)
            return Array.Empty<IsisIpv6Prefix>();
        var local = runtime.Nodes.Values.Where(node => node.Device == device && node.Vrf.Length == 0 &&
            node.Tag.Equals(tag, StringComparison.OrdinalIgnoreCase)).SelectMany(node => Ipv6Prefixes(node, topology));
        var learned = ReceivedIpv6Routes(topology, device, "").Where(route =>
            route.Link.From.Tag.Equals(tag, StringComparison.OrdinalIgnoreCase) && route.Link.From.Vrf.Length == 0)
            .Select(route => route.Prefix);
        return local.Concat(learned).Where(prefix => !prefix.External && prefix.Length > 0 &&
            !prefix.Network.IsIPv6LinkLocal && !prefix.Network.IsIPv6Multicast).DistinctBy(prefix => (prefix.Network, prefix.Length));
    }

    internal static IEnumerable<(IsisIpv6Prefix Prefix, string Port, IPAddress NextHop)> Ipv6ForwardingRoutes(
        NetworkTopologyData topology, TopologyDevice device, string vrf)
    {
        var processes = device.Cli.RoutingFeatures.IsisProcesses()
            .Where(process => process.Enabled && process.Vrf.Equals(vrf, StringComparison.OrdinalIgnoreCase)).ToArray();
        if (processes.Length == 0 || !PacketEnabled(topology))
            yield break;
        // A border keeps its native RIPng or iBGP path for prefixes it originates into IS-IS.
        var originated = processes
            .SelectMany(settings => ImportedRipngIpv6(topology, device, settings).Concat(ImportedBgpIpv6(topology, device, settings)))
            .Select(prefix => (prefix.Network, prefix.Length)).ToHashSet();
        foreach (var route in ReceivedIpv6Routes(topology, device, vrf))
            if (!route.Prefix.External || !originated.Contains((route.Prefix.Network, route.Prefix.Length)))
                yield return (route.Prefix, route.Link.Port,
                    TopologyIpv6StaticForwarding.LinkLocal(route.Link.To.Device, route.Link.Remote));
    }

    internal static string ShowIpv6RoutingTable(TopologyDevice source,NetworkTopologyData topology,string vrf="")
    {
        const string legend = "Codes: C - connected, L - local, S - static, B - BGP, D - EIGRP, R - RIPng, i - IS-IS\n" +
            "       O - OSPFv3 intra-area, OI - OSPFv3 inter-area\n" +
            "       OE1/OE2 - OSPFv3 external type 1/2, ON1/ON2 - OSPFv3 NSSA external type 1/2";
        var lines = new List<string> { legend };
        foreach(var (port,config) in source.Cli.Running.OrderBy(entry=>entry.Key,StringComparer.OrdinalIgnoreCase))
        {
            if(!config.Vrf.Equals(vrf,StringComparison.OrdinalIgnoreCase)||!PortUp(source,port,topology,out _)||
                !ParseIpv6Address(config.Ipv6Address,out var address,out int length))continue;
            var network=IsisLeafCodec.Ipv6Network(address.GetAddressBytes(),length);
            lines.Add($"C  {network}/{length} is directly connected, {port}");
            lines.Add($"L  {address}/128 is directly connected, {port}");
        }
        lines.AddRange(TopologyIpv6StaticForwarding.ShowRoutes(topology, source, vrf));
        if (vrf.Length == 0)
        {
            lines.AddRange(TopologyBgpIpv6.RouteLines(topology, source));
            lines.AddRange(TopologyRipng.RouteLines(topology, source));
            lines.AddRange(TopologyEigrpIpv6.RouteLines(topology, source));
            lines.AddRange(TopologyOspfv3.RouteLines(topology, source));
        }
        if(PacketEnabled(topology))
        {
            var learned=ShowIpv6Routes(source,topology,vrf);
            if(learned.StartsWith("i ",StringComparison.Ordinal)||learned.StartsWith("Blocked:",StringComparison.Ordinal))lines.Add(learned);
        }
        if(lines.Count==1)lines.Add("No IPv6 routes.");
        return string.Join("\n",lines);
    }

    internal static string ShowIpv6Routes(TopologyDevice source,NetworkTopologyData topology,string vrf="")
    {
        if(!PacketEnabled(topology))return "% Enable internal IS-IS packet simulation.";
        PacketTick(topology);
        var runtime=PacketStates.GetOrCreateValue(topology);
        if(runtime.Blocked.Length>0)return runtime.Blocked;
        var lines=Ipv6Routes(source,runtime,PacketLinks(topology,runtime),runtime.Clock(),vrf)
            .Select(route=>$"i {route.Link.From.LevelName} {route.Prefix.Network}/{route.Prefix.Length} [115/{route.Metric}] via {route.Link.To.Device.Cli.Running[route.Link.Remote].Ipv6Address.Split('/')[0]}, {route.Link.Port}")
            .ToArray();
        return lines.Length==0?"No IPv6 IS-IS routes.":string.Join("\n",lines);
    }

    private static IEnumerable<LearnedRoute> PacketCandidates(PacketNode node,List<PacketLink> links,double now,bool defaults=false)
    {
        foreach(var path in PacketPaths(node,links,now))
        {
            foreach(var prefix in path.Decoded.Prefixes)
            {
                long metric=(long)path.Cost+prefix.Metric;
                if(metric<=int.MaxValue)
                    yield return new(){Network=prefix.Network,Mask=prefix.Mask,NextHop=Peer(path.First).NextHop,
                        Port=path.First.Port,Metric=(int)metric,Level=prefix.Down&&node.Level==1?"ia":node.LevelName,Down=prefix.Down,
                        Native=!prefix.Down&&!prefix.External,External=prefix.External};
            }
            if(defaults&&node.Level==1&&(path.Entry.Pdu[26]&20)==16)
                yield return new(){NextHop=Peer(path.First).NextHop,Port=path.First.Port,Metric=path.Cost,Level="L1"};
        }
    }

    private static bool PacketAttached(PacketNode node,PacketRuntime runtime,List<PacketLink> links,double now)
    {
        if(node.Settings.Overload||!runtime.Nodes.TryGetValue(PacketNodeKey(node.Device.Id,2,node.Tag),out var backbone))return false;
        return PacketPaths(backbone,links,now).Any(path=>path.Entry.Entry.Id[12..14]=="00"&&
            PacketArea(path.Entry.Pdu) is string area&&area!=node.Area);
    }

    private static string? PacketArea(byte[] lsp)
    {
        for(int offset=27;offset+2<=lsp.Length;)
        {
            int type=lsp[offset++], length=lsp[offset++];
            if(offset+length>lsp.Length)return null;
            if(type==1&&length>1&&lsp[offset]==length-1)
                return Convert.ToHexString(lsp.AsSpan(offset+1,length-1));
            offset+=length;
        }
        return null;
    }

    private static IEnumerable<Advertisement> PacketInterlevel(PacketNode node,PacketRuntime runtime,List<PacketLink> links,double now)
    {
        var device=node.Device;
        var settings=node.Settings;
        bool upward=node.Level==2;
        if(settings.Overload||!runtime.Nodes.TryGetValue(PacketNodeKey(device.Id,upward?1:2,node.Tag),out var other)||
            (!upward&&!settings.LeakL2ToL1)||(upward&&device.ComponentModel=="CiscoNexus"&&!settings.NxosL1ToL2))
            return Array.Empty<Advertisement>();

        var inputs=PacketCandidates(other,links,now).Where(route=>!route.Down&&route.Mask!=0)
            .GroupBy(route=>(route.Network,route.Mask)).Select(group=>group.OrderBy(route=>route.Metric).First());
        var accepted=new List<Advertisement>();
        foreach(var route in inputs)
        {
            var decision=InterlevelPolicy(device,upward?settings.UpRouteMap:settings.LeakRouteMap,route.Network,route.Mask);
            int metric=decision.Metric??route.Metric;
            if(decision.Permit&&metric<=16777214)accepted.Add(new(route.Network,route.Mask,metric){External=!route.Native});
        }
        return Summarize(device,accepted,node.LevelName,node.Settings);
    }

    internal static byte[][] PacketDatabase(NetworkTopologyData t,TopologyDevice device)
    {
        PacketTick(t);var r=PacketStates.GetOrCreateValue(t);
        return r.Nodes.Values.Where(n=>n.Device==device).SelectMany(n=>n.Db.Values).Select(e=>e.Bytes(r.Clock())).ToArray();
    }
    internal static void PacketInject(NetworkTopologyData t,TopologyDevice source,string port,string kind,byte[] pdu)
    {
        PacketTick(t);var r=PacketStates.GetOrCreateValue(t);if(!PacketEnabled(t)||r.Blocked.Length>0)return;
        var links=PacketLinks(t,r);foreach(var link in links.Where(l=>l.From.Device==source&&l.Port==port&&pdu.Length>8&&
            l.From.Level==(pdu[4]==17?pdu[8]:pdu[4] is 15 or 18 or 24 or 26?1:2)))PacketReceive(t,r,new(link,pdu.ToArray(),kind),links,r.Clock());
    }
    internal static string PacketShow(TopologyDevice d,NetworkTopologyData t,string? tag=null)
    {
        PacketTick(t);var r=PacketStates.GetOrCreateValue(t);var lines=new List<string>{"Internal IS-IS encoded packet simulation: "+(PacketEnabled(t)?"ON":"OFF")+"; IPv4/IPv6 L1/L2 wide/P2P+LAN; runtime only",r.Blocked,$"TX {r.Sent}; accepted {r.Accepted}; rejected {r.Rejected}; dropped {r.Dropped}; LSP retries {r.Retries}; PSNP requests {r.Requests}; expired {r.Expired}"};
        foreach(var (key,reason) in r.ProcessBlocks)
            if(key.Device==d&&(tag==null||key.Tag.Equals(tag,StringComparison.OrdinalIgnoreCase)))
                lines.Add($"Process {key.Tag}: {reason}");
        foreach(var n in r.Nodes.Values.Where(n=>n.Device==d&&(tag==null||n.Tag.Equals(tag,StringComparison.OrdinalIgnoreCase))))
        {
            lines.Add(n.LevelName+" Received local LSDB (SPF input), including self-originated entries: process "+(n.Tag.Length==0?"<default>":n.Tag));
            foreach(var e in n.Db.Values.OrderBy(e=>e.Entry.Id,StringComparer.Ordinal))lines.Add($"{e.Entry.Id} {n.LevelName} seq {e.Entry.Sequence:X8} checksum {e.Entry.Checksum:X4} lifetime {e.At(r.Clock()).Lifetime} {(e.Purged?"PURGED":"LIVE")} OL {((e.Pdu[26]&4)!=0?1:0)} ATT {((e.Pdu[26]&16)!=0?1:0)}");
            var links=PacketLinks(t,r);
            foreach(var group in links.Where(l=>l.From==n&&l.Lan).GroupBy(l=>l.Port))
                lines.Add($"LAN {group.Key}: DIS/pseudonode {PacketLanDis(group.First(),links,r.Clock())} ({n.LevelName})");
            foreach(var link in links.Where(l=>l.From==n))lines.Add($"{link.Port} -> {link.To.Device.DisplayHostname}/{link.Remote} {(PacketUp(link,r.Clock())?"UP":Peer(link).State==1?"INIT":"DOWN")} hold {Math.Max(0,(int)Math.Ceiling(Peer(link).Expires-r.Clock()))} pending LSP {Peer(link).Pending.Count}");
        }
        foreach(var details in r.Nodes.Values.Where(n=>n.Device==d&&(tag==null||n.Tag.Equals(tag,StringComparison.OrdinalIgnoreCase))))
            foreach(var link in PacketLinks(t,r).Where(l=>l.From==details))
                foreach(var item in Peer(link).Pending.OrderBy(x=>x.Key,StringComparer.Ordinal))
                    lines.Add($"  Pending {link.Port} -> {link.To.Device.DisplayHostname}: {item.Key} seq {item.Value.Entry.Entry.Sequence:X8} checksum {item.Value.Entry.Entry.Checksum:X4} {(item.Value.Entry.Purged?"PURGED":"LIVE")} retry in {Math.Max(0,(int)Math.Ceiling(item.Value.Next-r.Clock()))}s");
        return string.Join("\n",lines.Where(x=>x.Length>0));
    }
}

public sealed partial class TopologyCliEngine
{
    private bool ExecuteIsisPacketSimulation(string[] words,out string response)
    {
        response="";if(_mode!=1||_topology==null)return false;var w=words.Select(x=>x.ToLowerInvariant()).ToArray();string c=string.Join(" ",w);
        if(c=="show isis simulation packets"){response=TopologyIsisRouting.PacketShow(_device,_topology);return true;}
        if(c is "debug isis simulation packet-mode" or "no debug isis simulation packet-mode")
        {response=TopologyIsisRouting.PacketMode(_topology,w[0]!="no");return true;}
        if(w.Length>=3&&w[0]=="debug"&&w[1]=="isis"&&w[2]=="simulation")
        {
            if(w.Length==7&&w[3]=="fault")response=TopologyIsisRouting.PacketFault(_topology,_device,words[4],w[5],w[6]);
            else if(w.Length==6&&w[3]=="timers"&&int.TryParse(w[4],out int life)&&int.TryParse(w[5],out int refresh))response=TopologyIsisRouting.PacketTimers(_topology,life,refresh);
            else response="% Simulator forms: debug isis simulation packet-mode | fault <interface> <iih|lsp|csnp|psnp> <drop|corrupt|none> | timers <lifetime> <refresh>.";
            return true;
        }
        return false;
    }
}
