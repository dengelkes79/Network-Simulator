using System;
using System.Collections.Generic;
using System.Linq;
using System.Numerics;
using System.Net;
using System.Net.Sockets;

namespace CertExamStudio_V2._0;

internal sealed record IsisLeafPrefix(uint Network,uint Mask,uint Metric)
{
    internal bool Down {get;init;}
    internal bool External {get;init;}
}
internal sealed record IsisIpv6Prefix(IPAddress Network, int Length, uint Metric, bool Down = false, bool External = false);
internal sealed record IsisLeafNode(Dictionary<string,int> Links,IsisLeafPrefix[] Prefixes,uint[] Addresses,bool Ipv4)
{
    internal bool Ipv6 { get; init; }
    internal IsisIpv6Prefix[] Ipv6Prefixes { get; init; } = Array.Empty<IsisIpv6Prefix>();
}

// RFC 5305 single-fragment, plain IPv4 profile. This decoder never treats
// interface/router-ID TLVs as reachability. Unsupported prefix attributes are
// skipped after structural validation; malformed data invalidates the node.
internal static class IsisLeafCodec
{
    internal static bool Unicast(uint ip)=>ip>=0x01000000&&ip<0xe0000000&&(ip>>24)!=127;
    internal static IsisLeafNode? Decode(byte[] p,out string error,bool allowDown=false,bool allowAuth=false)
    {
        error="Malformed/unsupported leaf LSP topology or reachability";
        if(p.Length<27)return null;
        var ipv6Prefixes = new List<IsisIpv6Prefix>();
        bool ipv6 = false;
        var links=new Dictionary<string,int>();var prefixes=new Dictionary<(uint,uint),IsisLeafPrefix>();var addresses=new HashSet<uint>();bool ipv4=false;
        for(int at=27;at<p.Length;)
        {
            if(at+2>p.Length)return null;int kind=p[at++],n=p[at++];if(at+n>p.Length)return null;
            var v=p.AsSpan(at,n);at+=n;
            if(kind==10&&!allowAuth)return null;
            if(kind==129){if(n==0)return null;ipv4|=v.Contains((byte)0xcc);ipv6|=v.Contains((byte)0x8e);}
            if(kind==132)
            {
                if(n%4!=0)return null;for(int j=0;j<n;j+=4)addresses.Add(IsisDatabaseCodec.U32(v,j));
                if(addresses.Count>64)return null;
            }
            if(kind==22)
            {
                for(int j=0;j<n;)
                {
                    if(j+11>n)return null;string id=Convert.ToHexString(v.Slice(j,7));int metric=(v[j+7]<<16)|(v[j+8]<<8)|v[j+9];int sub=v[j+10];
                    // No unverified TE/sub-TLV interpretation in this profile.
                    if(sub!=0||id[..12] is "000000000000" or "FFFFFFFFFFFF"||!links.TryAdd(id,metric)||links.Count>64)return null;j+=11;
                }
            }
            if (kind == 236 && !DecodeIpv6Prefixes(v, ipv6Prefixes, allowDown)) return null;
            if(kind==135)
            {
                for(int j=0;j<n;)
                {
                    if(j+5>n)return null;uint metric=IsisDatabaseCodec.U32(v,j);int control=v[j+4],bits=control&63;j+=5;
                    if(bits>32)return null;int bytes=(bits+7)/8;if(j+bytes>n)return null;
                    uint network=0;for(int k=0;k<bytes;k++)network|=(uint)v[j+k]<<(24-k*8);j+=bytes;
                    uint mask=bits==0?0:uint.MaxValue<<(32-bits);network&=mask; // Unused prefix bits are ignored per RFC 5305.
                    bool external=false, unsupported=false;
                    if((control&64)!=0)
                    {
                        if(j>=n)return null;int size=v[j++];if(j+size>n)return null;int end=j+size;
                        while(j<end)
                        {
                            if(j+2>end)return null;
                            int type=v[j],len=v[j+1];j+=2;
                            if(j+len>end)return null;
                            // RFC 7794 Prefix Attribute Flags, X bit.
                            if(type==4&&len==1)external|=(v[j]&0x80)!=0;
                            else unsupported=true;
                            j+=len;
                        }
                    }
                    // The physical leaf profile still excludes down routes and sub-TLVs.
                    if((!allowDown&&(control&192)!=0)||unsupported||(bits!=0&&!Unicast(network))||metric>int.MaxValue)continue;
                    var key=(network,mask);var prefix=new IsisLeafPrefix(network,mask,metric){Down=(control&128)!=0,External=external};
                    if(!prefixes.TryGetValue(key,out var old)||metric<old.Metric)prefixes[key]=prefix;
                    if(prefixes.Count>512)return null;
                }
            }
        }
        error="";return new(links,prefixes.Values.ToArray(),addresses.ToArray(),ipv4) { Ipv6 = ipv6, Ipv6Prefixes = ipv6Prefixes.ToArray() };
    }
    private static bool DecodeIpv6Prefixes(ReadOnlySpan<byte> value, List<IsisIpv6Prefix> prefixes, bool allowDown)
    {
        while (!value.IsEmpty)
        {
            if (value.Length < 6 || value[5] > 128) return false;
            uint metric = IsisDatabaseCodec.U32(value, 0);
            int flags = value[4], length = value[5], count = (length + 7) / 8;
            if (value.Length < 6 + count) return false;
            var network = Ipv6Network(value.Slice(6, count), length);
            value = value[(6 + count)..];
            if ((flags & 0x20) != 0)
            {
                if (value.IsEmpty || value.Length <= value[0]) return false;
                var subTlvs = value.Slice(1, value[0]);
                value = value[(1 + value[0])..];
                while (!subTlvs.IsEmpty)
                {
                    if (subTlvs.Length < 2 || subTlvs.Length < 2 + subTlvs[1]) return false;
                    subTlvs = subTlvs[(2 + subTlvs[1])..];
                }
                continue;
            }
            bool down = (flags & 0x80) != 0;
            if (network.IsIPv6LinkLocal || network.IsIPv6Multicast || (down && !allowDown)) continue;
            prefixes.Add(new(network, length, metric, down, (flags & 0x40) != 0));
        }
        return true;
    }

    internal static byte[] EncodeIpv6Prefixes(IEnumerable<IsisIpv6Prefix> prefixes)
    {
        var result = new List<byte>();
        var value = new List<byte>();
        foreach (var prefix in prefixes)
        {
            if (prefix.Network.AddressFamily != AddressFamily.InterNetworkV6 || prefix.Length is < 0 or > 128 ||
                prefix.Network.IsIPv6LinkLocal || prefix.Network.IsIPv6Multicast)
                throw new ArgumentException("Invalid IPv6 reachability prefix", nameof(prefixes));
            int count = (prefix.Length + 7) / 8;
            if (value.Count + 6 + count > 255)
            {
                result.AddRange(new byte[] { 236, (byte)value.Count });
                result.AddRange(value);
                value.Clear();
            }
            IsisPacketCodec.Put32(value, prefix.Metric);
            value.Add((byte)((prefix.Down ? 0x80 : 0) | (prefix.External ? 0x40 : 0)));
            value.Add((byte)prefix.Length);
            value.AddRange(Ipv6Network(prefix.Network.GetAddressBytes(), prefix.Length).GetAddressBytes().Take(count));
        }
        if (value.Count > 0)
        {
            result.AddRange(new byte[] { 236, (byte)value.Count });
            result.AddRange(value);
        }
        return result.ToArray();
    }

    internal static IPAddress Ipv6Network(ReadOnlySpan<byte> address, int length)
    {
        var bytes = new byte[16];
        int count = (length + 7) / 8;
        address[..count].CopyTo(bytes);
        if (length % 8 != 0) bytes[count - 1] &= (byte)(0xff << (8 - length % 8));
        return new IPAddress(bytes);
    }

    internal static byte[] EncodePrefixes(IsisLeafPrefix[] prefixes)
    {
        var tlvs=new List<byte>();
        var values=new List<byte>();
        void Flush()
        {
            if(values.Count==0)return;
            tlvs.Add(135);tlvs.Add((byte)values.Count);tlvs.AddRange(values);
            values.Clear();
        }
        foreach(var p in prefixes)
        {
            uint inv=~p.Mask;int bits=BitOperations.PopCount(p.Mask),bytes=(bits+7)/8;
            if(p.Mask==0||(inv&(inv+1))!=0||(p.Network&p.Mask)!=p.Network||!Unicast(p.Network)||p.Metric>16777214)
                throw new ArgumentException("Invalid selected IPv4 prefix export");
            if(values.Count+5+bytes+(p.External?4:0)>255)Flush();
            values.AddRange(new[]{(byte)(p.Metric>>24),(byte)(p.Metric>>16),(byte)(p.Metric>>8),(byte)p.Metric,(byte)(bits|(p.Down?128:0)|(p.External?64:0))});
            for(int k=0;k<bytes;k++)values.Add((byte)(p.Network>>(24-k*8)));
            if(p.External)values.AddRange(new byte[]{3,4,1,0x80});
        }
        Flush();
        return tlvs.ToArray();
    }
}

internal static partial class TopologyIsisWire
{
    private sealed class LeafState
    {
        internal IsisLeafPrefix[] Exports=Array.Empty<IsisLeafPrefix>();
        internal string Signature="",ExportReason="";
        internal TopologyStaticRouting.RouteEntry? ValidatedDefault;
        internal double ValidatedDefaultUntil;
        internal readonly HashSet<string> Candidates=new();
    }
    private static string? LeafBlocked(NetworkTopologyData t,Runtime r,Endpoint e)
    {
        if(!e.Config.Routes)return "IPv4 leaf routes disabled";
        string? blocked=OriginBlocked(r,e);if(blocked!=null)return blocked;
        if(e.Config.Router.Kind=="Layer3Switch"&&!e.Config.Router.Cli.IpRouting)return "Layer 3 switch IP routing is disabled";
        var s=e.Config.Router.Cli.RoutingFeatures.Isis;
        if(s.Summaries.Count>0||s.Imports.Any(x=>x.Protocol is not("eigrp" or "ospf"))||s.LeakL2ToL1||s.NxosL1ToL2||s.UpPolicyConfigured)
            return "Wire leaf routes do not support summaries, sources other than internal EIGRP/OSPF, or level leaking";
        if(RemoteDis(e,r.Clock()) is not {} peer||e.Db.Dis!=peer.SystemId||e.Db.LanId!=peer.LanId)
            return "Requires a confirmed physical peer acting as remote DIS";
        if(!IsisLeafCodec.Unicast(e.Config.Address)||e.Config.Mask==0||e.Config.Mask==uint.MaxValue)
            return "Requires an addressed IPv4 LAN interface";
        if(!TopologyDevicePower.Ready(e.Config.Router)||!TopologyLinkRuntime.IsOperational(t,e.Config.Router,e.Config.Port))return "Physical interface unavailable";
        if(s.Imports.Count>0&&e.Config.Router.Cli.BgpEnabled)return "Wire IGP export requires BGP disabled";
        return null;
    }
    private const string ExportsReady="Selected passive prefixes and filtered internal EIGRP/OSPF exports enabled";
    private static IsisLeafPrefix[] LeafExports(NetworkTopologyData t,Runtime r,Endpoint e,out string reason)
    {
        string? blocked=LeafBlocked(t,r,e);reason=blocked??ExportsReady;if(blocked!=null)return Array.Empty<IsisLeafPrefix>();
        var router=e.Config.Router;var s=router.Cli.RoutingFeatures.Isis;var output=new List<IsisLeafPrefix>();
        foreach(var (port,nic) in router.Cli.Running.ToArray())
        {
            if(port.Equals(e.Config.Port,StringComparison.OrdinalIgnoreCase)||!nic.AdminUp||!nic.IsisEnabled||
                !TopologyBgpUnderlay.Up(router,port,t)||
                nic.IsisProcessTag.Length>0&&!nic.IsisProcessTag.Equals(s.Tag,StringComparison.OrdinalIgnoreCase)||
                !nic.IsisPassive&&!s.PassiveInterfaces.Contains(port)||
                !TopologyStaticRouting.ParseIp(nic.Address,out uint ip)||!IsisLeafCodec.Unicast(ip)||
                !TopologyStaticRouting.ParseMask(nic.Mask,out uint mask)||mask==0||!IsisLeafCodec.Unicast(ip&mask))continue;
            string level=nic.IsisCircuitType.Length==0?s.Level:nic.IsisCircuitType;
            if(e.Config.Level==1&&level=="level-2-only"||e.Config.Level==2&&level=="level-1")continue;
            int metric=(e.Config.Level==1?nic.IsisMetricL1:nic.IsisMetricL2)??nic.IsisMetric??0;
            if(metric is <0 or >16777214){reason="Invalid selected passive export metric; all exports suppressed";return Array.Empty<IsisLeafPrefix>();}
            output.Add(new(ip&mask,mask,(uint)metric));
        }
        // Import only native internal EIGRP successors and OSPF routes: no externals, wire
        // candidates, common RIB reads, defaults or prefixes already received from
        // the remote DIS. A prefix-list match is mandatory on every permit clause.
        var remote=new HashSet<(uint,uint)>();
        foreach(var lsp in e.Db.Lsps.Values.Where(x=>!x.Purged&&r.Clock()<x.Expires))
        {
            var node=IsisLeafCodec.Decode(lsp.Bytes,out _);if(node!=null)foreach(var p in node.Prefixes)remote.Add((p.Network,p.Mask));
        }
        // Prefer native internal EIGRP (AD 90) over same-prefix OSPF (AD 110),
        // even when only the OSPF rule permits the prefix. Do not scan the common
        // RIB here: its wire candidate calculation calls this method.
        var eigrp=router.Cli.EigrpEnabled?TopologyEigrpRouting.Learned(router,t).ToArray():Array.Empty<TopologyEigrpRouting.LearnedRoute>();
        var eigrpKeys=eigrp.Select(x=>(x.Network,x.Mask)).ToHashSet();
        foreach(var rule in s.Imports.Where(x=>(x.Protocol is "eigrp" or "ospf")&&(x.Level=="both"||x.Level=="L"+e.Config.Level)))
        {
            bool ospf=rule.Protocol=="ospf";
            if(ospf? !router.Cli.OspfEnabled||!(rule.Process==router.Cli.OspfProcessId.ToString()||router.ComponentModel=="CiscoNexus"&&rule.Process==router.Cli.RoutingFeatures.NxosOspfTag):
                !router.Cli.EigrpEnabled||rule.Process!=router.Cli.EigrpAs.ToString())continue;
            var clauses=router.Cli.RouteMaps.Where(x=>x.Name.Equals(rule.RouteMap,StringComparison.OrdinalIgnoreCase)).ToArray();
            if(rule.RouteMap.Length==0||clauses.Length==0||clauses.Any(x=>x.Permit&&x.MatchPrefixList.Length==0))
            {reason="Wire IGP export requires a route-map with prefix-list matches on every permit clause";return Array.Empty<IsisLeafPrefix>();}
            var routes=ospf?TopologyOspfRouting.Learned(router,t).Select(x=>(x.Network,x.Mask,x.Port)):
                eigrp.Select(x=>(x.Network,x.Mask,x.Port));
            foreach(var route in routes)
            {
                if(route.Mask==0||!IsisLeafCodec.Unicast(route.Network)||route.Port.Equals(e.Config.Port,StringComparison.OrdinalIgnoreCase)||
                    (route.Network== (e.Config.Address&e.Config.Mask)&&route.Mask==e.Config.Mask)||remote.Contains((route.Network,route.Mask))||
                    TopologyRedistribution.ConnectedOrStaticWins(router,t,route.Network,route.Mask,ospf?110:90)||
                    ospf&&eigrpKeys.Contains((route.Network,route.Mask)))continue;
                var policy=TopologyIsisRouting.InterlevelPolicy(router,rule.RouteMap,route.Network,route.Mask);
                int metric=policy.Metric??rule.Metric;
                if(policy.Permit&&metric>=0&&metric<=16777214)output.Add(new(route.Network,route.Mask,(uint)metric));
            }
        }
        var prefixes=output.GroupBy(x=>(x.Network,x.Mask)).Select(g=>g.MinBy(x=>x.Metric)!).OrderBy(x=>x.Network).ThenBy(x=>x.Mask).ToArray();
        if(prefixes.Length>64){reason="Selected prefix export limit 64 exceeded; all exports suppressed";return Array.Empty<IsisLeafPrefix>();}
        return prefixes;
    }
    private static string PrefixSignature(IEnumerable<IsisLeafPrefix> p)=>string.Join(";",p.Select(x=>$"{x.Network:X8}:{x.Mask:X8}:{x.Metric}"));
    private static void UpdateExports(NetworkTopologyData t,Runtime r,Endpoint e)
    {
        if(!e.Config.Routes)return;
        e.Leaf.Exports=LeafExports(t,r,e,out string reason);e.Leaf.Signature=PrefixSignature(e.Leaf.Exports);e.Leaf.ExportReason=reason;
    }
    private static TopologyStaticRouting.RouteEntry[] LeafCandidates(NetworkTopologyData t,Runtime r,Endpoint e,out string reason)
    {
        var retained=e.Leaf.ValidatedDefault;
        e.Leaf.ValidatedDefault=null;
        reason=LeafBlocked(t,r,e)??"";if(reason.Length>0)return Array.Empty<TopologyStaticRouting.RouteEntry>();
        var current=LeafExports(t,r,e,out string exportReason);
        if(exportReason!=ExportsReady){reason=exportReason;return Array.Empty<TopologyStaticRouting.RouteEntry>();}
        var db=e.Db;string routerId=db.Dis+"0000",pseudoId=db.LanId+"00";
        var local=e.Local.Entry;
        if(local==null||!db.FullInventory||r.Clock()-db.InventoryAt>=30||
            db.Inventory.Keys.Any(id=>!id.EndsWith("00",StringComparison.Ordinal))||
            !db.Inventory.TryGetValue(local.Id,out var listed)||listed.Lifetime==0)
        {reason="Waiting for fresh full-range DIS inventory with local LSP and no fragments";return Array.Empty<TopologyStaticRouting.RouteEntry>();}

        bool synchronized=e.Local.Confirmed&&e.Local.PrefixSignature==PrefixSignature(current)&&
            listed.Sequence==local.Sequence&&listed.Checksum==local.Checksum;
        double validatedUntil=db.InventoryAt+30;
        var nodes=new List<IsisLeafNode>();
        foreach(string id in new[]{routerId,pseudoId})
        {
            if(!db.Inventory.TryGetValue(id,out var wanted)||wanted.Lifetime==0||!db.Lsps.TryGetValue(id,out var lsp)||lsp.Purged||r.Clock()>=lsp.Expires)
            {reason="Waiting for live router/pseudonode LSPs in DIS inventory";return Array.Empty<TopologyStaticRouting.RouteEntry>();}
            validatedUntil=Math.Min(validatedUntil,lsp.Expires);
            synchronized&=lsp.Entry.Sequence==wanted.Sequence&&lsp.Entry.Checksum==wanted.Checksum;
            var node=IsisLeafCodec.Decode(lsp.Bytes,out string error);
            if(node==null){reason=error;return Array.Empty<TopologyStaticRouting.RouteEntry>();}nodes.Add(node);
        }
        var remote=nodes[0];var pseudo=nodes[1];
        if(!remote.Ipv4||remote.Links.Count!=1||!remote.Links.TryGetValue(db.LanId,out int reverse)||reverse>=16777215||
            !pseudo.Links.ContainsKey(e.Config.SystemId+"00")||!pseudo.Links.ContainsKey(db.Dis+"00")||
            pseudo.Links.Values.Any(metric=>metric!=0)||pseudo.Prefixes.Length!=0)
        {reason="Requires reciprocal DIS LAN topology with zero-cost pseudonode links";return Array.Empty<TopologyStaticRouting.RouteEntry>();}
        bool defaultOnly=e.Peers.Count!=1||db.Inventory.Count!=3||db.Pending.Count!=0||pseudo.Links.Count!=2;
        var peer=RemoteDis(e,r.Clock())!;uint mask=e.Config.Mask,network=e.Config.Address&mask;
        var nextHops=peer.Addresses.Distinct().Where(ip=>IsisLeafCodec.Unicast(ip)&&ip!=e.Config.Address&&(ip&mask)==network&&
            (BitOperations.PopCount(mask)>=31||ip!=network&&ip!=(network|~mask))).ToArray();
        if(nextHops.Length!=1){reason="Requires one unambiguous on-link IPv4 next hop in remote Hello";return Array.Empty<TopologyStaticRouting.RouteEntry>();}
        var localAddresses=e.Config.Router.Cli.Running.Values.Where(n=>TopologyStaticRouting.ParseIp(n.Address,out _)).Select(n=>{TopologyStaticRouting.ParseIp(n.Address,out uint ip);return ip;}).ToHashSet();
        reason=defaultOnly?"Expanded DIS inventory: direct default only":"IPv4 direct-peer leaf candidates enabled; common RIB preference applies";
        var candidates=remote.Prefixes.Where(p=>(!defaultOnly||p.Mask==0)&&!localAddresses.Contains(p.Network)&&
            !e.Config.Router.Cli.Running.Any(n=>n.Value.AdminUp&&TopologyStaticRouting.ParseIp(n.Value.Address,out uint ip)&&TopologyStaticRouting.ParseMask(n.Value.Mask,out uint m)&&p.Mask==m&&p.Network==(ip&m))&&
            (long)e.Config.Metric+p.Metric<=int.MaxValue)
            .Select(p=>new TopologyStaticRouting.RouteEntry{Network=p.Network,Mask=p.Mask,NextHop=nextHops[0],Port=e.Config.Port,Distance=115,
                Metric=(int)(e.Config.Metric+p.Metric),Code='i',IsisLevel="L"+e.Config.Level,Wire=true}).ToArray();
        var defaultRoute=candidates.FirstOrDefault(p=>p.Mask==0);
        if(synchronized)
        {
            e.Leaf.ValidatedDefault=defaultRoute;
            e.Leaf.ValidatedDefaultUntil=validatedUntil;
            return candidates;
        }

        // Continue forwarding an already validated default while versions catch
        // up, provided the live LSPs still support the same path and metric.
        if(retained!=null&&r.Clock()<e.Leaf.ValidatedDefaultUntil&&defaultRoute!=null&&retained.NextHop==defaultRoute.NextHop&&retained.Metric==defaultRoute.Metric)
        {
            e.Leaf.ValidatedDefault=retained;
            reason="DIS LSP versions synchronizing, validated default retained";
            return new[]{retained};
        }
        reason="Waiting for local and remote LSP versions matching DIS inventory";
        return Array.Empty<TopologyStaticRouting.RouteEntry>();
    }
    internal static TopologyStaticRouting.RouteEntry[] WireRoutes(NetworkTopologyData t,TopologyDevice router)
    {
        if(!States.TryGetValue(t,out var r))return Array.Empty<TopologyStaticRouting.RouteEntry>();
        var valid=Configs(t,new List<string>()).ToHashSet();
        return r.Endpoints.Values.Where(e=>e.Config.Router==router&&e.Config.Routes&&valid.Contains(e.Config)).SelectMany(e=>LeafCandidates(t,r,e,out _)).ToArray();
    }
    private static void LeafEvent(NetworkTopologyData t,Endpoint e,string message)=>
        TopologyIsisRouting.RecordWire(t,e.Config.Router,$"%ISIS-5-WIRE_ROUTE: L{e.Config.Level} on {e.Config.Port}: {message}; direct-peer leaf preview; common RIB preference applies");
    private static void LeafPoll(NetworkTopologyData t,Runtime r,Endpoint e)
    {
        if(!e.Config.Routes)return;
        var current=LeafCandidates(t,r,e,out _).Select(x=>$"{TopologyStaticRouting.Format(x.Network)}/{BitOperations.PopCount(x.Mask)} [115/{x.Metric}] via {TopologyStaticRouting.Format(x.NextHop)}").ToHashSet();
        foreach(string p in current.Except(e.Leaf.Candidates))LeafEvent(t,e,"candidate added: "+p);
        foreach(string p in e.Leaf.Candidates.Except(current))LeafEvent(t,e,"candidate withdrawn: "+p);
        e.Leaf.Candidates.Clear();e.Leaf.Candidates.UnionWith(current);
    }
    private static void LeafClear(NetworkTopologyData t,Endpoint e,string reason)
    {
        e.Leaf.ValidatedDefault=null;
        foreach(string p in e.Leaf.Candidates)LeafEvent(t,e,"candidate withdrawn: "+p+"; "+reason);e.Leaf.Candidates.Clear();
    }
    private static IEnumerable<string> LeafDiagnostics(NetworkTopologyData t,Runtime r,Endpoint e)
    {
        if(!e.Config.Routes)yield break;
        var routes=LeafCandidates(t,r,e,out string reason);
        yield return $"  IPv4 leaf routes: exports {e.Leaf.Exports.Length}/64; candidates {routes.Length}; {reason}; {e.Leaf.ExportReason}";
        if(routes.Any(route=>route.Mask==0)&&TopologyStaticRouting.Best(e.Config.Router,t,0) is {Mask:0,Code:'i',Wire:true} installed&&installed.Port==e.Config.Port)
            yield return "    Default route installed in the RIB";
        foreach(var p in e.Leaf.Exports)yield return $"    Export {TopologyStaticRouting.Format(p.Network)}/{BitOperations.PopCount(p.Mask)} metric {p.Metric}";
        foreach(var p in routes)yield return $"    Candidate {TopologyStaticRouting.Format(p.Network)}/{BitOperations.PopCount(p.Mask)} [115/{p.Metric}] via {TopologyStaticRouting.Format(p.NextHop)}, {p.Port} (wire)";
    }
}
