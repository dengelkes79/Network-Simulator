using System;
using System.Collections.Generic;
using System.Linq;

namespace CertExamStudio_V2._0;

// Area-local SPF over validated wire Type 1/2 LSAs. No synthetic graph or host routes.
internal static class TopologyOspfSpfWire
{
    internal sealed record Route(uint Network,uint Mask,uint NextHop,int Cost);
    private sealed record Link(uint Id,uint Data,byte Type,int Cost);
    private sealed record Router(uint Id,Link[] Links);
    private sealed record Network(uint Id,uint AdvertisingRouter,uint Mask,uint[] Routers)
    {internal string Key=>"N:"+Id+":"+AdvertisingRouter;}
    private sealed record Edge(string Target,int Cost);
    private const int Infinity=0xffffff;
    private static string R(uint id)=>"R:"+id;
    private static bool Mask(uint mask){uint inverse=~mask;return (inverse&unchecked(inverse+1))==0;}
    private static bool Unicast(uint ip)=>ip>0&&ip<0xe0000000;
    internal static Route[] Calculate(IEnumerable<OspfWireLsa> database,uint rootId,uint address,uint mask)=>Calculate(database,rootId,address,mask,out _);
    internal static Route[] Calculate(IEnumerable<OspfWireLsa> database,uint rootId,uint address,uint mask,out string status)
    {
        status="SPF complete";
        var live=database.Where(l=>l.Header.Age<3600).ToArray();var routers=new Dictionary<uint,Router>();var networks=new List<Network>();
        foreach(var lsa in live)
        {
            var b=lsa.Bytes;
            if(lsa.Header.Type==1)
            {
                var links=new List<Link>();int at=24,count=CloudEthernetWire.R16(b,22);
                for(int i=0;i<count;i++){links.Add(new(CloudEthernetWire.R32(b,at),CloudEthernetWire.R32(b,at+4),b[at+8],CloudEthernetWire.R16(b,at+10)));at+=12+4*b[at+9];}
                routers[lsa.Header.AdvertisingRouter]=new(lsa.Header.AdvertisingRouter,links.ToArray());
            }
            else if(lsa.Header.Type==2&&Unicast(lsa.Header.Identity))
            {
                uint networkMask=CloudEthernetWire.R32(b,20);if(!Mask(networkMask))continue;
                networks.Add(new(lsa.Header.Identity,lsa.Header.AdvertisingRouter,networkMask,Enumerable.Range(0,(b.Length-24)/4).Select(i=>CloudEthernetWire.R32(b,24+4*i)).Distinct().ToArray()));
            }
        }
        if(!routers.TryGetValue(rootId,out var root)){status="SPF held: local Router-LSA unavailable or MaxAge";return Array.Empty<Route>();}
        // Reject ambiguous/stale DR identities and require the originating DR's own backlink.
        networks=networks.Where(n=>networks.Count(x=>x.Id==n.Id)==1&&n.Routers.Contains(n.AdvertisingRouter)&&
            routers.TryGetValue(n.AdvertisingRouter,out var dr)&&dr.Links.Any(l=>l.Type==2&&l.Id==n.Id)).ToList();
        var graph=new Dictionary<string,List<Edge>>();
        foreach(var router in routers.Values)graph[R(router.Id)]=new();foreach(var network in networks)graph[network.Key]=new();
        foreach(var router in routers.Values)
        foreach(var link in router.Links)
        {
            if(link.Type==1&&routers.TryGetValue(link.Id,out var peer)&&peer.Links.Any(l=>l.Type==1&&l.Id==router.Id))graph[R(router.Id)].Add(new(R(peer.Id),link.Cost));
            if(link.Type==2)
            foreach(var network in networks.Where(n=>n.Id==link.Id&&n.Routers.Contains(router.Id)&&Unicast(link.Data)&&(link.Data&n.Mask)==(n.Id&n.Mask)))
            {graph[R(router.Id)].Add(new(network.Key,link.Cost));graph[network.Key].Add(new(R(router.Id),0));}
        }
        // For directly attached broadcast neighbors, the LSA Link Data is the gateway IP,
        // not the router ID. DROTHER-to-DROTHER forwarding need not have a FULL adjacency.
        var first=new List<(uint Router,uint Hop,int Cost)>();
        foreach(var link in root.Links)
        {
            if(link.Type==1&&routers.TryGetValue(link.Id,out var peer)&&peer.Links.Any(l=>l.Type==1&&l.Id==rootId))
            {
                foreach(var back in peer.Links.Where(l=>l.Type==1&&l.Id==rootId))
                    if(OnLink(back.Data,address,mask))first.Add((peer.Id,back.Data,link.Cost));
            }
            if(link.Type==2)
            foreach(var network in networks.Where(n=>n.Id==link.Id&&n.Routers.Contains(rootId)&&n.Mask==mask&&(address&mask)==(n.Id&mask)))
            foreach(uint id in network.Routers.Where(id=>id!=rootId))
            if(routers.TryGetValue(id,out var attached))
            foreach(var back in attached.Links.Where(l=>l.Type==2&&l.Id==network.Id))
                if(OnLink(back.Data,address,mask))first.Add((id,back.Data,link.Cost));
        }
        var candidates=new List<Route>();
        var initial=first.Distinct().ToArray();
        if(initial.Length==0){status="SPF held: no reciprocal on-link SPF seed; check DR/Network-LSA or p2p backlink";return Array.Empty<Route>();}
        if(initial.Length>64){status="SPF held: next-hop seed limit exceeded (64)";return Array.Empty<Route>();}
        foreach(var next in initial)
        {
            var distances=Distances(graph,R(next.Router),next.Cost,R(rootId));
            foreach(var router in routers.Values.Where(v=>v.Id!=rootId))
            if(distances.TryGetValue(R(router.Id),out int cost))
            foreach(var stub in router.Links.Where(l=>l.Type==3&&Mask(l.Data)))
                if((long)cost+stub.Cost<Infinity)candidates.Add(new(stub.Id&stub.Data,stub.Data,next.Hop,cost+stub.Cost));
            foreach(var network in networks)
                if(distances.TryGetValue(network.Key,out int cost)&&cost<Infinity)candidates.Add(new(network.Id&network.Mask,network.Mask,next.Hop,cost));
            if(candidates.Count>4096){status="SPF held: candidate path limit exceeded (4096)";return Array.Empty<Route>();}
        }
        var owned=root.Links.Where(l=>l.Type==3&&Mask(l.Data)).Select(l=>(l.Id&l.Data,l.Data)).Append((address&mask,mask)).ToHashSet();
        return candidates.Where(p=>!owned.Contains((p.Network,p.Mask))).GroupBy(p=>(p.Network,p.Mask)).SelectMany(g=>g.Where(p=>p.Cost==g.Min(x=>x.Cost)).DistinctBy(p=>p.NextHop).OrderBy(p=>p.NextHop).Take(4)).ToArray();
    }
    // Bounded external E2 support: validated Type-5 LSAs with an on-link forwarding
    // address or a reciprocal directly attached ASBR are eligible.
    internal static Route[] ExternalType2(IEnumerable<OspfWireLsa> database,uint rootId,uint address,uint mask)
    {
        var live=database.Where(l=>l.Header.Age<3600).ToArray();
        if(!live.Any(l=>l.Header.Type==1&&l.Header.AdvertisingRouter==rootId))return Array.Empty<Route>();
        var asbrs=live.Where(l=>l.Header.Type==1).Select(l=>l.Header.AdvertisingRouter).ToHashSet();
        var candidates=new List<Route>();
        foreach(var lsa in live.Where(l=>l.Header.Type==5))
        {
            var b=lsa.Bytes;
            if(b.Length<36||!asbrs.Contains(lsa.Header.AdvertisingRouter))continue;
            uint prefixMask=CloudEthernetWire.R32(b,20);
            uint metricField=CloudEthernetWire.R32(b,24);
            int metric=(int)(metricField&0x00ffffff);
            uint forward=CloudEthernetWire.R32(b,28);
            if((metricField&0x80000000)==0||metric<=0||metric>=Infinity||!Mask(prefixMask))continue;
            // RFC 2328: forwarding address zero means route via the advertising ASBR.
            // Require reciprocal, checksum-validated Type 1/2 topology evidence of
            // the ASBR on this LAN; never infer reachability from a Hello alone.
            uint nextHop=forward==0
                ?DirectAsbrHop(live,rootId,lsa.Header.AdvertisingRouter,address,mask)
                :OnLink(forward,address,mask)?forward:0;
            if(nextHop==0)continue;
            candidates.Add(new(lsa.Header.Identity&prefixMask,prefixMask,nextHop,metric));
        }
        return candidates.GroupBy(p=>(p.Network,p.Mask))
            .SelectMany(g=>g.Where(p=>p.Cost==g.Min(x=>x.Cost)).DistinctBy(p=>p.NextHop).Take(4)).ToArray();
    }
    // E1 metric includes the internal SPF cost to the forwarding ASBR.
    // This stage supports directly attached, reciprocally verified ASBRs.
    internal static Route[] ExternalType1(IEnumerable<OspfWireLsa> database,uint rootId,uint address,uint mask)
    {
        var live=database.Where(l=>l.Header.Age<3600).ToArray();
        var local=live.FirstOrDefault(l=>l.Header.Type==1&&l.Header.AdvertisingRouter==rootId);
        if(local==null)return Array.Empty<Route>();
        var localLinks=RouterLinks(local).ToArray();
        var asbrs=live.Where(l=>l.Header.Type==1).Select(l=>l.Header.AdvertisingRouter).ToHashSet();
        var candidates=new List<Route>();
        foreach(var lsa in live.Where(l=>l.Header.Type==5&&asbrs.Contains(l.Header.AdvertisingRouter)))
        {
            var b=lsa.Bytes;
            if(b.Length<36)continue;
            uint prefixMask=CloudEthernetWire.R32(b,20),metricField=CloudEthernetWire.R32(b,24);
            int external=(int)(metricField&0x00ffffff);
            if((metricField&0x80000000)!=0||external<=0||external>=Infinity||!Mask(prefixMask))continue;
            uint forwarding=CloudEthernetWire.R32(b,28);
            uint nextHop=forwarding==0
                ?DirectAsbrHop(live,rootId,lsa.Header.AdvertisingRouter,address,mask)
                :OnLink(forwarding,address,mask)?forwarding:0;
            if(nextHop==0)continue;
            // Direct ASBR on point-to-point or broadcast transit network.
            // The cost is taken from the local Router-LSA, not hardcoded.
            var remote=live.FirstOrDefault(l=>l.Header.Type==1&&l.Header.AdvertisingRouter==lsa.Header.AdvertisingRouter);
            if(remote==null)continue;
            var remoteLinks=RouterLinks(remote).ToArray();
            var costs=localLinks.Where(l=>l.Type==1&&l.Id==lsa.Header.AdvertisingRouter&&
                remoteLinks.Any(back=>back.Type==1&&back.Id==rootId&&back.Data==nextHop))
                .Select(l=>l.Cost).Concat(localLinks.Where(l=>l.Type==2&&
                remoteLinks.Any(back=>back.Type==2&&back.Id==l.Id&&OnLink(back.Data,address,mask))&&
                live.Any(n=>n.Header.Type==2&&n.Header.Identity==l.Id&&n.Bytes.Length>=32&&
                    CloudEthernetWire.R32(n.Bytes,20)==mask&&
                    (n.Header.Identity&mask)==(address&mask)&&
                    Enumerable.Range(0,(n.Bytes.Length-24)/4).Select(i=>CloudEthernetWire.R32(n.Bytes,24+i*4))
                        .Contains(rootId)&&
                    Enumerable.Range(0,(n.Bytes.Length-24)/4).Select(i=>CloudEthernetWire.R32(n.Bytes,24+i*4))
                        .Contains(lsa.Header.AdvertisingRouter)))
                .Select(l=>l.Cost)).Where(cost=>cost>0).ToArray();
            if(costs.Length==0)continue;
            int internalCost=costs.Min();
            if((long)external+internalCost>=Infinity)continue;
            candidates.Add(new(lsa.Header.Identity&prefixMask,prefixMask,nextHop,external+internalCost));
        }
        return candidates.GroupBy(p=>(p.Network,p.Mask))
            .SelectMany(g=>g.Where(p=>p.Cost==g.Min(x=>x.Cost)).DistinctBy(p=>p.NextHop).Take(4)).ToArray();
    }
    private static uint DirectAsbrHop(OspfWireLsa[] live,uint rootId,uint asbrId,uint address,uint mask)
    {
        if(asbrId==rootId)return 0;
        var local=live.FirstOrDefault(l=>l.Header.Type==1&&l.Header.AdvertisingRouter==rootId);
        var remote=live.FirstOrDefault(l=>l.Header.Type==1&&l.Header.AdvertisingRouter==asbrId);
        if(local==null||remote==null)return 0;
        // Reciprocal point-to-point Router-LSA links.
        foreach(var link in RouterLinks(local).Where(l=>l.Type==1&&l.Id==asbrId))
        foreach(var back in RouterLinks(remote).Where(l=>l.Type==1&&l.Id==rootId))
            if(OnLink(back.Data,address,mask))return back.Data;
        // Broadcast transit network: both routers must link to the same
        // validated Network-LSA, and the DR must be listed as attached.
        foreach(var link in RouterLinks(local).Where(l=>l.Type==2))
        foreach(var back in RouterLinks(remote).Where(l=>l.Type==2&&l.Id==link.Id))
        {
            if(!OnLink(back.Data,address,mask))continue;
            var network=live.FirstOrDefault(l=>l.Header.Type==2&&l.Header.Identity==link.Id);
            if(network==null||network.Bytes.Length<28)continue;
            uint netmask=CloudEthernetWire.R32(network.Bytes,20);
            if(netmask!=mask||(link.Id&mask)!=(address&mask))continue;
            var members=Enumerable.Range(0,(network.Bytes.Length-24)/4)
                .Select(i=>CloudEthernetWire.R32(network.Bytes,24+i*4)).ToHashSet();
            if(members.Contains(rootId)&&members.Contains(asbrId)&&members.Contains(network.Header.AdvertisingRouter))
                return back.Data;
        }
        return 0;
    }
    private static IEnumerable<Link> RouterLinks(OspfWireLsa lsa)
    {
        var b=lsa.Bytes;
        if(b.Length<24)return Array.Empty<Link>();
        var links=new List<Link>();
        int count=CloudEthernetWire.R16(b,22),at=24;
        for(int i=0;i<count;i++)
        {
            if(at+12>b.Length)return Array.Empty<Link>();
            int size=12+4*b[at+9];
            if(at+size>b.Length)return Array.Empty<Link>();
            links.Add(new(CloudEthernetWire.R32(b,at),CloudEthernetWire.R32(b,at+4),b[at+8],CloudEthernetWire.R16(b,at+10)));
            at+=size;
        }
        return at==b.Length?links:Array.Empty<Link>();
    }
    private static bool OnLink(uint ip,uint address,uint mask)=>Unicast(ip)&&ip!=address&&(ip&mask)==(address&mask)&&
        (mask>=0xfffffffe||((ip&~mask)!=0&&(ip&~mask)!=~mask));
    private static Dictionary<string,int> Distances(Dictionary<string,List<Edge>> graph,string start,int initial,string forbidden)
    {
        var distances=new Dictionary<string,int>{{start,initial}};var queue=new PriorityQueue<string,int>();queue.Enqueue(start,initial);
        while(queue.TryDequeue(out var vertex,out int cost))
        {
            if(distances[vertex]!=cost)continue;
            foreach(var edge in graph[vertex])
            {
                long total=(long)cost+edge.Cost;if(edge.Target==forbidden||total>=Infinity)continue;
                if(!distances.TryGetValue(edge.Target,out int old)||total<old){distances[edge.Target]=(int)total;queue.Enqueue(edge.Target,(int)total);}
            }
        }
        return distances;
    }
}

internal static partial class TopologyOspfWire
{
    private static string ForwardMode(Endpoint e)=>e.Config.TopologyPreview&&e.Config.Cloud.Cli.Cloud.RoutedIpv4Preview?"routed IPv4 preview enabled":"physical forwarding pending";
    private static string RouteMode(Endpoint e)=>e.Config.TopologyPreview?"same-area topology exchange and wire routes enabled; "+ForwardMode(e):e.Config.RoutePreview?"intra-area wire route installation enabled; packet forwarding pending":"local route installation disabled";
    private static bool SpfReady(NetworkTopologyData t,Runtime r,Endpoint e)=>e.Config.RoutePreview&&e.Config.SyncPreview&&e.Origin is {Failed:false,Lsa:not null}&&
        TopologyDevicePower.Ready(e.Config.Router)&&TopologyCloudBridge.OspfClouds(t).Contains(e.Config.Cloud)&&TopologyLinkRuntime.IsOperational(t,e.Config.Router,e.Config.Port)&&
        e.Neighbors.Values.Any(p=>p.State=="FULL"&&r.Clock()-p.Last<e.Config.Dead&&p.Description?.Sync?.ExchangeDone==true&&p.Description.Lsas is {Failed:false});
    internal static TopologyStaticRouting.RouteEntry[] WireRoutes(NetworkTopologyData t,TopologyDevice router)
    {
        if(TopologyOspfLsdb.Building||!States.TryGetValue(t,out var r))return Array.Empty<TopologyStaticRouting.RouteEntry>();
        var valid=Configs(t).ToHashSet();
        return r.Endpoints.Values.Where(e=>valid.Contains(e.Config)&&SpfReady(t,r,e)&&valid.Count(c=>c.Router==e.Config.Router&&c.SyncPreview)==1)
            .SelectMany(e=>(e.Config.TopologyPreview?ModelRoutes(t,r,e,router):e.Config.Router==router?SpfCandidates(r,e):Array.Empty<TopologyStaticRouting.RouteEntry>()).Concat(e.Config.Router==router?ExternalCandidates(r,e).Concat(ExternalType1Candidates(r,e)):Array.Empty<TopologyStaticRouting.RouteEntry>())).ToArray();
    }
    private static TopologyStaticRouting.RouteEntry[] SpfCandidates(Runtime r,Endpoint e)=>SpfCandidates(r,e,out _);
    private static TopologyStaticRouting.RouteEntry[] SpfCandidates(Runtime r,Endpoint e,out string status)=>TopologyOspfSpfWire.Calculate(WireDatabase(r,e).Values,e.Config.Id,e.Config.Address,e.Config.Mask,out status)
        .Select(p=>new TopologyStaticRouting.RouteEntry{Network=p.Network,Mask=p.Mask,NextHop=p.NextHop,Port=e.Config.Port,Code='O',Distance=110,Metric=p.Cost,Wire=true}).ToArray();
    private static TopologyStaticRouting.RouteEntry[] ExternalCandidates(Runtime r,Endpoint e)=>
        TopologyOspfSpfWire.ExternalType2(WireDatabase(r,e).Values,e.Config.Id,e.Config.Address,e.Config.Mask)
            .Select(p=>new TopologyStaticRouting.RouteEntry{Network=p.Network,Mask=p.Mask,NextHop=p.NextHop,Port=e.Config.Port,Code='F',Distance=110,Metric=p.Cost,Wire=true}).ToArray();
    private static TopologyStaticRouting.RouteEntry[] ExternalType1Candidates(Runtime r,Endpoint e)=>
        TopologyOspfSpfWire.ExternalType1(WireDatabase(r,e).Values,e.Config.Id,e.Config.Address,e.Config.Mask)
            .Select(p=>new TopologyStaticRouting.RouteEntry{Network=p.Network,Mask=p.Mask,NextHop=p.NextHop,Port=e.Config.Port,Code='E',Distance=110,Metric=p.Cost,Wire=true}).ToArray();
    private static string Prefix(uint network,uint mask)=>TopologyStaticRouting.Format(network)+"/"+System.Numerics.BitOperations.PopCount(mask);
    private static void RoutePoll(NetworkTopologyData t,Runtime r,Endpoint e)
    {
        var current=SpfReady(t,r,e)?(e.Config.TopologyPreview?ModelRoutes(t,r,e,e.Config.Router).ToArray():SpfCandidates(r,e)).Concat(ExternalCandidates(r,e)).Concat(ExternalType1Candidates(r,e)).ToArray():Array.Empty<TopologyStaticRouting.RouteEntry>();
        var signature=current.Select(p=>$"{Prefix(p.Network,p.Mask)} [{p.Distance}/{p.Metric}] via {TopologyStaticRouting.Format(p.NextHop)}, {p.Port}").ToHashSet(StringComparer.Ordinal);
        foreach(var added in signature.Except(e.SpfCandidates))Event(t,e,"Wire SPF candidate added: "+added+"; common RIB preference applies");
        foreach(var removed in e.SpfCandidates.Except(signature))Event(t,e,"Wire SPF candidate withdrawn: "+removed);
        e.SpfCandidates=signature;
    }
    private static void RouteWithdraw(NetworkTopologyData t,Endpoint e,string reason)
    {foreach(var p in e.SpfCandidates)Event(t,e,"Wire SPF candidate withdrawn: "+p+"; "+reason);e.SpfCandidates.Clear();}
    private static string[] RouteDiagnostics(NetworkTopologyData t,Runtime r,Endpoint e)
    {
        if(!e.Config.RoutePreview)return Array.Empty<string>();
        string status="waiting for FULL synchronization";
        var candidates=SpfReady(t,r,e)?(e.Config.TopologyPreview?ModelRoutes(t,r,e,e.Config.Router).ToArray():SpfCandidates(r,e,out status)).Concat(ExternalCandidates(r,e)).Concat(ExternalType1Candidates(r,e)).ToArray():Array.Empty<TopologyStaticRouting.RouteEntry>();
        if(e.Config.TopologyPreview)status=e.ModelStatus;
        return new[]{$"  Wire SPF: intra-area Type 1/2 plus directly resolved Type 5 E1/E2; candidates {candidates.Length}; {(SpfReady(t,r,e)?"FULL gate satisfied":"waiting for live FULL synchronization")}; {status}; common RIB distance/metric preference applies; {ForwardMode(e)}"}
            .Concat(candidates.Select(p=>$"    Candidate: {(p.Code=='F'?"O E2":p.Code=='E'?"O E1":"O")} {Prefix(p.Network,p.Mask)} [110/{p.Metric}] via {TopologyStaticRouting.Format(p.NextHop)}, {p.Port} (wire)")).ToArray();
    }
}
