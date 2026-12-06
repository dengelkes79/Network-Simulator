using System;
using System.Collections.Generic;
using System.Linq;

namespace CertExamStudio_V2._0;

// Bounded same-area translation of the modeled router's received Type 1/2 graph.
// Wire LSAs remain isolated from the modeled database and redistribution engines.
internal static partial class TopologyOspfWire
{
    private static IEnumerable<(uint Id,uint Data,byte Type,int Cost)> ReadLinks(OspfWireLsa lsa)
    {
        var b=lsa.Bytes;int at=24;
        for(int i=0;i<CloudEthernetWire.R16(b,22);i++)
        {yield return(CloudEthernetWire.R32(b,at),CloudEthernetWire.R32(b,at+4),b[at+8],CloudEthernetWire.R16(b,at+10));at+=12+4*b[at+9];}
    }
    private static IEnumerable<(uint Id,uint Data,byte Type,int Cost)> WireLinks(Endpoint e)
    {
        var c=e.Config;int cost=TopologyOspfRouting.Cost(c.Router,c.Port);
        if(c.Type=="point-to-point")
        {
            foreach(var p in e.Neighbors.Values.Where(p=>p.State=="FULL"))yield return(p.Id,c.Address,1,cost);
            yield return(c.Address&c.Mask,c.Mask,3,cost);
        }
        else
        {
            uint dr=WireElection(e).Dr;
            if(dr!=0&&e.Neighbors.Values.Any(p=>p.Address==dr&&p.State=="FULL"))yield return(dr,c.Address,2,cost);
            else yield return(c.Address&c.Mask,c.Mask,3,cost);
        }
    }
    private static OspfWireLsa ModelNetwork(uint id,uint advertising,uint mask,uint[] members)
    {
        var b=new byte[24+members.Length*4];b[2]=2;b[3]=2;
        CloudEthernetWire.W32(b,4,id);CloudEthernetWire.W32(b,8,advertising);CloudEthernetWire.W32(b,12,0x80000001);
        CloudEthernetWire.W16(b,18,b.Length);CloudEthernetWire.W32(b,20,mask);
        for(int i=0;i<members.Length;i++)CloudEthernetWire.W32(b,24+4*i,members[i]);
        TopologyOspfOriginWire.Fletcher(b);return new(TopologyOspfLsaWire.Header(b),b);
    }
    private static Dictionary<OspfWireLsaKey,OspfWireLsa> ModelGraph(NetworkTopologyData t,Endpoint e,out string status)
    {
        using var discovery=TopologyOspfBroadcast.BeginDiscoveryPass(t);
        var result=new Dictionary<OspfWireLsaKey,OspfWireLsa>();status="ready";
        if(!e.Config.TopologyPreview)return result;
        if(e.ModelFault){status="held: topology export resource or sequence limit; reconnect to retry";return result;}
        if(t.Devices.Where(d=>TopologyDevicePower.Ready(d)&&d.Cli.OspfEnabled).GroupBy(TopologyOspfRouting.RouterId).Any(g=>g.Count()>1))
        {status="held: duplicate modeled router IDs";return result;}

        var c=e.Config;
        // Multiple physical boundaries could feed the same area back into itself.
        if(Configs(t).Count(x=>x.TopologyPreview)!=1){status="held: exactly one topology-exchange bridge boundary is required";return result;}
        if(TopologyOspfAreaPolicy.Kind(c.Router,c.Area)!=""){status="held: normal area required";return result;}
        if(TopologyOspfRouting.Nearest(c.Router,t,c.Area,false,false).Any(x=>x.Local==c.Port))
        {status="held: modeled OSPF peers cannot share the physical boundary LAN";return result;}
        var snapshot=TopologyOspfLsdb.WireSnapshot(t,c.Router,c.Area);
        var byDevice=snapshot.Where(x=>x.Type==1).GroupBy(x=>x.Origin).ToDictionary(g=>g.Key,g=>g.First());
        if(!byDevice.ContainsKey(c.Router.Id)){status="held: modeled root Router-LSA unavailable";return result;}
        var devices=t.Devices.Where(d=>byDevice.ContainsKey(d.Id)&&TopologyDevicePower.Ready(d)).ToDictionary(d=>d.Id);
        var reachable=new HashSet<string>{c.Router.Id};var pending=new Queue<string>();pending.Enqueue(c.Router.Id);
        while(pending.TryDequeue(out var id))
        foreach(var edge in byDevice[id].Payload.Links)
        {
            if(!devices.ContainsKey(edge.Peer)||!byDevice[edge.Peer].Payload.Links.Any(x=>x.Peer==id))continue;
            // Require current FULL adjacency, not merely a retained database backlink.
            if(!TopologyOspfRouting.Nearest(devices[id],t,c.Area,true,false).Any(x=>x.Peer.Id==edge.Peer&&x.Local==edge.Port))continue;
            if(reachable.Add(edge.Peer)){if(reachable.Count>32){status="held: modeled router limit exceeded (32)";return result;}pending.Enqueue(edge.Peer);}
        }
        var ids=new Dictionary<string,uint>();
        foreach(string id in reachable)
        {
            if(!devices.TryGetValue(id,out var device)||!TopologyDhcpServer.Unicast(TopologyOspfRouting.RouterId(device),out uint rid)||
                ids.Values.Contains(rid)||TopologyOspfAreaPolicy.Kind(device,c.Area)!="")
            {status="held: duplicate/invalid router ID or unsupported area";return result;}
            ids[id]=rid;
        }
        if(e.Neighbors.Keys.Any(id=>ids.Values.Contains(id)))
        {status="held: physical and modeled router IDs collide";return result;}
        foreach(string id in reachable)
        {
            var device=devices[id];var links=new List<(uint Id,uint Data,byte Type,int Cost)>();
            var transitPrefixes=new HashSet<(uint,uint)>();
            foreach(var edge in byDevice[id].Payload.Links.Where(x=>reachable.Contains(x.Peer)))
            {
                if(id==c.Router.Id&&edge.Port==c.Port)continue;
                if(!TopologyOspfRouting.Nearest(device,t,c.Area,true,false).Any(x=>x.Peer.Id==edge.Peer&&x.Local==edge.Port))continue;
                if(!device.Cli.Running.TryGetValue(edge.Port,out var nic)||!TopologyStaticRouting.ParseIp(nic.Address,out uint own)||
                    !TopologyStaticRouting.ParseMask(nic.Mask,out uint mask))continue;
                if(TopologyOspfBroadcast.Type(device,edge.Port) is not ("broadcast" or "point-to-point"))
                {status="held: modeled topology supports broadcast and numbered point-to-point interfaces only";return new();}
                if(edge.Transit!="")
                {
                    var network=snapshot.FirstOrDefault(x=>x.Key==edge.Transit&&x.Type==2);
                    if(network==null||!ids.TryGetValue(network.Origin,out uint advertising)||
                        !TopologyStaticRouting.ParseIp(network.Identity,out uint dr))continue;
                    var members=network.Payload.Links.Where(x=>ids.ContainsKey(x.Peer)).Select(x=>ids[x.Peer]).Distinct().Order().ToArray();
                    if(members.Length<2||!members.Contains(ids[id])||!members.Contains(advertising))continue;
                    var net=ModelNetwork(dr,advertising,mask,members);result[net.Key]=net;
                    links.Add((dr,own,2,edge.Cost));transitPrefixes.Add((own&mask,mask));
                }
                else links.Add((ids[edge.Peer],own,1,edge.Cost));
            }
            foreach(var prefix in byDevice[id].Payload.Prefixes)
            {
                if(transitPrefixes.Contains((prefix.Network,prefix.Mask))||
                    id==c.Router.Id&&prefix.Network==(c.Address&c.Mask)&&prefix.Mask==c.Mask)continue;
                links.Add((prefix.Network,prefix.Mask,3,prefix.Cost));
            }
            links=links.Distinct().OrderBy(l=>l.Type).ThenBy(l=>l.Id).ThenBy(l=>l.Data).ToList();
            if(links.Count>90){status="held: modeled Router-LSA link limit exceeded (90)";return new();}
            var lsa=TopologyOspfOriginWire.Router(ids[id],0x80000001,links.ToArray());result[lsa.Key]=lsa;
        }
        if(result.Count>96){status="held: modeled LSA limit exceeded (96)";return new();}
        status="ready: "+reachable.Count+" modeled routers in area "+c.Area;
        return result;
    }
    private static void ModelPoll(NetworkTopologyData t,Runtime r,Endpoint e)
    {
        if(!e.Config.TopologyPreview)return;
        e.ModelCurrent=ModelGraph(t,e,out string status);e.ModelStatus=status;
        var root=new OspfWireLsaKey(1,e.Config.Id,e.Config.Id);
        foreach(var pair in e.ModelCurrent.Where(p=>p.Key!=root))
        {
            if(!e.ModelExports.TryGetValue(pair.Key,out var origin))
            {
                if(e.ModelExports.Count>=192||r.Origins.Count>=1024){e.ModelFault=true;e.ModelStatus="held: topology export history limit";break;}
                string key=OriginKey(e)+"|model|"+pair.Key;
                if(!r.Origins.TryGetValue(key,out origin))r.Origins[key]=origin=new();
                e.ModelExports[pair.Key]=origin;
            }
            if(origin.Failed)continue;
            var next=pair.Value;bool same=origin.Lsa!=null&&origin.Lsa.Header.Age<3600&&origin.Lsa.Bytes.AsSpan(20).SequenceEqual(next.Bytes.AsSpan(20));
            if(same&&r.Clock()-origin.Born<1800)continue;
            if(origin.Lsa!=null&&r.Clock()-origin.Born<5)continue;
            uint sequence=origin.Lsa?.Header.Sequence??0x80000000;
            if(e.WireCache.TryGetValue(pair.Key,out var retained)&&unchecked((int)retained.Lsa.Header.Sequence)>unchecked((int)sequence))
                sequence=retained.Lsa.Header.Sequence;
            if(sequence==0x7fffffff){origin.Failed=true;e.ModelFault=true;e.ModelStatus="held: modeled LSA MaxSequence rollover unsupported";continue;}
            var bytes=(byte[])next.Bytes.Clone();CloudEthernetWire.W32(bytes,12,unchecked(sequence+1));TopologyOspfOriginWire.Fletcher(bytes);
            origin.Lsa=new(TopologyOspfLsaWire.Header(bytes),bytes);origin.Born=r.Clock();SyncFlood(e,origin.Lsa,null);
            Event(t,e,"Same-area modeled LSA exported: Type "+pair.Key.Type+", advertising router "+TopologyStaticRouting.Format(pair.Key.AdvertisingRouter));
        }
        if(e.ModelFault)e.ModelCurrent.Clear();
        foreach(var pair in e.ModelExports.Where(p=>!e.ModelCurrent.ContainsKey(p.Key)&&p.Value.Lsa?.Header.Age<3600))
        {
            pair.Value.Lsa=TopologyOspfOriginWire.Age(pair.Value.Lsa!,3600);pair.Value.Born=r.Clock();SyncFlood(e,pair.Value.Lsa,null);
            Event(t,e,"Same-area modeled LSA withdrawn: "+pair.Key);
        }
    }
    private static bool ModelFightback(NetworkTopologyData t,Runtime r,Endpoint e,Origin origin,OspfWireLsaHeader h)
    {
        if(origin.Lsa is not OspfWireLsa own)return false;
        if(TopologyOspfLsaWire.Compare(h,own.Header)<=0)return true;
        if(h.Sequence==0x7fffffff){origin.Failed=true;e.ModelFault=true;e.ModelStatus="held: modeled self LSA MaxSequence";return false;}
        var b=(byte[])own.Bytes.Clone();CloudEthernetWire.W32(b,12,unchecked(h.Sequence+1));TopologyOspfOriginWire.Fletcher(b);
        origin.Lsa=new(TopologyOspfLsaWire.Header(b),b);origin.Born=r.Clock();SyncFlood(e,origin.Lsa,null);return true;
    }
    private static Dictionary<OspfWireLsaKey,OspfWireLsa>? CombinedGraph(NetworkTopologyData t,Runtime r,Endpoint e)
    {
        var model=ModelGraph(t,e,out _);if(model.Count==0||e.ModelExports.Values.Any(o=>o.Failed))return null;
        var db=WireDatabase(r,e);
        foreach(var key in e.ModelExports.Keys)db.Remove(key);
        foreach(var pair in model)db[pair.Key]=pair.Value;
        var root=new OspfWireLsaKey(1,e.Config.Id,e.Config.Id);
        db[root]=TopologyOspfOriginWire.Router(e.Config.Id,0x80000001,WireLinks(e).Concat(ReadLinks(model[root])).ToArray());
        return db;
    }
    private static HashSet<(uint,uint)> ForeignPrefixes(Runtime r,Endpoint e)
    {
        var result=new HashSet<(uint,uint)>();
        foreach(var pair in WireDatabase(r,e).Where(p=>p.Key.AdvertisingRouter!=e.Config.Id&&!e.ModelExports.ContainsKey(p.Key)))
        {
            var lsa=pair.Value;if(lsa.Header.Age>=3600)continue;
            if(lsa.Header.Type==1)foreach(var l in ReadLinks(lsa).Where(l=>l.Type==3))result.Add((l.Id&l.Data,l.Data));
            if(lsa.Header.Type==2){uint mask=CloudEthernetWire.R32(lsa.Bytes,20);result.Add((lsa.Header.Identity&mask,mask));}
        }
        return result;
    }
    private static IEnumerable<TopologyStaticRouting.RouteEntry> ModelRoutes(NetworkTopologyData t,Runtime r,Endpoint e,TopologyDevice router)
    {
        if(TopologyOspfLsdb.Building||!TopologyDevicePower.Ready(router)||!router.Cli.OspfEnabled)return Array.Empty<TopologyStaticRouting.RouteEntry>();
        var db=CombinedGraph(t,r,e);if(db==null||!TopologyStaticRouting.ParseIp(TopologyOspfRouting.RouterId(router),out uint id)||!db.ContainsKey(new(1,id,id)))return Array.Empty<TopologyStaticRouting.RouteEntry>();
        var foreign=ForeignPrefixes(r,e);var output=new List<TopologyStaticRouting.RouteEntry>();
        foreach(var pair in router.Cli.Running)
        {
            if(pair.Key.StartsWith("Loopback",StringComparison.OrdinalIgnoreCase)||!TopologyLinkRuntime.IsOperational(t,router,pair.Key)||
                !TopologyOspfRouting.Active(router,pair.Key,pair.Value.Address,out int area)||area!=e.Config.Area||
                !TopologyStaticRouting.ParseIp(pair.Value.Address,out uint address)||!TopologyStaticRouting.ParseMask(pair.Value.Mask,out uint mask))continue;
            foreach(var p in TopologyOspfSpfWire.Calculate(db.Values,id,address,mask).Where(p=>foreign.Contains((p.Network,p.Mask))))
                output.Add(new(){Network=p.Network,Mask=p.Mask,NextHop=p.NextHop,Port=pair.Key,Code='O',Distance=110,Metric=p.Cost,Wire=true});
        }
        return output;
    }
    private static string[] ModelImportDiagnostics(NetworkTopologyData t,Runtime r,TopologyDevice router)
    {
        var valid=Configs(t).ToHashSet();var rows=new List<string>();
        foreach(var e in r.Endpoints.Values.Where(e=>e.Config.TopologyPreview&&e.Config.Router!=router&&valid.Contains(e.Config)))
        {
            var routes=SpfReady(t,r,e)?ModelRoutes(t,r,e,router).ToArray():Array.Empty<TopologyStaticRouting.RouteEntry>();
            rows.Add($"Same-area wire SPF via {e.Config.Router.DisplayHostname}/{e.Config.Cloud.Name}, area {e.Config.Area}: {routes.Length} candidates; common RIB preference applies; {ForwardMode(e)}");
            rows.AddRange(routes.Select(p=>$"  Candidate: O {Prefix(p.Network,p.Mask)} [110/{p.Metric}] via {TopologyStaticRouting.Format(p.NextHop)}, {p.Port} (wire)"));
        }
        return rows.ToArray();
    }

}
