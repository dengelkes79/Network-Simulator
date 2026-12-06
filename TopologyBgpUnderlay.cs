using System;
using System.Collections.Generic;
using System.Linq;

namespace CertExamStudio_V2._0;

// Session transport and BGP next-hop recursion use only connected/static and
// internal IGP routes, never BGP itself or redistributed external routes.
internal static class TopologyBgpUnderlay
{
    private sealed class ReadScope : IDisposable
    {
        internal readonly Dictionary<string,List<TopologyStaticRouting.RouteEntry>> Routes=new();
        internal readonly Dictionary<(string,string,int,string,int,int,string),bool> Reach=new();
        private readonly ReadScope? previous;
        internal ReadScope(){previous=_scope;_scope=this;}
        public void Dispose()=>_scope=previous;
    }
    [ThreadStatic] private static ReadScope? _scope;
    internal static IDisposable Snapshot()=>new ReadScope();
    internal static bool Up(TopologyDevice d,string p,NetworkTopologyData t)=>!d.Cli.IsBooting&&d.Cli.Running.TryGetValue(p,out var c)&&c.Vrf.Length==0&&c.AdminUp&&
        (p.StartsWith("Loopback",StringComparison.OrdinalIgnoreCase)||TopologyLinkRuntime.IsOperational(t,d,p));
    internal static TopologyStaticRouting.RouteEntry? Resolve(TopologyDevice d,NetworkTopologyData t,uint ip,HashSet<uint>? visited=null)
    {
        visited??=new();if(!visited.Add(ip))return null;
        var candidates=_scope?.Routes.GetValueOrDefault(d.Id);
        if(candidates==null)
        {
            candidates=new List<TopologyStaticRouting.RouteEntry>();
        foreach(var p in d.Cli.Running.Where(p=>Up(d,p.Key,t)))
            if(TopologyStaticRouting.ParseIp(p.Value.Address,out uint a)&&TopologyStaticRouting.ParseMask(p.Value.Mask,out uint m))candidates.Add(new(){Network=a&m,Mask=m,Port=p.Key,Code='C'});
        foreach(var r in TopologyOspfRouting.Learned(d,t))candidates.Add(new(){Network=r.Network,Mask=r.Mask,Port=r.Port,NextHop=r.NextHop,Metric=r.Cost,Distance=110,Code='O'});
        foreach(var r in TopologyOspfInterArea.Learned(d,t))candidates.Add(new(){Network=r.Network,Mask=r.Mask,Port=r.Port,NextHop=r.NextHop,Metric=r.Cost,Distance=110,Code='I'});
        foreach(var r in TopologyEigrpRouting.Learned(d,t))candidates.Add(new(){Network=r.Network,Mask=r.Mask,Port=r.Port,NextHop=r.NextHop,Metric=(int)r.Metric,Distance=90,Code='D'});
            if(_scope!=null)_scope.Routes[d.Id]=candidates;
        }
        candidates=new(candidates);
        foreach(var r in d.Cli.StaticRoutes.Where(route => route.Vrf.Length == 0))
            if(TopologyIpSla.Active(d,t,r.TrackId)&&TopologyStaticRouting.ParseIp(r.Network,out uint a)&&TopologyStaticRouting.ParseMask(r.Mask,out uint m)&&(ip&m)==a&&TopologyStaticRouting.ParseIp(r.NextHop,out uint hop))
            {var resolved=Resolve(d,t,hop,new(visited));if(resolved!=null)candidates.Add(new(){Network=a,Mask=m,Port=resolved.Port,NextHop=resolved.NextHop==0?hop:resolved.NextHop,Metric=0,Distance=r.Distance,Code='S'});}
        return candidates.Where(r=>(ip&r.Mask)==r.Network).OrderByDescending(r=>System.Numerics.BitOperations.PopCount(r.Mask)).ThenBy(r=>r.Distance).ThenBy(r=>r.Metric).FirstOrDefault();
    }
    internal static bool Reachable(TopologyDevice d,NetworkTopologyData t,string destination,int ttl=255,string protocol="",int sourcePort=0,int destinationPort=0,string sourceAddress="")
    {
        var key=(d.Id,destination,ttl,protocol,sourcePort,destinationPort,sourceAddress);
        if(_scope!=null&&_scope.Reach.TryGetValue(key,out bool result))return result;
        result=ReachableCore(d,t,destination,ttl,protocol,sourcePort,destinationPort,sourceAddress);
        if(_scope!=null)_scope.Reach[key]=result;return result;
    }
    private static bool ReachableCore(TopologyDevice d,NetworkTopologyData t,string destination,int ttl,string protocol,int sourcePort,int destinationPort,string sourceAddress)
    {
        if(!TopologyStaticRouting.ParseIp(destination,out uint ip))return false;
        var seen=new HashSet<string>();
        uint source=0;var origin=d;
        if(sourceAddress.Length>0)TopologyStaticRouting.ParseIp(sourceAddress,out source);
        else {var first=Resolve(d,t,ip);if(first!=null&&d.Cli.Running.TryGetValue(first.Port,out var nic))TopologyStaticRouting.ParseIp(nic.Address,out source);}
        while(ttl-->=0 && seen.Add(d.Id))
        {
            if(d.Cli.Running.Any(p=>Up(d,p.Key,t)&&p.Value.Address==destination))return true;
            if(ttl<0)return false;
            var route=Resolve(d,t,ip);if(route==null)return false;
            uint hop=route.NextHop==0?ip:route.NextHop;
            var peer=TopologyOspfBroadcast.Layer2Peers(d,route.Port,t).FirstOrDefault(p=>p.Device.Cli.Running[p.Port].Address==TopologyStaticRouting.Format(hop));
            if(peer==null)return false;
            if(protocol.Length>0)
            {
                var packet=new TopologyAccessLists.Packet(source,ip,protocol,sourcePort,destinationPort,"");
                if(!TopologyAccessLists.Permit(d,route.Port,false,packet,local:ReferenceEquals(d,origin))||
                   !TopologyAccessLists.Permit(peer.Device,peer.Port,true,packet))return false;
            }
            d=peer.Device;
        }
        return false;
    }
}
