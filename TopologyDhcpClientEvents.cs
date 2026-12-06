using System;
using System.Collections.Generic;
using System.Linq;
using System.Runtime.CompilerServices;

namespace CertExamStudio_V2._0;

internal static class TopologyDhcpClientEvents
{
    private sealed class Runtime
    {
        internal long Sequence;
        internal readonly List<(long Sequence,string Device,string Message)> Items=new();
    }
    private static readonly ConditionalWeakTable<NetworkTopologyData,Runtime> States=new();
    private static void Record(NetworkTopologyData t,TopologyDevice d,string code,string text)
    {
        var state=States.GetOrCreateValue(t);lock(state)
        {
            string stamp=DateTime.Now.ToString("MMM d HH:mm:ss.fff",System.Globalization.CultureInfo.InvariantCulture);
            state.Items.Add((++state.Sequence,d.Id,$"*{stamp}: %{code}: {text}"));
            if(state.Items.Count>2000)state.Items.RemoveRange(0,state.Items.Count-2000);
        }
    }
    internal static void Transition(NetworkTopologyData t,TopologyDevice d,string port,string oldAddress,string oldMask,string address,string mask)
    {
        if(oldAddress==address&&oldMask==mask)return;
        if(TopologyDhcpServer.Unicast(oldAddress,out _))Record(t,d,"DHCP-6-ADDRESS_REMOVED",$"Interface {port} removed DHCP address {oldAddress}, mask {oldMask}, hostname {d.DisplayHostname}");
        if(TopologyDhcpServer.Unicast(address,out _))Record(t,d,"DHCP-6-ADDRESS_ASSIGN",$"Interface {port} assigned DHCP address {address}, mask {mask}, hostname {d.DisplayHostname}");
    }
    internal static void Expired(NetworkTopologyData t,TopologyDevice d,string port,string address)
    {if(TopologyDhcpServer.Unicast(address,out _))Record(t,d,"DHCP-5-LEASE_EXPIRED",$"DHCP lease expired for {address} on Interface {port}");}
    internal static void Conflict(NetworkTopologyData t,TopologyDevice d,string port,string address)=>
        Record(t,d,"DHCP-4-CONFLICT",$"DHCP address conflict on {port}, address {address}");
    internal static long Cursor(NetworkTopologyData t)
    {if(!States.TryGetValue(t,out var state))return 0;lock(state)return state.Sequence;}
    internal static string Since(NetworkTopologyData t,TopologyDevice d,ref long cursor)
    {
        if(!States.TryGetValue(t,out var state))return "";lock(state)
        {long after=cursor;var output=string.Join("\n",state.Items.Where(i=>i.Device==d.Id&&i.Sequence>after).Select(i=>i.Message));cursor=state.Sequence;return output;}
    }
    internal static string History(NetworkTopologyData t,TopologyDevice d)
    {if(!States.TryGetValue(t,out var state))return "";lock(state)return string.Join("\n",state.Items.Where(i=>i.Device==d.Id).Select(i=>i.Message));}
}
