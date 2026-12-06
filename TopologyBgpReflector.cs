using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
namespace CertExamStudio_V2._0;
internal static class TopologyBgpReflector
{
    internal static string Cluster(TopologyDevice d)=>string.IsNullOrEmpty(d.Cli.RoutingFeatures.BgpClusterId)?BgpRoutingR82.RouterId(d):d.Cli.RoutingFeatures.BgpClusterId;
    internal static bool CanReflect(TopologyDevice d,BgpRoutingR82.Route route,string destination)
    {
        var f=d.Cli.RoutingFeatures;
        bool sourceClient=f.BgpNeighbors.GetValueOrDefault(route.PeerAddress,new()).RouteReflectorClient;
        bool targetClient=f.BgpNeighbors.GetValueOrDefault(destination,new()).RouteReflectorClient;
        return CanReflect(sourceClient, targetClient, f.BgpClientToClientReflection);
    }
    internal static bool CanReflect(bool sourceClient, bool targetClient, bool clientToClient) =>
        sourceClient ? !targetClient || clientToClient : targetClient;
    internal static void Append(StringBuilder sb,TopologyRoutingFeatures f,int bgp)
    {
        if(bgp<=0)return;
        if(f.BgpClusterId.Length==0&&f.BgpClientToClientReflection&&!f.BgpNeighbors.Values.Any(p=>p.RouteReflectorClient))return;
        sb.Append($"\nrouter bgp {bgp}");
        if(f.BgpClusterId.Length>0)sb.Append("\n bgp cluster-id "+f.BgpClusterId);
        if(!f.BgpClientToClientReflection)sb.Append("\n no bgp client-to-client reflection");
        foreach(var p in f.BgpNeighbors.Where(p=>p.Value.RouteReflectorClient).OrderBy(p=>p.Key))sb.Append($"\n neighbor {p.Key} route-reflector-client");
    }
}
public sealed partial class TopologyCliEngine
{
    private IEnumerable<string[]> BgpReflectorGrammar(int mode)
    {
        if(mode!=9)yield break;
        foreach(var line in new[]{"neighbor <ip> route-reflector-client","no neighbor <ip> route-reflector-client","bgp cluster-id <id>","no bgp cluster-id","no bgp cluster-id <id>","bgp client-to-client reflection","no bgp client-to-client reflection"})yield return line.Split(' ');
    }
    private bool ExecuteBgpReflector(string[] tokens,out string response)
    {
        response="";if(_mode!=9)return false;bool no=tokens[0]=="no";var v=no?tokens.Skip(1).ToArray():tokens;var f=_state.RoutingFeatures;
        if(v.Length==3&&v[0]=="neighbor"&&v[2]=="route-reflector-client")
        {
            if(!TopologyStaticRouting.ParseIp(v[1],out _)){response="% Specify an IPv4 neighbor.";return true;}
            if(!no&&(!_state.BgpPeers.TryGetValue(v[1],out int remote)||remote!=_state.BgpAs)){response="% Configure an internal BGP neighbor before marking it as a client.";return true;}
            if(!f.BgpNeighbors.TryGetValue(v[1],out var peer))f.BgpNeighbors[v[1]]=peer=new();peer.RouteReflectorClient=!no;
        }
        else if(v.Length>=2&&v[0]=="bgp"&&v[1]=="cluster-id")
        {
            string id="";
            if(v.Length==3){if(TopologyStaticRouting.ParseIp(v[2],out uint ip))id=TopologyStaticRouting.Format(ip);else if(uint.TryParse(v[2],out uint number))id=TopologyStaticRouting.Format(number);else {response="% Specify an IPv4 or unsigned 32-bit cluster ID.";return true;}}
            else if(!no||v.Length!=2){response="% Specify a cluster ID.";return true;}
            f.BgpClusterId=no?"":id;
        }
        else if(string.Join(" ",v)=="bgp client-to-client reflection")f.BgpClientToClientReflection=!no;
        else return false;
        ConfigurationChanged?.Invoke();return true;
    }
}
