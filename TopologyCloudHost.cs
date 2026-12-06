using System;
using System.Collections.Generic;
using System.Linq;
using System.Runtime.CompilerServices;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using System.Net.NetworkInformation;
using System.Net.Sockets;

namespace CertExamStudio_V2._0;

internal sealed record TopologyCloudResult(bool Handled,bool Success,string Status,long Milliseconds=0,int Ttl=0,string[]? Values=null,string Origin="host-backed",string NeighborAddress="",string NeighborMac="")
{
    internal bool IsPhysicalEthernet => Handled && Origin is "physical Ethernet" or "Ethernet bridge" or "routed Ethernet bridge";
}
internal static class TopologyCloudHost
{
    private sealed class Session
    {
        internal bool Active=true;
        internal string Stamp="",Last="Connected using host OS default IPv4 route.";
        internal int Pending,Completed,Failed;
        internal readonly CancellationTokenSource Stop=new();
        internal ITopologyCloudTransport Transport=new TopologyCloudSystemTransport();
    }
    private sealed class Runtime
    {
        internal readonly object Gate=new();
        internal readonly Dictionary<string,Session> Sessions=new();
        internal readonly HashSet<int> Ports=new();
        internal int NextPort=1024;
        internal long NextFlow;
    }
    private static readonly ConditionalWeakTable<NetworkTopologyData,Runtime> States=new();
    private static string Stamp(TopologyDevice d)=>JsonSerializer.Serialize(d.Cli.Cloud)+JsonSerializer.Serialize(d.Cli.Running);
    internal static bool Configured(NetworkTopologyData t)=>t.Devices.Any(d=>d.Kind=="Cloud"&&d.Cli.Cloud.Mode=="HostNat");
    internal static bool External(NetworkTopologyData t,string address)=>TopologyDhcpServer.Unicast(address,out _)&&!t.Devices.Any(d=>d.Cli.Running.Values.Any(i=>i.Address==address));
    private static bool Valid(NetworkTopologyData t,TopologyDevice d,Session session)=>session.Active&&t.Devices.Contains(d)&&d.Cli.Cloud.Enabled&&d.Cli.Cloud.Mode=="HostNat"&&session.Stamp==Stamp(d)&&TopologyLinkRuntime.IsOperational(t,d,d.Cli.Cloud.HostPort);
    internal static string? Connect(NetworkTopologyData t,TopologyDevice d,ITopologyCloudTransport? transport=null)
    {
        if(!t.Devices.Contains(d)||d.Kind!="Cloud"||!d.Cli.Cloud.Enabled||d.Cli.Cloud.Mode!="HostNat")return "Enable Cloud forwarding and select Host-backed NAT first.";
        if(!d.Interfaces.Contains(d.Cli.Cloud.HostPort)||!d.Cli.Running.TryGetValue(d.Cli.Cloud.HostPort,out var cfg)||!TopologyDhcpServer.Unicast(cfg.Address,out _)||!TopologyLinkRuntime.IsOperational(t,d,d.Cli.Cloud.HostPort))return "Configure and connect the selected client-facing interface before connecting host NAT.";
        var state=States.GetOrCreateValue(t);lock(state.Gate){Disconnect(t,d);foreach(var key in state.Sessions.Where(x=>!x.Value.Active).Select(x=>x.Key).ToArray())state.Sessions.Remove(key);if(state.Sessions.Count>=64)return "Host NAT connected Cloud limit reached (64).";state.Sessions[d.Id]=new(){Stamp=Stamp(d),Transport=transport??new TopologyCloudSystemTransport()};}return null;
    }
    internal static void Disconnect(NetworkTopologyData t,TopologyDevice d,string reason="Disconnected by user.")
    {
        TopologyCloudBridge.Disconnect(t,d);
        TopologyCloudPhysicalDhcp.Disconnect(t,d);
        if(!States.TryGetValue(t,out var state))return;lock(state.Gate)if(state.Sessions.TryGetValue(d.Id,out var s)&&s.Active){s.Active=false;s.Last=reason;s.Stop.Cancel();s.Stop.Dispose();}
    }
    internal static void DisconnectAll(NetworkTopologyData t)
    {
        TopologyCloudBridge.DisconnectAll(t);
        TopologyCloudPhysicalDhcp.DisconnectAll(t);
        if(!States.TryGetValue(t,out var state))return;lock(state.Gate)foreach(var s in state.Sessions.Values.Where(s=>s.Active)){s.Active=false;s.Last="Lab closed.";s.Stop.Cancel();s.Stop.Dispose();}
    }
    internal static void Reconcile(NetworkTopologyData t)
    {
        TopologyCloudPhysicalDhcp.Reconcile(t);
        if(!States.TryGetValue(t,out var state))return;lock(state.Gate)foreach(var pair in state.Sessions)
        {var d=t.Devices.FirstOrDefault(d=>d.Id==pair.Key);if(pair.Value.Active&&(d==null||!Valid(t,d,pair.Value))){pair.Value.Active=false;pair.Value.Last="Cloud configuration, link or device changed.";pair.Value.Stop.Cancel();pair.Value.Stop.Dispose();}}
    }
    internal static string Diagnostics(NetworkTopologyData t,TopologyDevice d)
    {
        Reconcile(t);if(!States.TryGetValue(t,out var state))return "Host NAT: disconnected (explicit Connect required).";
        lock(state.Gate)return state.Sessions.TryGetValue(d.Id,out var s)?$"Host NAT: {(s.Active?"connected":"disconnected")}\nHost egress: OS default IPv4 route (no adapter binding)\nSupported live operations: PC ping, UDP DNS, and host-backed SSH/Telnet sessions after simulated TCP path checks\nRouting-protocol frame bridging: not implemented\nPending: {s.Pending}; completed: {s.Completed}; failed: {s.Failed}\nLast result: {s.Last}":"Host NAT: disconnected (explicit Connect required).";
    }
    internal static bool TryAuthorizeLiveTcp(NetworkTopologyData t, TopologyDevice source, string address, int destinationPort,
        out bool handled, out string error)
    {
        if (TopologyCloudPhysicalDhcp.TryAuthorizeLiveTcp(t, source, address, destinationPort, out handled, out error)) return true;
        if (handled) return false;
        {
            handled = Configured(t) && External(t, address); error = "";
            if (!handled) return false;
            if (destinationPort is < 1 or > 65535) { error = "Invalid destination TCP port."; return false; }
            var candidate = TopologyStaticRouting.CloudRequest(source, t, address, "tcp", 49152, destinationPort, false);
            if (candidate?.Cloud == null) { error = "No permitted simulated TCP route to a host-backed Cloud. Check the PC address, gateway, ACLs and links."; return false; }
            var state = States.GetOrCreateValue(t);
            lock (state.Gate)
            {
                Reconcile(t);
                if (!state.Sessions.TryGetValue(candidate.Cloud.Id, out var session) || !Valid(t, candidate.Cloud, session))
                { error = "Host NAT is disconnected. Open the Cloud and click Connect host NAT."; return false; }
            }
            if (!TopologyStaticRouting.CloudResponse(source, t, candidate))
            { error = "The simulated TCP return path or policy blocks this connection."; return false; }
            return true;
        }
    }

    private static void Observe(NetworkTopologyData t,TopologyDevice cloud,string clientAddress,string address,string protocol,bool response,long flow,string text)
    {
        var host=new TopologyDevice{Id="host-os:"+cloud.Id,Name="Host OS",Kind="Cloud",Cli=new(){Hostname="Host OS"}};
        SimulatedSpanJournal.Observe(t,response?host:cloud,response?"OS default route":"Host NAT",response?cloud:host,response?"Host NAT":"OS default route",protocol,
            response?address:clientAddress,response?clientAddress:address,
            $"Cloud host-backed operation (not wire capture); flow {flow}; {text}");
    }
    private static async Task<TopologyCloudResult> Run(NetworkTopologyData t,TopologyDevice source,string address,string protocol,int destinationPort,Func<ITopologyCloudTransport,CancellationToken,long,Task<TopologyCloudResult>> send,CancellationToken cancel)
    {
        if(!Configured(t)||!External(t,address))return new(false,false,"");
        if(cancel.IsCancellationRequested)return new(true,false,"Operation cancelled.");
        var state=States.GetOrCreateValue(t);TopologyCloudBoundary path;Session session;CancellationToken stop;int port;long flow;
        lock(state.Gate)
        {
            Reconcile(t);if(!t.Devices.Contains(source))return new(true,false,"Source device was removed.");
            if(state.Ports.Count>=64)return new(true,false,"Host NAT concurrent operation limit reached (64).");
            do{port=state.NextPort++;if(state.NextPort>65535)state.NextPort=1024;}while(state.Ports.Contains(port));
            var candidate=TopologyStaticRouting.CloudRequest(source,t,address,protocol,port,destinationPort,false);
            if(candidate?.Cloud==null){TopologyStaticRouting.CloudRequest(source,t,address,protocol,port,destinationPort,true);return new(true,false,"No permitted simulated route to a host-backed Cloud; check routes, ACLs and links.");}
            if(!state.Sessions.TryGetValue(candidate.Cloud.Id,out session!)||!Valid(t,candidate.Cloud,session))return new(true,false,"Host NAT is disconnected. Open Cloud and click Connect host NAT.");
            var active=TopologyStaticRouting.CloudRequest(source,t,address,protocol,port,destinationPort,true);
            if(active?.Cloud!=candidate.Cloud)return new(true,false,"Simulated forwarding changed before host transmission.");
            path=active;flow=++state.NextFlow;state.Ports.Add(port);session.Pending++;stop=session.Stop.Token;
            Observe(t,path.Cloud!,TopologyStaticRouting.Format(path.Wire.Source),address,protocol.ToUpperInvariant(),false,flow,"request");
        }
        try
        {
            using var timeout=CancellationTokenSource.CreateLinkedTokenSource(cancel,stop);timeout.CancelAfter(TimeSpan.FromSeconds(3));
            var result=await send(session.Transport,timeout.Token,flow);
            lock(state.Gate)
            {
                timeout.Token.ThrowIfCancellationRequested();
                if(!Valid(t,path.Cloud!,session)){session.Failed++;session.Last="Cloud disconnected or changed during the operation.";return new(true,false,session.Last);}
                var check=TopologyStaticRouting.CloudRequest(source,t,address,protocol,port,destinationPort,false);
                if(check?.Cloud!=path.Cloud||check.Wire!=path.Wire||check.Local!=path.Local){session.Failed++;session.Last="Simulated route, NAT mapping or policy changed during the operation.";return new(true,false,session.Last);}
                if(result.Success&&!TopologyStaticRouting.CloudResponse(source,t,path))result=new(true,false,"Host replied, but the simulated return path or policy blocked delivery.");
                session.Last=result.Status;if(result.Success){session.Completed++;Observe(t,path.Cloud!,TopologyStaticRouting.Format(path.Wire.Source),address,protocol.ToUpperInvariant(),true,flow,"response");}else session.Failed++;
                return result;
            }
        }
        catch(OperationCanceledException){string message=cancel.IsCancellationRequested?"Operation cancelled.":stop.IsCancellationRequested?"Host NAT disconnected.":"Host operation timed out (3 seconds).";lock(state.Gate){session.Failed++;session.Last=message;}return new(true,false,message);}
        catch(Exception ex) when(ex is SocketException or PingException or FormatException or InvalidOperationException or System.IO.IOException or System.Security.SecurityException or UnauthorizedAccessException or PlatformNotSupportedException)
        {string message="Host operation failed: "+ex.Message;lock(state.Gate){session.Failed++;session.Last=message;}return new(true,false,message);}
        finally{lock(state.Gate){state.Ports.Remove(port);session.Pending--;}}
    }
    internal static async Task<TopologyCloudResult> PingAsync(NetworkTopologyData t,TopologyDevice source,string address,CancellationToken token)
    {
        var routed=await TopologyCloudBridge.RoutedPingAsync(t,source,address,token);
        if(routed.Handled)return routed;
        var physical=await TopologyCloudPhysicalDhcp.Flow(t,source,address,null,token);
        if(physical.Handled)return physical;
        return await Run(t,source,address,"icmp",0,async(transport,cancel,flow)=>
    {
        byte[] payload=new byte[32];Encoding.ASCII.GetBytes("CertExamCloud:"+flow).CopyTo(payload,0);var reply=await transport.EchoAsync(address,payload,cancel);
        return new(true,reply.Success,reply.Success?"Success":reply.Status,reply.Milliseconds,reply.Ttl);
    },token);
    }
    internal static async Task<TopologyCloudResult> LookupAsync(NetworkTopologyData t,TopologyDevice source,string name,string server,CancellationToken token)
    {
        bool reverse=TopologyStaticRouting.ParseIp(name,out _);byte[] query;string question;
        if((!Configured(t)&&!TopologyCloudPhysicalDhcp.Configured(t))||!External(t,server))return new(false,false,"");
        try{query=TopologyCloudDnsWire.Query(name,reverse,out question);}catch(FormatException ex){return new(true,false,ex.Message);}
        var physical=await TopologyCloudPhysicalDhcp.Flow(t,source,server,query,token);
        if(physical.Handled)return physical;
        return await Run(t,source,server,"udp",53,async(transport,cancel,flow)=>
        {var bytes=await transport.DnsAsync(server,query,cancel);var parsed=TopologyCloudDnsWire.Parse(query,bytes,question,reverse);return new(true,true,parsed.Status,Values:parsed.Values);},token);
    }
    internal static string LookupOutput(string server,string name,TopologyCloudResult result)
    {
        string text="Server: "+server+"\nTransport: "+result.Origin+" UDP/53\nStatus: "+result.Status;
        if(result.Success&&result.Values?.Length>0)
        {
            bool reverse=TopologyStaticRouting.ParseIp(name,out _);
            var addresses=reverse?new[]{name}:result.Values;
            string label=addresses.Length==1?"Address: ":"Addresses: ";
            text+="\n\nName: "+(reverse?result.Values[0]:name)+"\n"+label+
                string.Join("\n"+new string(' ',label.Length),addresses);
        }
        return text;
    }
}

