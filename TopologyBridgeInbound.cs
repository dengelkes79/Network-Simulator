using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;

namespace CertExamStudio_V2._0;

internal static partial class TopologyCloudBridge
{
    private sealed class InboundTerminal
    {
        internal ClientCapture Capture=null!;
        internal TopologyWireTerminal Terminal=null!;
        internal string Port="";
        internal uint Own,Remote;
        internal ushort ClientPort,ServerPort;
        internal CancellationTokenSource Stop=new();
        internal void Close(){Terminal.Dispose();Capture.Dispose();Stop.Cancel();}
    }
    private static void InboundStop(Session s)
    {foreach(var c in s.Terminals.Values)c.Close();s.Terminals.Clear();while(s.ManagementWork.TryDequeue(out var action))action();}
    private static void InboundPoll(NetworkTopologyData t,Session s)
    {
        for(int i=0;i<128&&s.ManagementWork.TryDequeue(out var action);i++)action();
        foreach(var pair in s.Terminals.ToArray())
        {
            var c=pair.Value;
            if(!InboundAllowed(t,s,c.Terminal.Device,c.Port,c.Own,c.Remote,c.ClientPort,c.ServerPort)||!c.Terminal.Alive)
            {c.Close();s.Terminals.Remove(pair.Key);}
        }
    }
    private static bool InboundAllowed(NetworkTopologyData t,Session s,TopologyDevice d,string port,uint own,uint remote,ushort clientPort,ushort serverPort)
    {
        if(!Valid(t,s)||!TopologyRemoteAccess.Managed(d)||!TopologyDevicePower.Ready(d)||!TopologyLinkRuntime.IsOperational(t,d,port)||!OwnIp(t,d,own)||
            !(serverPort==22?s.Cloud.Cli.Cloud.InboundSsh:s.Cloud.Cli.Cloud.InboundTelnet))return false;
        if(serverPort==22&&(d.Cli.Management.RsaKeyBits<1024||d.Cli.Management.SshVersion!=2||string.IsNullOrEmpty(d.Cli.Management.DomainName)))return false;
        if(!d.Cli.Running.TryGetValue(port,out var nic)||!TopologyStaticRouting.ParseIp(nic.Address,out uint address)||!TopologyStaticRouting.ParseMask(nic.Mask,out uint mask))return false;
        // First profile uses a symmetric return path through the receiving LAN.
        bool sameLan=(remote&mask)==(address&mask);
        if((own!=address||!sameLan)&&!RoutedEnabled(t,s))return false;
        if(!sameLan&&TopologyStaticRouting.Best(d,t,remote)?.Port!=port)return false;
        if(!IpUnicast(remote)||remote==own||mask<0xfffffffe&&sameLan&&((remote&~mask)==0||(remote&~mask)==~mask))return false;
        return TopologyAccessLists.Permit(d,port,true,new(remote,own,"tcp",clientPort,serverPort),false)&&
            TopologyAccessLists.Permit(d,port,false,new(own,remote,"tcp",serverPort,clientPort),false);
    }
    private static bool InboundReceive(NetworkTopologyData t,Session s,TopologyEthernetFrames.Delivery delivery,byte[] mac)
    {
        var f=delivery.Frame;var d=delivery.Device;
        if(!TopologyRemoteAccess.Managed(d)||f.Length<54||CloudEthernetWire.R16(f,12)!=0x800||f[23]!=6||!f.AsSpan(0,6).SequenceEqual(mac))return false;
        uint own=CloudEthernetWire.R32(f,30),remote=CloudEthernetWire.R32(f,26);
        if(!OwnIp(t,d,own))return false;
        var body=CloudEthernetWire.Payload(f,mac,remote,own,6,out _);var segment=body==null?null:BridgeTcpWire.Decode(remote,own,body);
        if(segment==null)return true;
        if(segment.DestinationPort is not (22 or 23))return false;
        string key=$"{d.Id}/{delivery.Port}/{own}/{remote}/{segment.SourcePort}/{segment.DestinationPort}";
        if(s.Terminals.TryGetValue(key,out var existing))
        {
            if(InboundAllowed(t,s,d,delivery.Port,own,remote,segment.SourcePort,segment.DestinationPort)&&existing.Capture.Permit!(f,true))existing.Capture.Deliver(f);
            else{existing.Close();s.Terminals.Remove(key);}return true;
        }
        // Client return traffic on ephemeral ports continues through existing endpoints.
        if(segment.Flags!=BridgeTcpWire.Syn||segment.Data.Length!=0||segment.Ack!=0)return true;
        if(s.Terminals.Count>=32||!InboundAllowed(t,s,d,delivery.Port,own,remote,segment.SourcePort,segment.DestinationPort))return true;
        string protocol=segment.DestinationPort==22?"ssh":"telnet";
        if(!TopologyWireTerminal.CanListen(t,d,protocol))return true;
        Task Dispatch(Action action)
        {
            var done=new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            s.ManagementWork.Enqueue(()=>{try{if(!s.Active)throw new IOException("Bridge disconnected.");action();done.TrySetResult(true);}catch(Exception ex){done.TrySetException(ex);}});
            return done.Task.WaitAsync(TimeSpan.FromSeconds(5));
        }
        var c=new InboundTerminal{Port=delivery.Port,Own=own,Remote=remote,ClientPort=segment.SourcePort,ServerPort=segment.DestinationPort};
        c.Terminal=new TopologyWireTerminal(t,d,protocol,TopologyStaticRouting.Format(remote),Dispatch);
        c.Capture=new ClientCapture(s,mac){Tcp=true,Routed=RoutedEnabled(t,s)};
        c.Capture.Guard=()=>!c.Stop.IsCancellationRequested&&InboundAllowed(t,s,d,c.Port,c.Own,c.Remote,c.ClientPort,c.ServerPort)&&c.Terminal.Alive;
        c.Capture.Permit=(frame,inbound)=>
        {
            if(!c.Capture.Guard())return false;
            var packet=new TopologyAccessLists.Packet(inbound?remote:own,inbound?own:remote,"tcp",inbound?c.ClientPort:c.ServerPort,inbound?c.ServerPort:c.ClientPort);
            return TopologyAccessLists.Permit(d,c.Port,inbound,packet,true);
        };
        TopologyAccessLists.Permit(d,c.Port,true,new(remote,own,"tcp",c.ClientPort,c.ServerPort),true);
        s.Terminals.Add(key,c);s.Last=$"Inbound {protocol.ToUpperInvariant()} from {TopologyStaticRouting.Format(remote)} to {d.DisplayHostname}";
        _=RunInboundAsync(s,c,segment,f.AsSpan(6,6).ToArray(),mac);
        return true;
    }
    private static async Task RunInboundAsync(Session s,InboundTerminal c,BridgeTcpSegment syn,byte[] peer,byte[] mac)
    {
        try
        {
            using var wire=await TopologyBridgeTcpStream.AcceptAsync(c.Capture,mac,peer,c.Own,c.Remote,syn,c.Stop.Token);
            if(c.ServerPort==22)await c.Terminal.RunSshAsync(wire,c.Stop.Token);
            else await c.Terminal.RunTelnetAsync(wire,c.Stop.Token);
            using var closing=new CancellationTokenSource(TimeSpan.FromSeconds(5));
            await wire.CloseGracefullyAsync(closing.Token);
        }
        catch(Exception ex) when(ex is IOException or OperationCanceledException or InvalidOperationException or System.Net.Sockets.SocketException or System.Security.Cryptography.CryptographicException or TimeoutException)
        {s.ManagementWork.Enqueue(()=>s.Last="Inbound terminal closed: "+ex.Message);}
        finally{c.Capture.Dispose();s.ManagementWork.Enqueue(()=>c.Close());}
    }
}
