using System;
using System.Buffers.Binary;
using System.Diagnostics;
using System.Linq;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;

namespace CertExamStudio_V2._0;

internal interface ICloudEthernetTransport
{
    Task<TopologyCloudResult> Exchange(string adapter,byte[] mac,CloudDhcpReply lease,string destination,byte[]? dns,ushort sourcePort,CancellationToken token);
}
internal static class CloudEthernetWire
{
    internal static uint Ip(string text)=>TopologyDhcpServer.Unicast(text,out uint value)?value:throw new FormatException("A valid unicast IPv4 address is required.");
    internal static byte[] Arp(byte[] mac,uint own,uint target,byte[]? peer=null)
    {
        var f=new byte[60];if(peer==null)Array.Fill(f,(byte)255,0,6);else peer.CopyTo(f,0);
        mac.CopyTo(f,6);W16(f,12,0x806);W16(f,14,1);W16(f,16,0x800);f[18]=6;f[19]=4;W16(f,20,peer==null?1:2);
        mac.CopyTo(f,22);W32(f,28,own);if(peer!=null)peer.CopyTo(f,32);W32(f,38,target);return f;
    }
    internal static bool ReadArp(byte[] f,out ushort op,out uint sender,out uint target,out byte[] mac)
    {
        op=0;sender=target=0;mac=Array.Empty<byte>();
        if(f.Length<42||R16(f,12)!=0x806||R16(f,14)!=1||R16(f,16)!=0x800||f[18]!=6||f[19]!=4||R16(f,20) is not (1 or 2))return false;
        if(!f.AsSpan(6,6).SequenceEqual(f.AsSpan(22,6))||(f[22]&1)!=0||f.AsSpan(22,6).IndexOfAnyExcept((byte)0)<0)return false;
        op=R16(f,20);sender=R32(f,28);target=R32(f,38);mac=f.AsSpan(22,6).ToArray();return true;
    }
    internal static byte[] Packet(byte[] mac,byte[] peer,uint source,uint destination,byte protocol,byte[] payload)
    {
        if(payload.Length>1400)throw new FormatException("Physical operation exceeds the supported frame size.");
        var f=new byte[34+payload.Length];peer.CopyTo(f,0);mac.CopyTo(f,6);W16(f,12,0x800);f[14]=0x45;W16(f,16,f.Length-14);W16(f,18,RandomNumberGenerator.GetInt32(65536));f[22]=64;f[23]=protocol;W32(f,26,source);W32(f,30,destination);W16(f,24,TopologyCloudDhcpWire.Checksum(f.AsSpan(14,20)));payload.CopyTo(f,34);return f;
    }
    internal static byte[]? Payload(byte[] f,byte[] mac,uint source,uint destination,byte protocol,out int ttl)
    {
        ttl=0;if(f.Length<34||R16(f,12)!=0x800||!f.AsSpan(0,6).SequenceEqual(mac)||(f[14]>>4)!=4)return null;
        int ihl=(f[14]&15)*4,total=R16(f,16);
        if(ihl<20||total<ihl||total>f.Length-14||f[23]!=protocol||(R16(f,20)&0x3fff)!=0||R32(f,26)!=source||R32(f,30)!=destination||f[22]==0||TopologyCloudDhcpWire.Checksum(f.AsSpan(14,ihl))!=0)return null;
        ttl=f[22];return f.AsSpan(14+ihl,total-ihl).ToArray();
    }
    internal static byte[] Echo(ushort id,ushort sequence,byte[] data)
    {var b=new byte[8+data.Length];b[0]=8;W16(b,4,id);W16(b,6,sequence);data.CopyTo(b,8);W16(b,2,TopologyCloudDhcpWire.Checksum(b));return b;}
    internal static bool EchoReply(byte[] b,ushort id,ushort sequence,byte[] data)=>b.Length==8+data.Length&&b[0]==0&&b[1]==0&&R16(b,4)==id&&R16(b,6)==sequence&&b.AsSpan(8).SequenceEqual(data)&&TopologyCloudDhcpWire.Checksum(b)==0;
    internal static byte[] Udp(ushort port,byte[] data)
    {var b=new byte[8+data.Length];W16(b,0,port);W16(b,2,53);W16(b,4,b.Length);data.CopyTo(b,8);return b;}
    internal static byte[]? DnsReply(byte[] b,ushort port,uint source,uint destination)
    {
        if(b.Length<8||R16(b,0)!=53||R16(b,2)!=port||R16(b,4)!=b.Length)return null;
        if(R16(b,6)!=0)
        {
            var pseudo=new byte[12+b.Length];W32(pseudo,0,source);W32(pseudo,4,destination);pseudo[9]=17;W16(pseudo,10,b.Length);b.CopyTo(pseudo,12);if(TopologyCloudDhcpWire.Checksum(pseudo)!=0)return null;
        }
        return b[8..];
    }
    internal static ushort R16(byte[] b,int at)=>BinaryPrimitives.ReadUInt16BigEndian(b.AsSpan(at));
    internal static uint R32(byte[] b,int at)=>BinaryPrimitives.ReadUInt32BigEndian(b.AsSpan(at));
    internal static void W16(byte[] b,int at,int value)=>BinaryPrimitives.WriteUInt16BigEndian(b.AsSpan(at),checked((ushort)value));
    internal static void W32(byte[] b,int at,uint value)=>BinaryPrimitives.WriteUInt32BigEndian(b.AsSpan(at),value);
}

// A bounded PC operation boundary using real Ethernet and the PC's DHCP identity.
// Does not bridge arbitrary frames or run a background inbound service listener.
internal sealed class TopologyCloudEthernet:ICloudEthernetTransport
{
    private readonly Func<string,ICloudDhcpCapture>? _open;
    internal TopologyCloudEthernet(Func<string,ICloudDhcpCapture>? open=null)=>_open=open;
    public Task<TopologyCloudResult> Exchange(string adapter,byte[] mac,CloudDhcpReply lease,string destination,byte[]? dns,ushort sourcePort,CancellationToken token)=>Task.Run<TopologyCloudResult>(async()=>
    {
        uint own=CloudEthernetWire.Ip(lease.Address),target=CloudEthernetWire.Ip(destination);
        if(!TopologyStaticRouting.ParseMask(lease.Mask,out uint mask)||mask==0)throw new FormatException("The physical DHCP lease has no valid subnet mask.");
        if((own&mask)==(target&mask)&&((target&~mask)==0||(target&~mask)==~mask))throw new FormatException("Network/broadcast destinations are unsupported.");
        uint next=(own&mask)==(target&mask)?target:CloudEthernetWire.Ip(lease.Gateway);
        token.ThrowIfCancellationRequested();using var capture=_open?.Invoke(adapter)??TopologyCloudNpcap.OpenTraffic(adapter,mac,lease.Address);var clock=Stopwatch.StartNew();byte[]? peer=null;
        bool Arp(byte[] frame)
        {
            if(!CloudEthernetWire.ReadArp(frame,out var op,out uint sender,out uint to,out var senderMac))return false;
            if(to!=own)return true;
            if(op==1&&sender!=own)capture.Send(CloudEthernetWire.Arp(mac,own,sender,senderMac));
            if(op==2&&sender==next&&frame.AsSpan(0,6).SequenceEqual(mac)&&frame.AsSpan(32,6).SequenceEqual(mac))peer=senderMac;
            return true;
        }
        long last=-1000;
        while(peer==null&&clock.ElapsedMilliseconds<1500)
        {
            token.ThrowIfCancellationRequested();if(clock.ElapsedMilliseconds-last>=400){capture.Send(CloudEthernetWire.Arp(mac,own,next));last=clock.ElapsedMilliseconds;}
            for(int i=0;i<32;i++){token.ThrowIfCancellationRequested();var frame=capture.Next();if(frame==null)break;Arp(frame);}
            if(peer==null)await Task.Delay(15,token).ConfigureAwait(false);
        }
        if(peer==null)return new(true,false,"ARP resolution failed for "+TopologyStaticRouting.Format(next)+" on the selected adapter.",Origin:"physical Ethernet",NeighborAddress:TopologyStaticRouting.Format(next),NeighborMac:peer==null?"":string.Join(":",peer.Select(b=>b.ToString("X2"))));
        ushort id=(ushort)RandomNumberGenerator.GetInt32(1,65536),sequence=(ushort)RandomNumberGenerator.GetInt32(65536),port=sourcePort;
        var nonce=RandomNumberGenerator.GetBytes(32);byte protocol=dns==null?(byte)1:(byte)17;
        var payload=dns==null?CloudEthernetWire.Echo(id,sequence,nonce):CloudEthernetWire.Udp(port,dns);
        long sent=clock.ElapsedMilliseconds;capture.Send(CloudEthernetWire.Packet(mac,peer,own,target,protocol,payload));
        while(clock.ElapsedMilliseconds-sent<2500)
        {
            token.ThrowIfCancellationRequested();
            for(int i=0;i<32;i++)
            {
                token.ThrowIfCancellationRequested();var frame=capture.Next();if(frame==null)break;if(Arp(frame))continue;
                var body=CloudEthernetWire.Payload(frame,mac,target,own,protocol,out int ttl);if(body==null)continue;
                if(dns==null&&CloudEthernetWire.EchoReply(body,id,sequence,nonce))return new(true,true,"Success",clock.ElapsedMilliseconds-sent,ttl,Origin:"physical Ethernet",NeighborAddress:TopologyStaticRouting.Format(next),NeighborMac:peer==null?"":string.Join(":",peer.Select(b=>b.ToString("X2"))));
                if(dns!=null)
                {
                    var answer=CloudEthernetWire.DnsReply(body,port,target,own);if(answer==null||answer.Length<12||answer[0]!=dns[0]||answer[1]!=dns[1])continue;
                    bool reverse=CloudEthernetWire.R16(dns,dns.Length-4)==12;string question=Question(dns);
                    try{var parsed=TopologyCloudDnsWire.Parse(dns,answer,question,reverse);return new(true,true,parsed.Status,Values:parsed.Values,Origin:"physical Ethernet",NeighborAddress:TopologyStaticRouting.Format(next),NeighborMac:peer==null?"":string.Join(":",peer.Select(b=>b.ToString("X2"))));}catch(FormatException){continue;}
                }
            }
            await Task.Delay(15,token).ConfigureAwait(false);
        }
        return new(true,false,"No matching "+(dns==null?"ICMP echo":"UDP DNS")+" reply from "+destination+" on the selected physical adapter.",Origin:"physical Ethernet",NeighborAddress:TopologyStaticRouting.Format(next),NeighborMac:peer==null?"":string.Join(":",peer.Select(b=>b.ToString("X2"))));
    },token);
    private static string Question(byte[] query)
    {
        int p=12;var labels=new System.Collections.Generic.List<string>();while(p<query.Length&&query[p]!=0){int n=query[p++];if(n>63||p+n>query.Length)throw new FormatException("Invalid DNS question.");labels.Add(System.Text.Encoding.ASCII.GetString(query,p,n));p+=n;}return string.Join('.',labels);
    }
}
