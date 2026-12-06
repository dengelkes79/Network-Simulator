using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace CertExamStudio_V2._0;

internal sealed record TopologyHostEcho(bool Success,long Milliseconds,int Ttl,string Status);
internal interface ITopologyCloudTransport
{
    Task<TopologyHostEcho> EchoAsync(string address,byte[] payload,CancellationToken token);
    Task<byte[]> DnsAsync(string server,byte[] query,CancellationToken token);
}
internal sealed class TopologyCloudSystemTransport:ITopologyCloudTransport
{
    public async Task<TopologyHostEcho> EchoAsync(string address,byte[] payload,CancellationToken token)
    {
        using var ping=new Ping();var reply=await ping.SendPingAsync(IPAddress.Parse(address),TimeSpan.FromSeconds(3),payload,new PingOptions(64,false),token).ConfigureAwait(false);
        bool valid=reply.Status==IPStatus.Success&&reply.Address.Equals(IPAddress.Parse(address))&&reply.Buffer.SequenceEqual(payload);
        return new(valid,reply.RoundtripTime,reply.Options?.Ttl??0,valid?"Success":reply.Status.ToString());
    }
    public Task<byte[]> DnsAsync(string server,byte[] query,CancellationToken token)=>DnsExchangeAsync(server,53,query,token);
    internal static async Task<byte[]> DnsExchangeAsync(string server,int port,byte[] query,CancellationToken token)
    {
        using var udp=new UdpClient(AddressFamily.InterNetwork);udp.Connect(IPAddress.Parse(server),port);
        await udp.SendAsync(query,token).ConfigureAwait(false);var answer=await udp.ReceiveAsync(token).ConfigureAwait(false);
        return answer.Buffer;
    }
}

// Bounded DNS A/PTR client. This is not a general recursive DNS server or a cache.
internal static class TopologyCloudDnsWire
{
    internal static byte[] Query(string name,bool reverse,out string question)
    {
        if(reverse)
        {
            if(!TopologyDhcpServer.Unicast(name,out _))throw new FormatException("Invalid IPv4 reverse lookup.");
            question=string.Join(".",name.Split('.').Reverse())+".in-addr.arpa";
        }
        else if(!TopologyHostResolver.Name(name,out question))throw new FormatException("Enter a fully qualified DNS name.");
        var bytes=new List<byte>(512);bytes.AddRange(RandomNumberGenerator.GetBytes(2));bytes.AddRange(new byte[]{1,0,0,1,0,0,0,0,0,0});
        foreach(string label in question.Split('.')){bytes.Add((byte)label.Length);bytes.AddRange(Encoding.ASCII.GetBytes(label));}
        bytes.AddRange(new byte[]{0,0,(byte)(reverse?12:1),0,1});return bytes.ToArray();
    }
    private static int U16(byte[] bytes,int at){if(at<0||at+2>bytes.Length)throw new FormatException("Truncated DNS response.");return bytes[at]*256+bytes[at+1];}
    private static string Name(byte[] bytes,ref int at)
    {
        int position=at,end=-1,length=0;var seen=new HashSet<int>();var labels=new List<string>();
        while(true)
        {
            if(position>=bytes.Length||!seen.Add(position)||seen.Count>128)throw new FormatException("Invalid DNS name compression.");
            int n=bytes[position++];if(n==0){at=end<0?position:end;return string.Join(".",labels).ToLowerInvariant();}
            if((n&192)==192){if(position>=bytes.Length)throw new FormatException("Truncated DNS pointer.");if(end<0)end=position+1;position=((n&63)<<8)|bytes[position];continue;}
            if(n>63||position+n>bytes.Length||(length+=n+1)>254)throw new FormatException("Invalid DNS label.");
            string label=Encoding.ASCII.GetString(bytes,position,n);if(label.Any(ch=>!(char.IsAsciiLetterOrDigit(ch)||ch=='-'||ch=='_')))throw new FormatException("Unsupported DNS label.");labels.Add(label);position+=n;
        }
    }
    internal static (string Status,string[] Values) Parse(byte[] query,byte[] bytes,string question,bool reverse)
    {
        if(bytes.Length<12||bytes.Length>4096||query.Length<12||bytes[0]!=query[0]||bytes[1]!=query[1]||(bytes[2]&248)!=128||U16(bytes,4)!=1)throw new FormatException("DNS transaction did not match the request.");
        if((bytes[2]&2)!=0)throw new FormatException("DNS response truncated; host DNS TCP fallback is not supported in Stage 2.");
        int at=12;string received=Name(bytes,ref at);int type=U16(bytes,at),cls=U16(bytes,at+2);at+=4;
        if(received!=question||type!=(reverse?12:1)||cls!=1)throw new FormatException("DNS question did not match the request.");
        int rcode=bytes[3]&15;if(rcode!=0)return(rcode==3?"NXDOMAIN":"DNS RCODE "+rcode,Array.Empty<string>());
        int count=U16(bytes,6);if(count>128)throw new FormatException("DNS answer limit exceeded.");
        var records=new List<(string Owner,int Type,string Value)>();
        for(int i=0;i<count;i++)
        {
            string owner=Name(bytes,ref at);int rrType=U16(bytes,at),rrClass=U16(bytes,at+2),length=U16(bytes,at+8);at+=10;
            if(at+length>bytes.Length)throw new FormatException("Truncated DNS record.");
            if(rrClass==1)
            {
                if(rrType==1&&length==4)records.Add((owner,rrType,new IPAddress(bytes.AsSpan(at,4)).ToString()));
                else if(rrType is 5 or 12){int start=at;string value=Name(bytes,ref start);if(start!=at+length)throw new FormatException("Invalid DNS record length.");records.Add((owner,rrType,value));}
            }
            at+=length;
        }
        var allowed=new HashSet<string>{question};for(int n=0;n<8;n++)foreach(var rr in records.Where(r=>r.Type==5).ToArray())if(allowed.Contains(rr.Owner))allowed.Add(rr.Value);
        var values=records.Where(r=>r.Type==(reverse?12:1)&&allowed.Contains(r.Owner)).Select(r=>r.Value).Distinct().ToArray();
        return("NOERROR",values);
    }
}
