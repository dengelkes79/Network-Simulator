using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.Linq;
using System.Text;

namespace CertExamStudio_V2._0;

internal sealed record CloudDhcpReply(byte Type, string Address, string Server, string Mask,
    string Gateway, string Dns, string Domain, uint Seconds, uint Renewal, uint Rebinding);

// DHCP-only Ethernet boundary. This does not forward arbitrary Ethernet frames.
internal static class TopologyCloudDhcpWire
{
    internal static byte[] Mac(string text)
    {
        var value=Convert.FromHexString(text.Replace(":", "").Replace("-", "").Replace(".", ""));
        if(value.Length!=6||(value[0]&1)!=0||value.All(b=>b==0))throw new FormatException("A unicast six-byte client MAC is required.");
        return value;
    }
    internal static ushort Checksum(ReadOnlySpan<byte> bytes)
    {
        uint sum=0;for(int i=0;i<bytes.Length;i+=2)sum+=(uint)(bytes[i]<<8)+(i+1<bytes.Length?bytes[i+1]:0u);
        while(sum>65535)sum=(sum&65535)+(sum>>16);return (ushort)~sum;
    }
    internal static byte[] Request(byte type,uint xid,byte[] mac,string hostname,string address="",string server="",bool renewal=false)
    {
        if(mac.Length!=6||type is not (1 or 3 or 7))throw new ArgumentException("Unsupported DHCP request.");
        var boot=new byte[240];boot[0]=1;boot[1]=1;boot[2]=6;
        BinaryPrimitives.WriteUInt32BigEndian(boot.AsSpan(4),xid);
        bool release=type==7;boot[10]=(byte)(release||renewal?0:128);
        void Ip(byte[] target,int offset,string ip){if(ip.Length>0){if(!TopologyDhcpServer.Unicast(ip,out uint v))throw new FormatException("Invalid DHCP IPv4 address.");BinaryPrimitives.WriteUInt32BigEndian(target.AsSpan(offset),v);}}
        if(release||renewal)Ip(boot,12,address);
        mac.CopyTo(boot,28);new byte[]{99,130,83,99}.CopyTo(boot,236);
        var payload=new List<byte>(boot);
        void Option(byte code,byte[] value){payload.Add(code);payload.Add(checked((byte)value.Length));payload.AddRange(value);}
        byte[] Address(string ip){var b=new byte[4];Ip(b,0,ip);return b;}
        Option(53,new[]{type});Option(61,new byte[]{1}.Concat(mac).ToArray());
        var host=Encoding.ASCII.GetBytes(new string(hostname.Where(c=>char.IsAsciiLetterOrDigit(c)||c=='-').Take(63).ToArray()));
        if(host.Length>0)Option(12,host);
        if(type==3&&!renewal){Option(50,Address(address));Option(54,Address(server));}
        if(release)Option(54,Address(server));
        if(!release){Option(55,new byte[]{1,3,6,15,51,58,59});Option(57,new byte[]{5,220});}
        payload.Add(255);while(payload.Count<300)payload.Add(0);
        var frame=new byte[14+20+8+payload.Count];Array.Fill(frame,(byte)255,0,6);mac.CopyTo(frame,6);frame[12]=8;
        frame[14]=0x45;BinaryPrimitives.WriteUInt16BigEndian(frame.AsSpan(16),checked((ushort)(frame.Length-14)));
        frame[22]=64;frame[23]=17;
        if(release||renewal)Ip(frame,26,address);
        if((release||renewal)&&server.Length>0)Ip(frame,30,server);else Array.Fill(frame,(byte)255,30,4);
        BinaryPrimitives.WriteUInt16BigEndian(frame.AsSpan(24),Checksum(frame.AsSpan(14,20)));
        BinaryPrimitives.WriteUInt16BigEndian(frame.AsSpan(34),68);BinaryPrimitives.WriteUInt16BigEndian(frame.AsSpan(36),67);
        BinaryPrimitives.WriteUInt16BigEndian(frame.AsSpan(38),checked((ushort)(frame.Length-34)));
        payload.CopyTo(frame,42); // IPv4 UDP checksum zero is permitted.
        return frame;
    }
    internal static CloudDhcpReply? Parse(byte[] frame,uint xid,byte[] mac)
    {
        // Untagged Ethernet only; adapter must expose the selected LAN/VLAN as Ethernet.
        if(frame.Length<282||frame[12]!=8||frame[13]!=0||mac.Length!=6)return null;
        if(!frame.AsSpan(0,6).SequenceEqual(mac)&&!frame.AsSpan(0,6).SequenceEqual(new byte[]{255,255,255,255,255,255}))return null;
        int ihl=(frame[14]&15)*4;
        if((frame[14]>>4)!=4||ihl<20||frame.Length<14+ihl+8||frame[23]!=17)return null;
        int total=BinaryPrimitives.ReadUInt16BigEndian(frame.AsSpan(16)),u=14+ihl;
        if(total<ihl+248||total>frame.Length-14||(BinaryPrimitives.ReadUInt16BigEndian(frame.AsSpan(20))&0x3fff)!=0||Checksum(frame.AsSpan(14,ihl))!=0)return null;
        int length=BinaryPrimitives.ReadUInt16BigEndian(frame.AsSpan(u+4));
        if(BinaryPrimitives.ReadUInt16BigEndian(frame.AsSpan(u))!=67||BinaryPrimitives.ReadUInt16BigEndian(frame.AsSpan(u+2))!=68||length<248||length>total-ihl)return null;
        if(BinaryPrimitives.ReadUInt16BigEndian(frame.AsSpan(u+6))!=0)
        {
            var check=new byte[12+length];frame.AsSpan(26,8).CopyTo(check);check[9]=17;BinaryPrimitives.WriteUInt16BigEndian(check.AsSpan(10),(ushort)length);frame.AsSpan(u,length).CopyTo(check.AsSpan(12));
            if(Checksum(check)!=0)return null;
        }
        int b=u+8,end=u+length;
        if(frame[b]!=2||frame[b+1]!=1||frame[b+2]!=6||BinaryPrimitives.ReadUInt32BigEndian(frame.AsSpan(b+4))!=xid||!frame.AsSpan(b+28,6).SequenceEqual(mac)||!frame.AsSpan(b+236,4).SequenceEqual(new byte[]{99,130,83,99}))return null;
        var options=new Dictionary<byte,byte[]>();bool ended=false;
        for(int p=b+240;p<end;)
        {
            byte code=frame[p++];if(code==0)continue;if(code==255){ended=true;break;}
            if(p>=end)return null;int n=frame[p++];if(n>end-p||options.ContainsKey(code))return null;
            options[code]=frame.AsSpan(p,n).ToArray();p+=n;
        }
        if(!ended||options.ContainsKey(52)||!options.TryGetValue(53,out var kind)||kind.Length!=1||kind[0] is not (2 or 5 or 6))return null;
        string Ip(int offset)=>TopologyStaticRouting.Format(BinaryPrimitives.ReadUInt32BigEndian(frame.AsSpan(offset)));
        string OptIp(byte code,bool list=false)=>options.TryGetValue(code,out var value)&&value.Length>=4&&(list?value.Length%4==0:value.Length==4)?TopologyStaticRouting.Format(BinaryPrimitives.ReadUInt32BigEndian(value)):"";
        uint Number(byte code)=>options.TryGetValue(code,out var value)&&value.Length==4?BinaryPrimitives.ReadUInt32BigEndian(value):0;
        string server=OptIp(54);if(!TopologyDhcpServer.Unicast(server,out _))return null;
        if(kind[0]==6)return new(6,"",server,"","","","",0,0,0);
        string address=Ip(b+16),mask=OptIp(1);uint seconds=Number(51);
        if(!TopologyDhcpServer.Unicast(address,out uint ip)||!TopologyStaticRouting.ParseMask(mask,out uint bits)||bits==0||bits>=0xfffffffe||(ip&~bits)==0||(ip&~bits)==~bits||seconds<4)return null;
        string gateway=OptIp(3,true),dns=OptIp(6,true);
        if(gateway.Length>0&&(!TopologyDhcpServer.Unicast(gateway,out uint hop)||(hop&bits)!=(ip&bits)))return null;
        if(dns.Length>0&&!TopologyDhcpServer.Unicast(dns,out _))return null;
        uint t1=Number(58),t2=Number(59);if(t1==0||t2==0||t1>=t2||t2>=seconds){t1=seconds/2;t2=(uint)((ulong)seconds*7/8);}
        return new(kind[0],address,server,mask,gateway,dns,options.TryGetValue(15,out var domain)?Encoding.ASCII.GetString(domain):"",seconds,t1,t2);
    }
}
