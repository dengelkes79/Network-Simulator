using System;
using System.Collections.Generic;
using System.Linq;
using System.Net.NetworkInformation;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.Security.Cryptography;

namespace CertExamStudio_V2._0;

internal sealed record CloudEthernetAdapter(string Id,string Name)
{
    public override string ToString()=>Name;
}
internal interface ICloudDhcpTransport
{
    Task<CloudDhcpReply> Acquire(string adapter,byte[] mac,string hostname,CloudDhcpReply? lease,bool rebind,CancellationToken token);
    Task Release(string adapter,byte[] mac,string hostname,CloudDhcpReply lease,CancellationToken token);
}
internal interface ICloudDhcpCapture:IDisposable
{
    void Send(byte[] packet);
    byte[]? Next();
}
internal sealed class TopologyCloudNpcap:ICloudDhcpTransport
{
    private readonly Func<string,ICloudDhcpCapture> _open;
    internal TopologyCloudNpcap(Func<string,ICloudDhcpCapture>? open=null)=>_open=open??(adapter=>new Capture(adapter));
    // No bundled DLL or PATH/current-directory lookup. Driver is installed separately.
    private const string Library="CertExamNpcap";
    static TopologyCloudNpcap()
    {
        if(OperatingSystem.IsWindows())NativeLibrary.SetDllImportResolver(typeof(TopologyCloudNpcap).Assembly,(name,assembly,path)=>name==Library?
            NativeLibrary.Load(System.IO.Path.Combine(Environment.SystemDirectory,"Npcap","wpcap.dll"),assembly,DllImportSearchPath.UseDllDirectoryForDependencies|DllImportSearchPath.System32):IntPtr.Zero);
    }
    [DllImport(Library,CallingConvention=CallingConvention.Cdecl,CharSet=CharSet.Ansi)] private static extern IntPtr pcap_open_live(string name,int snaplen,int promisc,int timeout,StringBuilder error);
    [DllImport(Library,CallingConvention=CallingConvention.Cdecl)] private static extern int pcap_datalink(IntPtr handle);
    [DllImport(Library,CallingConvention=CallingConvention.Cdecl)] private static extern void pcap_close(IntPtr handle);
    [DllImport(Library,CallingConvention=CallingConvention.Cdecl,CharSet=CharSet.Ansi)] private static extern int pcap_setnonblock(IntPtr handle,int enabled,StringBuilder error);
    [DllImport(Library,CallingConvention=CallingConvention.Cdecl)] private static extern int pcap_sendpacket(IntPtr handle,byte[] packet,int length);
    [DllImport(Library,CallingConvention=CallingConvention.Cdecl)] private static extern int pcap_next_ex(IntPtr handle,out IntPtr header,out IntPtr packet);
    [StructLayout(LayoutKind.Sequential)] private struct Filter {public uint Length;public IntPtr Instructions;}
    [DllImport(Library,CallingConvention=CallingConvention.Cdecl,CharSet=CharSet.Ansi)] private static extern int pcap_compile(IntPtr handle,out Filter filter,string text,int optimize,uint mask);
    [DllImport(Library,CallingConvention=CallingConvention.Cdecl)] private static extern int pcap_setfilter(IntPtr handle,ref Filter filter);
    [DllImport(Library,CallingConvention=CallingConvention.Cdecl)] private static extern void pcap_freecode(ref Filter filter);
    [DllImport(Library,CallingConvention=CallingConvention.Cdecl)] private static extern IntPtr pcap_geterr(IntPtr handle);
    internal static CloudEthernetAdapter[] Adapters()=>OperatingSystem.IsWindows()?NetworkInterface.GetAllNetworkInterfaces()
        .Where(n=>n.NetworkInterfaceType==NetworkInterfaceType.Ethernet&&n.OperationalStatus==OperationalStatus.Up&&Guid.TryParse(n.Id,out _))
        .Select(n=>new CloudEthernetAdapter(n.Id,n.Name+" — "+n.Description)).ToArray():Array.Empty<CloudEthernetAdapter>();
    internal static ICloudDhcpCapture OpenTraffic(string adapter,byte[] mac,string address)
    {
        CloudEthernetWire.Ip(address);string hardware=string.Join(":",mac.Select(b=>b.ToString("x2")));
        return new Capture(adapter,$"(arp and (arp dst host {address} or arp src host {address})) or (ip and ether dst {hardware} and dst host {address} and (icmp or udp))");
    }
    internal static ICloudDhcpCapture OpenBridge(string adapter)=>new Capture(adapter,"len >= 14",65535);
    private sealed class Capture:ICloudDhcpCapture
    {
        internal IntPtr Handle;
        internal Capture(string adapter,string filterText="ip and udp src port 67 and udp dst port 68",int snaplen=2048)
        {
            if(!OperatingSystem.IsWindows())throw new PlatformNotSupportedException("Physical DHCP requires Windows and an installed Npcap driver.");
            if(!Guid.TryParse(adapter,out var id)||!Adapters().Any(n=>Guid.Parse(n.Id)==id))throw new InvalidOperationException("Select an available, connected Ethernet adapter. Wi-Fi is not supported in this phase.");
            var error=new StringBuilder(256);Handle=pcap_open_live("\\Device\\NPF_"+id.ToString("B").ToUpperInvariant(),snaplen,1,50,error);
            if(Handle==IntPtr.Zero)throw new InvalidOperationException("Npcap could not open the adapter: "+error);
            try
            {
                if(pcap_datalink(Handle)!=1)throw new InvalidOperationException("Npcap adapter does not expose Ethernet frames.");
                if(pcap_setnonblock(Handle,1,error)!=0)throw new InvalidOperationException("Npcap nonblocking capture failed: "+error);
                if(pcap_compile(Handle,out var filter,filterText,1,uint.MaxValue)!=0)throw new InvalidOperationException("Could not compile the DHCP capture filter.");
                try{if(pcap_setfilter(Handle,ref filter)!=0)throw new InvalidOperationException("Could not install the DHCP capture filter.");}finally{pcap_freecode(ref filter);}
            }catch{Dispose();throw;}
        }
        public void Send(byte[] packet){if(pcap_sendpacket(Handle,packet,packet.Length)!=0)throw new InvalidOperationException("DHCP frame injection failed: "+Marshal.PtrToStringAnsi(pcap_geterr(Handle)));}
        public byte[]? Next()
        {
            int result=pcap_next_ex(Handle,out var header,out var packet);if(result<0)throw new InvalidOperationException("DHCP capture stopped: "+Marshal.PtrToStringAnsi(pcap_geterr(Handle)));if(result==0)return null;
            // Windows timeval is two 32-bit longs, including on x64.
            int size=Marshal.ReadInt32(header,8);if(size<14||size>65535||Marshal.ReadInt32(header,12)!=size)return null;var bytes=new byte[size];Marshal.Copy(packet,bytes,0,size);return bytes;
        }
        public void Dispose(){if(Handle!=IntPtr.Zero){pcap_close(Handle);Handle=IntPtr.Zero;}}
    }
    public Task<CloudDhcpReply> Acquire(string adapter,byte[] mac,string hostname,CloudDhcpReply? lease,bool rebind,CancellationToken token)=>Task.Run(async()=>
    {
        token.ThrowIfCancellationRequested();using var capture=_open(adapter);uint xid=BitConverter.ToUInt32(RandomNumberGenerator.GetBytes(4));
        CloudDhcpReply? offer=lease;bool renewing=lease!=null;
        var next=DateTime.MinValue;var end=DateTime.UtcNow.AddSeconds(12);
        while(DateTime.UtcNow<end)
        {
            token.ThrowIfCancellationRequested();
            if(DateTime.UtcNow>=next)
            {
                capture.Send(TopologyCloudDhcpWire.Request(offer==null?(byte)1:(byte)3,xid,mac,hostname,offer?.Address??"",renewing&&rebind?"":offer?.Server??"",renewing));
                next=DateTime.UtcNow.AddSeconds(3);
            }
            // Bounded batches also check cancellation on a busy LAN.
            for(int i=0;i<32;i++)
            {
                token.ThrowIfCancellationRequested();var bytes=capture.Next();if(bytes==null)break;
                var reply=TopologyCloudDhcpWire.Parse(bytes,xid,mac);if(reply==null)continue;
                if(offer==null&&reply.Type==2){offer=reply;next=DateTime.MinValue;break;}
                if(offer==null||(!rebind&&reply.Server!=offer.Server))continue;
                if(reply.Type==6)throw new CloudDhcpNakException("DHCP server rejected the lease (NAK).");
                if(reply.Type==5&&reply.Address==offer.Address)return reply;
            }
            await Task.Delay(25,token).ConfigureAwait(false);
        }
        throw new TimeoutException("No matching DHCP reply within 12 seconds. Check the selected Ethernet adapter, VLAN, server scope and switch port policy.");
    },token);
    public Task Release(string adapter,byte[] mac,string hostname,CloudDhcpReply lease,CancellationToken token)=>Task.Run(()=>
    {
        token.ThrowIfCancellationRequested();using var capture=_open(adapter);capture.Send(TopologyCloudDhcpWire.Request(7,BitConverter.ToUInt32(RandomNumberGenerator.GetBytes(4)),mac,hostname,lease.Address,lease.Server));
    },token);
}
internal sealed class CloudDhcpNakException(string message):Exception(message);

