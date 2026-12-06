using System;
using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Channels;
using System.Threading.Tasks;

namespace CertExamStudio_V2._0;

internal sealed record BridgeTcpSegment(ushort SourcePort,ushort DestinationPort,uint Sequence,uint Ack,byte Flags,ushort Window,byte[] Data,ushort Mss);
internal static class BridgeTcpWire
{
    internal const byte Fin=1,Syn=2,Rst=4,Psh=8,Ack=16;
    internal static byte[] Encode(uint source,uint destination,ushort sourcePort,ushort destinationPort,uint sequence,uint ack,byte flags,ushort window,byte[] data)
    {
        int header=(flags&Syn)!=0?24:20;var b=new byte[header+data.Length];
        CloudEthernetWire.W16(b,0,sourcePort);CloudEthernetWire.W16(b,2,destinationPort);CloudEthernetWire.W32(b,4,sequence);CloudEthernetWire.W32(b,8,ack);
        b[12]=(byte)(header/4<<4);b[13]=flags;CloudEthernetWire.W16(b,14,window);
        if(header==24){b[20]=2;b[21]=4;CloudEthernetWire.W16(b,22,1200);}data.CopyTo(b,header);
        CloudEthernetWire.W16(b,16,Checksum(source,destination,b));return b;
    }
    private static ushort Checksum(uint source,uint destination,byte[] body)
    {var p=new byte[12+body.Length];CloudEthernetWire.W32(p,0,source);CloudEthernetWire.W32(p,4,destination);p[9]=6;CloudEthernetWire.W16(p,10,body.Length);body.CopyTo(p,12);return TopologyCloudDhcpWire.Checksum(p);}
    internal static BridgeTcpSegment? Decode(uint source,uint destination,byte[] b)
    {
        if(b.Length<20||(b[12]&15)!=0||Checksum(source,destination,b)!=0)return null;
        int header=(b[12]>>4)*4;if(header<20||header>b.Length)return null;ushort mss=536;
        for(int at=20;at<header;)
        {
            byte kind=b[at++];if(kind==0)break;if(kind==1)continue;
            if(at>=header)return null;int length=b[at++];if(length<2||at+length-2>header)return null;
            if(kind==2){if(length!=4)return null;mss=CloudEthernetWire.R16(b,at);if(mss==0)return null;}
            at+=length-2;
        }
        return new(CloudEthernetWire.R16(b,0),CloudEthernetWire.R16(b,2),CloudEthernetWire.R32(b,4),CloudEthernetWire.R32(b,8),b[13],CloudEthernetWire.R16(b,14),b[header..],mss);
    }
}

// Active/passive IPv4 TCP byte stream for a single educational terminal connection.
// One outstanding segment bounds congestion; retransmissions back off. This is
// not a general-purpose OS stack: no SACK, scaling or IP fragments.
internal sealed class TopologyBridgeTcpStream:Stream
{
    private sealed record WriteRequest(byte[] Data,TaskCompletionSource<bool> Done);
    private readonly ICloudDhcpCapture _capture;
    private readonly byte[] _mac;
    private byte[] _peer=Array.Empty<byte>();
    private readonly uint _own,_remote,_nextHop;
    private readonly ushort _sourcePort,_destinationPort;
    private readonly CancellationTokenSource _stop;
    private readonly TaskCompletionSource<bool> _connected=new(TaskCreationOptions.RunContinuationsAsynchronously);
    private readonly TaskCompletionSource<bool> _finished=new(TaskCreationOptions.RunContinuationsAsynchronously);
    private readonly Channel<WriteRequest> _writes=Channel.CreateBounded<WriteRequest>(new BoundedChannelOptions(32){SingleReader=true,FullMode=BoundedChannelFullMode.Wait});
    private readonly ConcurrentQueue<byte[]> _received=new();
    private readonly SemaphoreSlim _readSignal=new(0),_readLock=new(1,1),_writeLock=new(1,1);
    private byte[]? _readBuffer;private int _readOffset,_buffered,_windowUpdate;
    private uint _sendUna,_sendNext,_receiveNext;
    private int _peerWindow=65535,_mss=536;
    private volatile bool _remoteFin,_closeRequested,_disposed,_ended;
    private volatile Exception? _error;
    private Task _worker=Task.CompletedTask;
    internal string LocalAddress=>TopologyStaticRouting.Format(_own);
    internal ushort LocalPort=>_sourcePort;
    internal bool Connected=>_connected.Task.IsCompletedSuccessfully&&!_ended;
    private TopologyBridgeTcpStream(ICloudDhcpCapture capture,byte[] mac,uint own,uint remote,uint nextHop,ushort sourcePort,ushort destinationPort,CancellationToken token)
    {_capture=capture;_mac=(byte[])mac.Clone();_own=own;_remote=remote;_nextHop=nextHop;_sourcePort=sourcePort;_destinationPort=destinationPort;_stop=CancellationTokenSource.CreateLinkedTokenSource(token);}
    internal static async Task<TopologyBridgeTcpStream> ConnectAsync(ICloudDhcpCapture capture,byte[] mac,uint own,uint remote,uint nextHop,ushort sourcePort,ushort destinationPort,CancellationToken token)
    {
        var stream=new TopologyBridgeTcpStream(capture,mac,own,remote,nextHop,sourcePort,destinationPort,token);
        stream._worker=Task.Run(stream.RunAsync);
        try{await stream._connected.Task.WaitAsync(token);return stream;}catch{stream.Dispose();throw;}
    }
    private BridgeTcpSegment? _incomingSyn;
    internal static async Task<TopologyBridgeTcpStream> AcceptAsync(ICloudDhcpCapture capture,byte[] mac,byte[] peer,uint own,uint remote,BridgeTcpSegment syn,CancellationToken token)
    {
        var stream=new TopologyBridgeTcpStream(capture,mac,own,remote,remote,syn.DestinationPort,syn.SourcePort,token){_peer=(byte[])peer.Clone(),_incomingSyn=syn};
        stream._worker=Task.Run(stream.RunAsync);
        try{await stream._connected.Task.WaitAsync(token);return stream;}catch{stream.Dispose();throw;}
    }
    private static int Delta(uint a,uint b)=>unchecked((int)(a-b));
    private ushort ReceiveWindow=>(ushort)Math.Max(0,8192-Volatile.Read(ref _buffered));
    private void Send(uint sequence,byte flags,byte[]? data=null)
    {
        _capture.Send(CloudEthernetWire.Packet(_mac,_peer,_own,_remote,6,
            BridgeTcpWire.Encode(_own,_remote,_sourcePort,_destinationPort,sequence,(flags&BridgeTcpWire.Ack)!=0?_receiveNext:0,flags,ReceiveWindow,data??Array.Empty<byte>())));
    }
    private async Task ResolveAsync()
    {
        var clock=Stopwatch.StartNew();long next=0;
        while(clock.ElapsedMilliseconds<3000)
        {
            _stop.Token.ThrowIfCancellationRequested();
            if(clock.ElapsedMilliseconds>=next){_capture.Send(CloudEthernetWire.Arp(_mac,_own,_nextHop));next=clock.ElapsedMilliseconds+500;}
            for(int i=0;i<64;i++)
            {
                var frame=_capture.Next();if(frame==null)break;
                if(!CloudEthernetWire.ReadArp(frame,out var op,out uint sender,out uint target,out var mac))continue;
                if(op==1&&target==_own)_capture.Send(CloudEthernetWire.Arp(_mac,_own,sender,mac));
                if(op==2&&sender==_nextHop&&target==_own&&frame.AsSpan(0,6).SequenceEqual(_mac)&&frame.AsSpan(32,6).SequenceEqual(_mac)){_peer=mac;return;}
            }
            await Task.Delay(10,_stop.Token);
        }
        throw new IOException("ARP resolution timed out for "+TopologyStaticRouting.Format(_nextHop)+".");
    }
    private async Task RunAsync()
    {
        WriteRequest? writing=null;int offset=0;
        byte[] outstanding=Array.Empty<byte>();byte pendingFlags=0;uint pendingSequence=0;int pendingLength=0,retries=0;
        long deadline=0,zeroWindowSince=0,finSince=0;bool established=false,finSent=false,finAcked=false;
        var clock=Stopwatch.StartNew();
        void Track(byte flags,byte[] data)
        {
            pendingSequence=_sendNext;pendingFlags=flags;outstanding=data;pendingLength=data.Length+(((flags&(BridgeTcpWire.Syn|BridgeTcpWire.Fin))!=0)?1:0);
            _sendNext=unchecked(_sendNext+(uint)pendingLength);Send(pendingSequence,flags,data);deadline=clock.ElapsedMilliseconds+1000;retries=0;
        }
        try
        {
            if(_incomingSyn==null)await ResolveAsync();
            _sendUna=_sendNext=BitConverter.ToUInt32(RandomNumberGenerator.GetBytes(4));
            if(_incomingSyn is {} syn){_receiveNext=unchecked(syn.Sequence+1);_peerWindow=syn.Window;_mss=Math.Min(1200,(int)syn.Mss);}
            Track(_incomingSyn==null?BridgeTcpWire.Syn:(byte)(BridgeTcpWire.Syn|BridgeTcpWire.Ack),Array.Empty<byte>());
            while(true)
            {
                _stop.Token.ThrowIfCancellationRequested();
                for(int i=0;i<64;i++)
                {
                    var frame=_capture.Next();if(frame==null)break;
                    if(CloudEthernetWire.ReadArp(frame,out var op,out var sender,out var target,out var peer))
                    {if(op==1&&target==_own)_capture.Send(CloudEthernetWire.Arp(_mac,_own,sender,peer));continue;}
                    var payload=CloudEthernetWire.Payload(frame,_mac,_remote,_own,6,out _);if(payload==null)continue;
                    var segment=BridgeTcpWire.Decode(_remote,_own,payload);
                    if(segment==null||segment.SourcePort!=_destinationPort||segment.DestinationPort!=_sourcePort)continue;
                    var flags=segment.Flags;
                    if(!established)
                    {
                        if(_incomingSyn!=null&&(flags&BridgeTcpWire.Syn)!=0&&segment.Sequence==_incomingSyn.Sequence){Send(pendingSequence,pendingFlags);continue;}
                        if((flags&BridgeTcpWire.Ack)==0||segment.Ack!=_sendNext)continue;
                        if((flags&BridgeTcpWire.Rst)!=0)throw new IOException("TCP connection refused by remote device.");
                        if(_incomingSyn==null&&(flags&BridgeTcpWire.Syn)==0||_incomingSyn!=null&&((flags&BridgeTcpWire.Syn)!=0||segment.Sequence!=_receiveNext))continue;
                        _sendUna=segment.Ack;pendingLength=0;if(_incomingSyn==null)_receiveNext=unchecked(segment.Sequence+1);_peerWindow=segment.Window;_mss=Math.Min(1200,(int)segment.Mss);
                        established=true;Send(_sendNext,BridgeTcpWire.Ack);_connected.TrySetResult(true);
                        // SYN data is not negotiated; ask the peer to retransmit any payload.
                        if(_incomingSyn==null||segment.Data.Length==0&&(flags&BridgeTcpWire.Fin)==0)continue;
                    }
                    int difference=Delta(segment.Sequence,_receiveNext);
                    if((flags&BridgeTcpWire.Rst)!=0)
                    {if(difference==0)throw new IOException("TCP connection reset by remote device.");if(difference>=0&&difference<ReceiveWindow)Send(_sendNext,BridgeTcpWire.Ack);continue;}
                    if((flags&BridgeTcpWire.Syn)!=0){Send(_sendNext,BridgeTcpWire.Ack);continue;}
                    // Reject future sequence numbers, excessive overlap and impossible ACKs.
                    int occupied=segment.Data.Length+((flags&BridgeTcpWire.Fin)!=0?1:0);
                    if(difference>0||difference<0&&-((long)difference)>occupied)
                    {Send(_sendNext,BridgeTcpWire.Ack);continue;}
                    if((flags&BridgeTcpWire.Ack)==0)continue;
                    if(Delta(segment.Ack,_sendNext)>0){Send(_sendNext,BridgeTcpWire.Ack);continue;}
                    if(Delta(segment.Ack,_sendUna)>=0)
                    {
                        _peerWindow=segment.Window;
                        if(pendingLength>0&&Delta(segment.Ack,_sendUna)>0)
                        {
                            int acked=Delta(segment.Ack,_sendUna);_sendUna=segment.Ack;
                            if(segment.Ack==_sendNext)
                            {
                                if((pendingFlags&BridgeTcpWire.Fin)!=0)finAcked=true;
                                else if(writing!=null)offset+=outstanding.Length;
                                pendingLength=0;
                            }
                            else if(outstanding.Length>=acked)
                            {
                                // A partially acknowledged data segment retains only its tail.
                                offset+=acked;outstanding=outstanding[acked..];pendingSequence=segment.Ack;pendingLength-=acked;
                            }
                        }
                    }
                    if(!_remoteFin&&segment.Data.Length>0)
                    {
                        int skip=Math.Min(segment.Data.Length,Math.Max(0,-difference));int size=segment.Data.Length-skip;
                        if(size>ReceiveWindow){Send(_sendNext,BridgeTcpWire.Ack);continue;}
                        if(size>0){var data=segment.Data[skip..];Interlocked.Add(ref _buffered,data.Length);_received.Enqueue(data);_readSignal.Release();_receiveNext=unchecked(_receiveNext+(uint)data.Length);}
                        Send(_sendNext,BridgeTcpWire.Ack);
                    }
                    if((flags&BridgeTcpWire.Fin)!=0&&unchecked(segment.Sequence+(uint)segment.Data.Length)==_receiveNext)
                    {
                        _receiveNext=unchecked(_receiveNext+1);_remoteFin=true;_closeRequested=true;_readSignal.Release();Send(_sendNext,BridgeTcpWire.Ack);
                    }
                    else if((flags&BridgeTcpWire.Fin)!=0)Send(_sendNext,BridgeTcpWire.Ack);
                }
                if(Interlocked.Exchange(ref _windowUpdate,0)!=0&&established)Send(_sendNext,BridgeTcpWire.Ack);
                if(pendingLength>0&&clock.ElapsedMilliseconds>=deadline)
                {
                    if(++retries>4)throw new IOException(established?"TCP acknowledgement timed out.":"TCP connection timed out.");
                    Send(pendingSequence,pendingFlags,outstanding);deadline=clock.ElapsedMilliseconds+Math.Min(4000,1000*(1<<retries));
                }
                if(established&&pendingLength==0&&!finSent)
                {
                    if(writing!=null&&offset==writing.Data.Length){writing.Done.TrySetResult(true);writing=null;offset=0;}
                    if(writing==null&&_writes.Reader.TryRead(out var queued)){writing=queued;offset=0;}
                    if(writing!=null)
                    {
                        int size=Math.Min(Math.Min(_mss,_peerWindow),writing.Data.Length-offset);
                        if(size>0){zeroWindowSince=0;Track(BridgeTcpWire.Ack|BridgeTcpWire.Psh,writing.Data.AsSpan(offset,size).ToArray());}
                        else if(zeroWindowSince==0)zeroWindowSince=clock.ElapsedMilliseconds;
                        else if(clock.ElapsedMilliseconds-zeroWindowSince>15000)throw new IOException("Remote TCP receive window stayed closed for 15 seconds.");
                    }
                    else if(_closeRequested){Track(BridgeTcpWire.Ack|BridgeTcpWire.Fin,Array.Empty<byte>());finSent=true;finSince=clock.ElapsedMilliseconds;}
                }
                if(finSent&&finAcked&&_remoteFin&&clock.ElapsedMilliseconds-finSince>=2000)break;
                if(finSent&&clock.ElapsedMilliseconds-finSince>15000)throw new IOException("TCP close timed out.");
                await Task.Delay(10,_stop.Token);
            }
        }
        catch(Exception ex)
        {
            _error=ex is OperationCanceledException?new IOException("TCP connection cancelled or closed.",ex):ex;
            if(established)try{Send(_sendNext,BridgeTcpWire.Rst|BridgeTcpWire.Ack);}catch{}
            _connected.TrySetException(_error);
        }
        finally
        {
            _ended=true;_writes.Writer.TryComplete(_error);writing?.Done.TrySetException(_error??new IOException("Connection closed."));
            while(_writes.Reader.TryRead(out var request))request.Done.TrySetException(_error??new IOException("Connection closed."));
            _capture.Dispose();_readSignal.Release();_connected.TrySetException(new IOException("Connection closed before TCP handshake."));_stop.Dispose();_finished.TrySetResult(true);
        }
    }
    public override async ValueTask<int> ReadAsync(Memory<byte> buffer,CancellationToken cancellationToken=default)
    {
        if(buffer.Length==0)return 0;await _readLock.WaitAsync(cancellationToken);
        try
        {
            while(true)
            {
                if(_readBuffer==null&&_received.TryDequeue(out var next)){_readBuffer=next;_readOffset=0;}
                if(_readBuffer!=null)
                {
                    int count=Math.Min(buffer.Length,_readBuffer.Length-_readOffset);_readBuffer.AsMemory(_readOffset,count).CopyTo(buffer);_readOffset+=count;
                    Interlocked.Add(ref _buffered,-count);Interlocked.Exchange(ref _windowUpdate,1);
                    if(_readOffset==_readBuffer.Length)_readBuffer=null;return count;
                }
                if(_error!=null)throw new IOException(_error.Message,_error);if(_remoteFin||_ended)return 0;
                await _readSignal.WaitAsync(cancellationToken);
            }
        }
        finally{_readLock.Release();}
    }
    public override async ValueTask WriteAsync(ReadOnlyMemory<byte> buffer,CancellationToken cancellationToken=default)
    {
        if(buffer.Length==0)return;if(buffer.Length>65536)throw new IOException("Write exceeds the terminal's 64 KiB limit.");
        await _writeLock.WaitAsync(cancellationToken);
        try
        {
            if(_closeRequested||_ended||_disposed)throw new IOException(_error?.Message??"TCP connection is closed.");
            var request=new WriteRequest(buffer.ToArray(),new(TaskCreationOptions.RunContinuationsAsynchronously));
            await _writes.Writer.WriteAsync(request,cancellationToken);
            try{await request.Done.Task.WaitAsync(cancellationToken);}catch(OperationCanceledException){Cancel();throw;}
        }
        finally{_writeLock.Release();}
    }
    internal async Task CloseGracefullyAsync(CancellationToken token=default)
    {_closeRequested=true;await _finished.Task.WaitAsync(token);}
    private void Cancel(){try{_stop.Cancel();}catch(ObjectDisposedException){}}
    protected override void Dispose(bool disposing){if(disposing&&!_disposed){_disposed=true;Cancel();}base.Dispose(disposing);}
    public override bool CanRead=>!_disposed;public override bool CanWrite=>!_disposed&&!_closeRequested;public override bool CanSeek=>false;
    public override long Length=>throw new NotSupportedException();public override long Position{get=>throw new NotSupportedException();set=>throw new NotSupportedException();}
    public override void Flush(){}public override Task FlushAsync(CancellationToken cancellationToken)=>Task.CompletedTask;
    public override int Read(byte[] buffer,int offset,int count)=>ReadAsync(buffer.AsMemory(offset,count)).AsTask().GetAwaiter().GetResult();
    public override Task<int> ReadAsync(byte[] buffer,int offset,int count,CancellationToken token)=>ReadAsync(buffer.AsMemory(offset,count),token).AsTask();
    public override void Write(byte[] buffer,int offset,int count)=>WriteAsync(buffer.AsMemory(offset,count)).AsTask().GetAwaiter().GetResult();
    public override Task WriteAsync(byte[] buffer,int offset,int count,CancellationToken token)=>WriteAsync(buffer.AsMemory(offset,count),token).AsTask();
    public override long Seek(long offset,SeekOrigin origin)=>throw new NotSupportedException();public override void SetLength(long value)=>throw new NotSupportedException();
}
