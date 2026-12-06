using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Channels;
using System.Threading.Tasks;
using FxSsh;
using FxSsh.Services;

namespace CertExamStudio_V2._0;

// Only this simulated CLI is exposed. No host shell, SFTP, exec process or
// forwarding handler is attached to the SSH library.
internal sealed class TopologyWireTerminal : IDisposable
{
    private static readonly ConcurrentDictionary<TopologyWireTerminal,byte> Active=new();
    internal readonly NetworkTopologyData Topology;
    internal readonly TopologyDevice Device;
    internal readonly string Protocol,Source;
    private readonly Func<Action,Task> _dispatch;
    private readonly TopologyManagementSettings _settings;
    private readonly DateTime _born=DateTime.UtcNow;
    private DateTime _activity=DateTime.UtcNow;
    private volatile bool _closed;private bool _loginLocal,_loginRequired;private int _slot=-1,_failures,_privilege;
    private TopologyCliEngine? _engine;
    private string _username="",_credential="";
    internal TopologyWireTerminal(NetworkTopologyData t,TopologyDevice d,string protocol,string source,Func<Action,Task> dispatch)
    {Topology=t;Device=d;Protocol=protocol;Source=source;_dispatch=dispatch;_settings=d.Cli.Management;Active.TryAdd(this,0);}
    internal static int Slots(TopologyDevice d)=>d.Kind!="Router"||d.Cli.Lines.ContainsKey("vty 0 15")||d.Cli.Management.VtyLines.Keys.Any(i=>i>=5)?16:5;
    internal static bool Busy(NetworkTopologyData t,TopologyDevice d,int slot)=>Active.Keys.Any(c=>!c._closed&&c.Topology==t&&c.Device==d&&c._slot==slot);
    internal static string SessionRows(NetworkTopologyData t,TopologyDevice d,bool sshOnly)=>string.Join("\n",Active.Keys.Where(c=>!c._closed&&c._slot>=0&&c.Topology==t&&c.Device==d&&(!sshOnly||c.Protocol=="ssh")).Select(c=>$"vty {c._slot}   {c.Protocol.ToUpperInvariant()}   {c._username}   {c.Source} (wire)"));
    private static int Available(NetworkTopologyData t,TopologyDevice d,string protocol)=>Enumerable.Range(0,Slots(d)).FirstOrDefault(slot=>!TopologyRemoteAccess.SlotBusy(t,d,slot)&&TopologyAaa.ListName(d,TopologyRemoteAccess.Line(d,slot))==null&&TopologyRemoteAccess.Allows(TopologyRemoteAccess.Line(d,slot),protocol),-1);
    internal static bool CanListen(NetworkTopologyData t,TopologyDevice d,string protocol)=>Available(t,d,protocol)>=0;
    internal bool Alive
    {
        get
        {
            if(_closed||!ReferenceEquals(_settings,Device.Cli.Management)||!Topology.Devices.Contains(Device)||!TopologyDevicePower.Ready(Device)||_failures>=3)return false;
            if(_slot<0)return DateTime.UtcNow-_born<TimeSpan.FromSeconds(30);
            var line=TopologyRemoteAccess.Line(Device,_slot);double timeout=line.ExecTimeoutMinutes*60d+line.ExecTimeoutSeconds;
            if(TopologyAaa.ListName(Device,line)!=null||line.LoginLocal!=_loginLocal||line.LoginRequired!=_loginRequired||!TopologyRemoteAccess.Allows(line,Protocol)||timeout>0&&(DateTime.UtcNow-_activity).TotalSeconds>=timeout)return false;
            if(line.LoginLocal)return Device.Cli.Management.Users.TryGetValue(_username,out var u)&&u.Secret==_credential&&u.Privilege==_privilege;
            return Protocol=="telnet"&&(!line.LoginRequired||line.PasswordSecret==_credential);
        }
    }
    internal bool Authenticate(string username,string password)
    {
        if(!Alive)return false;int slot=Available(Topology,Device,Protocol);if(slot<0)return false;
        var line=TopologyRemoteAccess.Line(Device,slot);int privilege=1;string secret="";
        if(line.LoginLocal)
        {if(!Device.Cli.Management.Users.TryGetValue(username,out var user)||!TopologyCredential.Verify(password,user.Secret)){_failures++;return false;}privilege=user.Privilege;secret=user.Secret;}
        else if(Protocol=="ssh"||line.LoginRequired&&!TopologyCredential.Verify(password,line.PasswordSecret)){_failures++;return false;}
        else secret=line.PasswordSecret;
        _loginLocal=line.LoginLocal;_loginRequired=line.LoginRequired;_privilege=privilege;_slot=slot;_username=username;_credential=secret;_activity=DateTime.UtcNow;
        _engine=new TopologyCliEngine(Device,Topology){RemoteSession=true};_engine.SetInitialPrivilege(privilege);return true;
    }
    private async Task<T> UI<T>(Func<T> action)
    {T result=default!;await _dispatch(()=>result=action());return result;}
    private static string Lines(string text)=>text.Replace("\r\n","\n").Replace("\r","\n").Replace("\n","\r\n");
    private string Execute(string command)
    {if(!Alive||_engine==null)throw new IOException("VTY session ended.");_activity=DateTime.UtcNow;return _engine.Execute(command);}
    private async Task ShellAsync(Func<CancellationToken,Task<byte[]?>> read,Func<byte[],Task> write,CancellationToken token,bool skipLeadingLf=false)
    {
        await write(Encoding.UTF8.GetBytes(await UI(()=>Lines(_engine!.MotdBanner)+"\r\n"+_engine.Prompt+" ")));
        var input=new StringBuilder();bool cr=skipLeadingLf;int escape=0;
        while(!token.IsCancellationRequested)
        {
            var bytes=await read(token);if(bytes==null)break;
            foreach(byte b in bytes)
            {
                if(b==27){escape=1;continue;}if(escape>0){if(escape==1&&b=='['){escape=2;continue;}escape=0;continue;}
                if(b==10&&cr){cr=false;continue;}cr=b==13;
                bool hidden=await UI(()=>_engine!.AwaitingPassword);
                if(b is 8 or 127){if(input.Length>0){input.Length--;if(!hidden)await write(Encoding.ASCII.GetBytes("\b \b"));}continue;}
                if(b==3){input.Clear();await _dispatch(()=>_engine!.CancelPassword());await write(Encoding.ASCII.GetBytes("^C\r\n"+await UI(()=>_engine!.Prompt)+" "));continue;}
                if(b is 13 or 10)
                {
                    string command=input.ToString();input.Clear();string output=await UI(()=>Execute(command));
                    await write(Encoding.UTF8.GetBytes("\r\n"+Lines(output)+(output.Length>0?"\r\n":"")));
                    if(await UI(()=>_engine!.RemoteExitRequested))return;
                    await write(Encoding.UTF8.GetBytes(await UI(()=>_engine!.Prompt)+" "));continue;
                }
                if(b>=32&&b<127&&input.Length<1024){input.Append((char)b);if(!hidden)await write(new[]{b});}
            }
        }
    }
    internal async Task RunTelnetAsync(Stream stream,CancellationToken token)
    {
        var codec=new TopologyTelnetCodec(server:true);var incoming=new Queue<byte>();
        async Task Write(byte[] data)=>await stream.WriteAsync(TopologyTelnetCodec.Escape(data),token);
        async Task<byte[]?> Read(CancellationToken ct)
        {
            while(true){var b=new byte[2048];int n=await stream.ReadAsync(b,ct);if(n==0)return null;var chunk=codec.Feed(b.AsSpan(0,n));foreach(var reply in chunk.Replies)await stream.WriteAsync(reply,ct);if(chunk.Data.Length>0)return chunk.Data;}
        }
        async Task<string?> Line(string prompt)
        {
            await Write(Encoding.ASCII.GetBytes(prompt));var text=new StringBuilder();
            while(text.Length<=256)
            {
                if(incoming.Count==0){var b=await Read(token);if(b==null)return null;foreach(byte x in b)incoming.Enqueue(x);}
                byte c=incoming.Dequeue();if(c==10||c==0)continue;if(c==13)return text.ToString();if(c is 8 or 127){if(text.Length>0)text.Length--;continue;}if(c>=32&&c<127)text.Append((char)c);
            }return null;
        }
        // We provide server echo while editing; do not let a Telnet client echo passwords.
        await stream.WriteAsync(new byte[]{255,251,1,255,251,3},token);
        while(await UI(()=>Alive)&&_slot<0)
        {
            var line=await UI(()=>{int slot=Available(Topology,Device,Protocol);return slot<0?null:TopologyRemoteAccess.Line(Device,slot);});if(line==null)return;
            string? user=line.LoginLocal?await Line("Username: "):"";if(user==null)return;
            string? password=line.LoginLocal||line.LoginRequired?await Line("Password: "):"";if(password==null)return;
            if(await UI(()=>Authenticate(user,password)))break;
            await Write(Encoding.ASCII.GetBytes("\r\nAuthentication failed.\r\n"));
        }
        if(_slot>=0)await ShellAsync(async ct=>{if(incoming.Count>0){var b=incoming.ToArray();incoming.Clear();return b;}return await Read(ct);},Write,token,skipLeadingLf:true);
    }
    internal async Task RunSshAsync(Stream stream,CancellationToken token)
    {
        int bits=await UI(()=>Device.Cli.Management.RsaKeyBits);
        string key=await UI(()=>Device.Cli.Management.WireSshHostKey);
        if(key.Length==0)
        {
            using var rsa=RSA.Create(Math.Clamp(bits,2048,4096));string generated=rsa.ExportPkcs8PrivateKeyPem();
            key=await UI(()=>{if(!Alive||Device.Cli.Management.RsaKeyBits!=bits)throw new IOException("SSH settings changed.");if(Device.Cli.Management.WireSshHostKey.Length==0)Device.Cli.Management.WireSshHostKey=generated;return Device.Cli.Management.WireSshHostKey;});
        }
        // The loopback socket adapts encrypted SSH bytes to our Ethernet TCP
        // stream; it is never bound to a host LAN address or port 22.
        var reserve=new TcpListener(IPAddress.Loopback,0);reserve.Start();int port=((IPEndPoint)reserve.LocalEndpoint).Port;reserve.Stop();
        using var server=new SshServer(new StartingInfo(IPAddress.Loopback,port,"SSH-2.0-CertExamStudio"));
        server.AddHostKey("rsa-sha2-256",key);server.AddHostKey("rsa-sha2-512",key);
        using var shellStop=CancellationTokenSource.CreateLinkedTokenSource(token);
        var shellToken=shellStop.Token;
        var complete=new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        Task shellWork=Task.CompletedTask;var shellGate=new object();int accepted=0,opened=0,ended=0;
        void EndSession(){if(Interlocked.Exchange(ref ended,1)==0){Dispose();shellStop.Cancel();}complete.TrySetResult(true);}
        server.ConnectionAccepted+=(_,session)=>
        {
            if(Interlocked.Increment(ref accepted)!=1){session.Disconnect();return;}
            session.Disconnected+=(_,_)=>EndSession();
            session.ServiceRegistered+=(_,service)=>
            {
                if(service is UserAuthService auth)auth.UserAuth+=(_,args)=>
                {args.Result=!shellToken.IsCancellationRequested&&args.AuthMethod=="password"&&UI(()=>_slot<0&&Authenticate(args.Username,args.Password)).GetAwaiter().GetResult();};
                if(service is ConnectionService connection)connection.CommandOpened+=(_,args)=>
                {
                    lock(shellGate)
                    {
                        if(shellToken.IsCancellationRequested||args.ShellType is not ("shell" or "exec")||_slot<0||Interlocked.Exchange(ref opened,1)!=0)return;
                        args.Agreed=true;var channel=args.Channel;
                        var input=System.Threading.Channels.Channel.CreateBounded<byte[]>(new BoundedChannelOptions(32){SingleReader=true});
                        channel.DataReceived+=(_,data)=>{if(!shellToken.IsCancellationRequested&&!input.Writer.TryWrite(data.ToArray()))EndSession();};
                        channel.CloseReceived+=(_,_)=>{input.Writer.TryComplete();EndSession();};
                        channel.EofReceived+=(_,_)=>input.Writer.TryComplete();
                        shellWork=Task.Run(async()=>
                        {
                            try
                            {
                                void Send(byte[] data)
                                {
                                    shellToken.ThrowIfCancellationRequested();
                                    if(channel.ClientClosed||channel.ServerClosed)throw new IOException("SSH channel closed.");
                                    channel.SendData(data);
                                }
                                if(args.ShellType=="exec")Send(Encoding.UTF8.GetBytes(Lines(await UI(()=>Execute(args.CommandText)))+"\r\n"));
                                else await ShellAsync(async ct=>await input.Reader.WaitToReadAsync(ct)?await input.Reader.ReadAsync(ct):null,b=>{Send(b);return Task.CompletedTask;},shellToken);
                                // Only a live, normally completed shell sends an exit status.
                                // After a disconnect FxSsh has already disposed its session;
                                // sending another close from an exception handler dereferences it.
                                if(!shellToken.IsCancellationRequested&&!channel.ClientClosed&&!channel.ServerClosed)channel.SendClose(0);
                            }
                            catch(Exception ex) when(ex is OperationCanceledException or IOException or ObjectDisposedException)
                            {EndSession();}
                            catch(Exception ex)
                            {complete.TrySetException(new IOException("SSH terminal failed.",ex));}
                        });
                    }
                };
            };
        };
        server.ExceptionRaised+=(_,_)=>EndSession();
        server.Start();
        using var local=new TcpClient{NoDelay=true};
        Task up=Task.CompletedTask,down=Task.CompletedTask;
        try
        {
            await local.ConnectAsync(IPAddress.Loopback,port,shellToken);var socket=local.GetStream();
            up=stream.CopyToAsync(socket,16384,shellToken);down=socket.CopyToAsync(stream,16384,shellToken);
            var first=await Task.WhenAny(up,down,complete.Task.WaitAsync(shellToken));await first;
        }
        finally
        {
            // Stop producers before disposing the SSH server, then observe every
            // task. Transport failure must not leave a detached shell sending data.
            EndSession();Task pendingShell;lock(shellGate)pendingShell=shellWork;
            local.Dispose();server.Stop();
            try{await Task.WhenAll(up,down,pendingShell);}
            catch(Exception ex) when(ex is IOException or OperationCanceledException or ObjectDisposedException or SocketException){}
        }
    }
    public void Dispose(){_closed=true;Active.TryRemove(this,out _);}
}
