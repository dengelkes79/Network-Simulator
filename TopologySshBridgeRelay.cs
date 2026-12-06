using System;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;

namespace CertExamStudio_V2._0;

// SSH.NET accepts socket endpoints, not arbitrary Streams. This one-use,
// loopback-only adapter carries its encrypted bytes over the virtual TCP stream.
// It never opens a Windows connection to the destination device.
internal sealed class TopologySshBridgeRelay : IDisposable
{
    private readonly TcpListener _listener;
    private readonly Stream _wire;
    private readonly CancellationTokenSource _stop;
    private TcpClient? _local;
    internal int Port { get; }
    internal Task Completion { get; }
    internal Exception? Error { get; private set; }

    internal TopologySshBridgeRelay(Stream wire, CancellationToken token)
    {
        _wire = wire;
        _stop = CancellationTokenSource.CreateLinkedTokenSource(token);
        _listener = new TcpListener(IPAddress.Loopback, 0);
        _listener.Start(1);
        Port = ((IPEndPoint)_listener.LocalEndpoint).Port;
        Completion = RunAsync();
    }

    private async Task RunAsync()
    {
        try
        {
            _local = await _listener.AcceptTcpClientAsync(_stop.Token).ConfigureAwait(false);
            _listener.Stop(); // exactly one SSH.NET connection per virtual stream
            _local.NoDelay = true;
            var socket = _local.GetStream();
            Task outbound = socket.CopyToAsync(_wire, 16384, _stop.Token);
            Task inbound = _wire.CopyToAsync(socket, 16384, _stop.Token);
            Task first = await Task.WhenAny(outbound, inbound).ConfigureAwait(false);
            try { await first.ConfigureAwait(false); }
            catch (Exception ex) when (ex is OperationCanceledException or ObjectDisposedException or IOException or SocketException)
            { if (!_stop.IsCancellationRequested) Error = ex; }
            finally
            {
                Cancel(); _local.Dispose(); _wire.Dispose();
                try { await Task.WhenAll(outbound, inbound).ConfigureAwait(false); }
                catch (Exception ex) when (ex is OperationCanceledException or ObjectDisposedException or IOException or SocketException) { }
            }
        }
        catch (Exception ex) when (ex is OperationCanceledException or ObjectDisposedException or IOException or SocketException)
        { if (!_stop.IsCancellationRequested) Error = ex; }
        finally { Cancel(); _listener.Stop(); _local?.Dispose(); _wire.Dispose(); _stop.Dispose(); }
    }

    private void Cancel() { try { _stop.Cancel(); } catch (ObjectDisposedException) { } }
    public void Dispose() { Cancel(); _listener.Stop(); _local?.Dispose(); _wire.Dispose(); }
}
