using System;
using System.IO;
using System.Threading;
using System.Threading.Channels;
using System.Threading.Tasks;

namespace CertExamStudio_V2._0;

// Do not turn a burst of typing into one ACK round trip for every queued key.
// Send immediately when idle; combine already queued bytes after each write.
internal sealed class TopologyTerminalInputQueue : IDisposable
{
    private readonly Channel<byte[]> _queue = Channel.CreateBounded<byte[]>(64);
    private readonly CancellationTokenSource _stop;
    private int _disposed;
    internal Task Completion { get; }
    internal Exception? Error { get; private set; }
    internal TopologyTerminalInputQueue(Func<byte[], CancellationToken, Task> write, CancellationToken token, Action<Exception> failed)
    {
        _stop = CancellationTokenSource.CreateLinkedTokenSource(token);
        Completion = Task.Run(async () =>
        {
            try
            {
                byte[]? pending = null;
                while (pending != null || await _queue.Reader.WaitToReadAsync(_stop.Token))
                {
                    using var batch = new MemoryStream();
                    if (pending != null) { batch.Write(pending); pending = null; }
                    while (_queue.Reader.TryRead(out var next))
                    {
                        if (batch.Length + next.Length > 16384) { pending = next; break; }
                        batch.Write(next);
                    }
                    if (batch.Length > 0) await write(batch.ToArray(), _stop.Token);
                }
            }
            catch (Exception ex)
            { if (!_stop.IsCancellationRequested) { Error = ex; try { failed(ex); } catch { } } }
            finally { _queue.Writer.TryComplete(Error); _stop.Dispose(); }
        });
    }
    internal ValueTask EnqueueAsync(byte[] bytes, CancellationToken token = default)
    {
        if (bytes.Length > 16384) throw new IOException("Terminal input is limited to 16 KiB per operation.");
        return bytes.Length == 0 ? ValueTask.CompletedTask : _queue.Writer.WriteAsync(bytes, token);
    }
    public void Dispose() { if (Interlocked.Exchange(ref _disposed, 1) != 0) return; try { _stop.Cancel(); } catch (ObjectDisposedException) { } _queue.Writer.TryComplete(); }
}
