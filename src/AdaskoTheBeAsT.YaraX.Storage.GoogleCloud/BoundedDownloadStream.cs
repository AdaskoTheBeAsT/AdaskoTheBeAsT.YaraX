using System;
using System.IO;
using System.Threading;
using System.Threading.Channels;
using System.Threading.Tasks;

namespace AdaskoTheBeAsT.YaraX.Storage.GoogleCloud;

/// <summary>
/// Bounded-memory producer/consumer stream that bridges <c>StorageClient.DownloadObjectAsync</c>
/// (push-to-stream) to <c>IYaraXPayloadStore.OpenReadAsync</c> (pull-from-stream) without buffering
/// full objects in RAM.
/// </summary>
internal sealed class BoundedDownloadStream : Stream
{
    private readonly Channel<byte[]> _channel;
    private readonly CancellationTokenSource _cts;
    private byte[]? _currentBuffer;
    private int _currentOffset;
    private int _disposed;

    public BoundedDownloadStream(
        Func<Stream, CancellationToken, Task> downloadAction,
        CancellationToken initialCancellationToken)
    {
        ArgumentNullException.ThrowIfNull(downloadAction);

        _channel = Channel.CreateBounded<byte[]>(
            new BoundedChannelOptions(8)
            {
                SingleReader = true,
                SingleWriter = true,
                FullMode = BoundedChannelFullMode.Wait,
            });
        _cts = CancellationTokenSource.CreateLinkedTokenSource(initialCancellationToken);
        _ = RunProducerAsync(downloadAction, _cts.Token);
    }

    public override bool CanRead => true;

    public override bool CanSeek => false;

    public override bool CanWrite => false;

    public override long Length => throw new NotSupportedException();

    public override long Position
    {
        get => throw new NotSupportedException();
        set => throw new NotSupportedException();
    }

    public override void Flush()
    {
    }

    public override int Read(
        byte[] buffer,
        int offset,
        int count) =>
        throw new NotSupportedException("BoundedDownloadStream only supports asynchronous reads.");

    public override async ValueTask<int> ReadAsync(
        Memory<byte> buffer,
        CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        if (buffer.IsEmpty)
        {
            return 0;
        }

        if (_currentBuffer is null
            || _currentOffset >= _currentBuffer.Length)
        {
            while (true)
            {
                if (!await _channel.Reader.WaitToReadAsync(cancellationToken).ConfigureAwait(false))
                {
                    return 0;
                }

                if (_channel.Reader.TryRead(out var next))
                {
                    _currentBuffer = next;
                    _currentOffset = 0;
                    break;
                }
            }
        }

        var remaining = _currentBuffer.Length - _currentOffset;
        var toCopy = Math.Min(remaining, buffer.Length);
        _currentBuffer.AsSpan(_currentOffset, toCopy).CopyTo(buffer.Span);
        _currentOffset += toCopy;
        if (_currentOffset >= _currentBuffer.Length)
        {
            _currentBuffer = null;
            _currentOffset = 0;
        }

        return toCopy;
    }

    public override Task<int> ReadAsync(
        byte[] buffer,
        int offset,
        int count,
        CancellationToken cancellationToken) =>
        ReadAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

    public override long Seek(
        long offset,
        SeekOrigin origin) =>
        throw new NotSupportedException();

    public override void SetLength(long value) => throw new NotSupportedException();

    public override void Write(
        byte[] buffer,
        int offset,
        int count) =>
        throw new NotSupportedException();

    public override async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) == 0)
        {
            await _cts.CancelAsync().ConfigureAwait(false);
            _channel.Writer.TryComplete();
            _cts.Dispose();
        }

        await base.DisposeAsync().ConfigureAwait(false);
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing && Interlocked.Exchange(ref _disposed, 1) == 0)
        {
            _cts.Cancel();
            _channel.Writer.TryComplete();
            _cts.Dispose();
        }

        base.Dispose(disposing);
    }

    private async Task RunProducerAsync(
        Func<Stream, CancellationToken, Task> downloadAction,
        CancellationToken cancellationToken)
    {
        try
        {
            var writerStream = new ChannelWriterStream(_channel.Writer);
            await using (writerStream.ConfigureAwait(false))
            {
                await downloadAction.Invoke(writerStream, cancellationToken).ConfigureAwait(false);
            }

            _channel.Writer.TryComplete();
        }
        catch (Exception ex)
        {
            _channel.Writer.TryComplete(ex);
        }
    }

    private sealed class ChannelWriterStream(ChannelWriter<byte[]> writer) : Stream
    {
        private readonly ChannelWriter<byte[]> _writer = writer;

        public override bool CanRead => false;

        public override bool CanSeek => false;

        public override bool CanWrite => true;

        public override long Length => throw new NotSupportedException();

        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }

        public override void Flush()
        {
        }

        public override Task FlushAsync(CancellationToken cancellationToken) => Task.CompletedTask;

        public override int Read(
            byte[] buffer,
            int offset,
            int count) =>
            throw new NotSupportedException();

        public override long Seek(
            long offset,
            SeekOrigin origin) =>
            throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

        public override void Write(
            byte[] buffer,
            int offset,
            int count) =>
            throw new NotSupportedException("ChannelWriterStream only supports asynchronous writes.");

        public override ValueTask WriteAsync(
            ReadOnlyMemory<byte> buffer,
            CancellationToken cancellationToken = default)
        {
            if (buffer.IsEmpty)
            {
                return ValueTask.CompletedTask;
            }

            return _writer.WriteAsync(buffer.ToArray(), cancellationToken);
        }

        public override Task WriteAsync(
            byte[] buffer,
            int offset,
            int count,
            CancellationToken cancellationToken) =>
            WriteAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();
    }
}
