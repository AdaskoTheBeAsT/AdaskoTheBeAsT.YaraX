using System;
using System.Buffers;
using System.Diagnostics.CodeAnalysis;
using System.Globalization;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Threading;
using System.Threading.Tasks;

namespace AdaskoTheBeAsT.YaraX.Client.Http;

internal sealed class NonDisposingStreamContent : HttpContent
{
    private const int CopyBufferSize = 81_920;

    [SuppressMessage(
        "Usage",
        "CA2213:Disposable fields should be disposed",
        Justification =
            "Caller owns the source stream lifetime; NonDisposingStreamContent intentionally does not dispose it.")]
    private readonly Stream _source;

    private readonly long? _expectedLength;
    private readonly long _initialPosition;
    private readonly bool _canSeek;

    public NonDisposingStreamContent(
        Stream source,
        long? expectedLength)
    {
        ArgumentNullException.ThrowIfNull(source);
        if (expectedLength.HasValue)
        {
            ArgumentOutOfRangeException.ThrowIfNegative(expectedLength.Value);
        }

        _source = source;
        _expectedLength = expectedLength;
        _canSeek = source.CanSeek;
        _initialPosition = _canSeek ? source.Position : 0L;

        Headers.ContentType = new MediaTypeHeaderValue("application/octet-stream");
        if (expectedLength.HasValue)
        {
            Headers.ContentLength = expectedLength.Value;
        }
        else if (_canSeek)
        {
            var remaining = source.Length - _initialPosition;
            if (remaining >= 0)
            {
                Headers.ContentLength = remaining;
            }
        }
    }

    internal bool CanReplay => _canSeek;

    internal long? KnownLength
    {
        get
        {
            if (_expectedLength.HasValue)
            {
                return _expectedLength.Value;
            }

            if (_canSeek)
            {
                var remaining = _source.Length - _initialPosition;
                if (remaining >= 0)
                {
                    return remaining;
                }
            }

            return null;
        }
    }

    protected override bool TryComputeLength(out long length)
    {
        if (_expectedLength.HasValue)
        {
            length = _expectedLength.Value;
            return true;
        }

        if (_canSeek)
        {
            var remaining = _source.Length - _initialPosition;
            if (remaining >= 0)
            {
                length = remaining;
                return true;
            }
        }

        length = 0;
        return false;
    }

    protected override Task SerializeToStreamAsync(
        Stream stream,
        TransportContext? context) =>
        SerializeToStreamAsync(stream, context, CancellationToken.None);

    protected override async Task SerializeToStreamAsync(
        Stream stream,
        TransportContext? context,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(stream);

        if (_canSeek && _source.Position != _initialPosition)
        {
            _source.Position = _initialPosition;
        }

        var buffer = ArrayPool<byte>.Shared.Rent(CopyBufferSize);
        try
        {
            if (_expectedLength.HasValue)
            {
                var remaining = _expectedLength.Value;
                while (remaining > 0)
                {
                    var toRead = (int)Math.Min(buffer.Length, remaining);
                    var bytesRead = await _source.ReadAsync(
                            buffer.AsMemory(0, toRead),
                            cancellationToken)
                        .ConfigureAwait(false);
                    if (bytesRead == 0)
                    {
                        throw new InvalidDataException(
                            string.Create(
                                CultureInfo.InvariantCulture,
                                $"Stream ended before reaching the expected length of {_expectedLength.Value} bytes."));
                    }

                    await stream.WriteAsync(buffer.AsMemory(0, bytesRead), cancellationToken).ConfigureAwait(false);
                    remaining -= bytesRead;
                }

                var extraRead = await _source.ReadAsync(buffer.AsMemory(0, 1), cancellationToken).ConfigureAwait(false);
                if (extraRead != 0)
                {
                    throw new InvalidDataException(
                        string.Create(
                            CultureInfo.InvariantCulture,
                            $"Stream exceeded the expected length of {_expectedLength.Value} bytes."));
                }

                return;
            }

            while (true)
            {
                var bytesRead = await _source.ReadAsync(buffer, cancellationToken).ConfigureAwait(false);
                if (bytesRead == 0)
                {
                    break;
                }

                await stream.WriteAsync(buffer.AsMemory(0, bytesRead), cancellationToken).ConfigureAwait(false);
            }
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer, clearArray: true);
        }
    }
}
