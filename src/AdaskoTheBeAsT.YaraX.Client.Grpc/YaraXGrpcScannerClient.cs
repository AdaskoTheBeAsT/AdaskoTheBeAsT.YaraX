using System;
using System.Buffers;
using System.IO;
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;
using AdaskoTheBeAsT.YaraX.Contracts;
using AdaskoTheBeAsT.YaraX.Grpc.Internal;
using AdaskoTheBeAsT.YaraX.Grpc.V1;
using Google.Protobuf;
using Grpc.Core;
using Grpc.Net.Client;
using Microsoft.Extensions.Options;

namespace AdaskoTheBeAsT.YaraX.Client.Grpc;

/// <summary>
/// Typed gRPC client for <c>adaskothebeast.yarax.v1.YaraXScanner</c> with non-disposing client-streaming uploads,
/// bounded transient retries for unary RPCs, and optional Microsoft Entra ID bearer authentication.
/// </summary>
public sealed class YaraXGrpcScannerClient
    : IYaraXGrpcScannerClient,
        IDisposable
{
    private readonly IOptionsMonitor<YaraXGrpcClientOptions>? _optionsMonitor;
    private readonly YaraXGrpcClientOptions? _staticOptions;
    private readonly IYaraXGrpcAccessTokenProvider? _tokenProvider;
    private readonly GrpcChannel? _ownedChannel;
    private readonly YaraXScanner.YaraXScannerClient _client;
    private int _disposed;

    /// <summary>
    /// Initializes a new instance of the <see cref="YaraXGrpcScannerClient"/> class using DI options and an optional token provider.
    /// </summary>
    /// <param name="optionsMonitor">Options monitor for <see cref="YaraXGrpcClientOptions"/>.</param>
    /// <param name="tokenProvider">Optional bearer access token provider.</param>
    public YaraXGrpcScannerClient(
        IOptionsMonitor<YaraXGrpcClientOptions> optionsMonitor,
        IYaraXGrpcAccessTokenProvider? tokenProvider = null)
    {
        ArgumentNullException.ThrowIfNull(optionsMonitor);
        _optionsMonitor = optionsMonitor;
        _tokenProvider = tokenProvider;
        _ownedChannel = CreateChannel(optionsMonitor.CurrentValue);
        _client = new YaraXScanner.YaraXScannerClient(_ownedChannel);
    }

    /// <summary>
    /// Initializes a new instance of the <see cref="YaraXGrpcScannerClient"/> class using a caller-owned <see cref="GrpcChannel"/>.
    /// </summary>
    /// <param name="channel">Pre-configured gRPC channel. Caller remains responsible for disposing the channel.</param>
    /// <param name="options">Optional client options (chunk size, timeout, retry policy).</param>
    /// <param name="tokenProvider">Optional bearer access token provider.</param>
    public YaraXGrpcScannerClient(
        GrpcChannel channel,
        YaraXGrpcClientOptions? options = null,
        IYaraXGrpcAccessTokenProvider? tokenProvider = null)
    {
        ArgumentNullException.ThrowIfNull(channel);
        _staticOptions = options ?? new YaraXGrpcClientOptions();
        _tokenProvider = tokenProvider;
        _client = new YaraXScanner.YaraXScannerClient(channel);
    }

    private YaraXGrpcClientOptions CurrentOptions =>
        _optionsMonitor?.CurrentValue ?? _staticOptions ?? new YaraXGrpcClientOptions();

    /// <inheritdoc />
    public async Task<YaraXRulesInfo> GetRulesInfoAsync(CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

        var reply = await ExecuteUnaryWithRetryAsync(
                async callOptions =>
                {
                    using var call = _client.GetRulesInfoAsync(new GetRulesInfoRequest(), callOptions);
                    return await call.ResponseAsync.ConfigureAwait(false);
                },
                cancellationToken)
            .ConfigureAwait(false);

        return YaraXGrpcContractMapper.FromProto(reply);
    }

    /// <inheritdoc />
    public async Task<YaraXRulesStatus> GetRulesStatusAsync(CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

        var reply = await ExecuteUnaryWithRetryAsync(
                async callOptions =>
                {
                    using var call = _client.GetRulesStatusAsync(new GetRulesStatusRequest(), callOptions);
                    return await call.ResponseAsync.ConfigureAwait(false);
                },
                cancellationToken)
            .ConfigureAwait(false);

        return YaraXGrpcContractMapper.FromProto(reply);
    }

    /// <inheritdoc />
    public async Task<YaraXScanResult> ScanBytesAsync(
        ReadOnlyMemory<byte> data,
        YaraXScanOptions? options = null,
        CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

        var request = new ScanBytesRequest
        {
            Data = ByteString.CopyFrom(data.Span),
            Options = YaraXGrpcContractMapper.ToProto(options),
        };

        var reply = await ExecuteUnaryWithRetryAsync(
                async callOptions =>
                {
                    using var call = _client.ScanBytesAsync(request, callOptions);
                    return await call.ResponseAsync.ConfigureAwait(false);
                },
                cancellationToken)
            .ConfigureAwait(false);

        return YaraXGrpcContractMapper.FromProto(reply);
    }

    /// <inheritdoc />
    public async Task<YaraXScanResult> ScanStreamAsync(
        Stream source,
        long? expectedLength = null,
        YaraXScanOptions? options = null,
        CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        ArgumentNullException.ThrowIfNull(source);

        if (!source.CanRead)
        {
            throw new ArgumentException("Source stream must be readable.", nameof(source));
        }

        if (expectedLength is < 0)
        {
            throw new ArgumentOutOfRangeException(
                nameof(expectedLength),
                expectedLength,
                "Expected length must be non-negative.");
        }

        var chunkSize = NormalizeChunkSize(CurrentOptions.ChunkSizeBytes);
        var header = BuildScanStreamHeader(source, expectedLength, options);

        var callOptions = await BuildCallOptionsAsync(forceRefresh: false, cancellationToken).ConfigureAwait(false);
        using var call = _client.ScanStream(callOptions);

        await WriteHeaderAndChunksAsync(call.RequestStream, header, source, chunkSize, cancellationToken)
            .ConfigureAwait(false);

        var reply = await call.ResponseAsync.ConfigureAwait(false);
        return YaraXGrpcContractMapper.FromProto(reply);
    }

    /// <inheritdoc />
    public async Task<YaraXReferenceScanResult> ScanReferenceAsync(
        YaraXScanReferenceRequest request,
        CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        ArgumentNullException.ThrowIfNull(request);

        var protoRequest = YaraXGrpcContractMapper.ToProto(request);
        var reply = await ExecuteUnaryWithRetryAsync(
                async callOptions =>
                {
                    using var call = _client.ScanReferenceAsync(protoRequest, callOptions);
                    return await call.ResponseAsync.ConfigureAwait(false);
                },
                cancellationToken)
            .ConfigureAwait(false);

        return YaraXGrpcContractMapper.FromProto(reply);
    }

    /// <inheritdoc />
    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        _ownedChannel?.Dispose();
    }

    internal static GrpcChannel CreateChannel(YaraXGrpcClientOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);

        if (string.IsNullOrWhiteSpace(options.Url)
            || !Uri.TryCreate(options.Url.Trim(), UriKind.Absolute, out var endpointUri)
            || (!string.Equals(endpointUri.Scheme, Uri.UriSchemeHttp, StringComparison.OrdinalIgnoreCase)
                && !string.Equals(endpointUri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase)))
        {
            throw new InvalidOperationException(
                "YaraXGrpcClient Url must be a valid absolute http:// or https:// URI.");
        }

        if (options.HttpHandler is not null)
        {
            return GrpcChannel.ForAddress(
                endpointUri,
                new GrpcChannelOptions
                {
                    HttpHandler = options.HttpHandler,
                    DisposeHttpClient = false,
                    MaxReceiveMessageSize = options.MaxReceiveMessageSizeBytes,
                    MaxSendMessageSize = options.MaxSendMessageSizeBytes,
                });
        }

        var socketsHandler = new SocketsHttpHandler
        {
            EnableMultipleHttp2Connections = true,
            PooledConnectionIdleTimeout = Timeout.InfiniteTimeSpan,
            KeepAlivePingDelay = TimeSpan.FromSeconds(60),
            KeepAlivePingTimeout = TimeSpan.FromSeconds(30),
            ConnectTimeout = options.ConnectTimeout > TimeSpan.Zero
                ? options.ConnectTimeout
                : TimeSpan.FromSeconds(10),
        };

        try
        {
            return GrpcChannel.ForAddress(
                endpointUri,
                new GrpcChannelOptions
                {
                    HttpHandler = socketsHandler,
                    DisposeHttpClient = true,
                    MaxReceiveMessageSize = options.MaxReceiveMessageSizeBytes,
                    MaxSendMessageSize = options.MaxSendMessageSizeBytes,
                });
        }
        catch
        {
            socketsHandler.Dispose();
            throw;
        }
    }

    private static ScanStreamHeader BuildScanStreamHeader(
        Stream source,
        long? expectedLength,
        YaraXScanOptions? options)
    {
        var effectiveExpectedLength = expectedLength
                                      ?? (source.CanSeek ? Math.Max(0, source.Length - source.Position) : (long?)null);

        var header = new ScanStreamHeader
        {
            Options = YaraXGrpcContractMapper.ToProto(options),
        };

        if (effectiveExpectedLength.HasValue)
        {
            header.ExpectedLength = effectiveExpectedLength.Value;
        }

        return header;
    }

    private static async Task WriteHeaderAndChunksAsync(
        IClientStreamWriter<ScanStreamRequest> requestStream,
        ScanStreamHeader header,
        Stream source,
        int chunkSize,
        CancellationToken cancellationToken)
    {
        var buffer = ArrayPool<byte>.Shared.Rent(chunkSize);
        try
        {
            await requestStream
                .WriteAsync(
                    new ScanStreamRequest
                    {
                        Header = header,
                    },
                    cancellationToken)
                .ConfigureAwait(false);

            while (true)
            {
                var read = await source
                    .ReadAsync(buffer.AsMemory(0, chunkSize), cancellationToken)
                    .ConfigureAwait(false);
                if (read == 0)
                {
                    break;
                }

                await requestStream
                    .WriteAsync(
                        new ScanStreamRequest
                        {
                            Chunk = ByteString.CopyFrom(buffer, 0, read),
                        },
                        cancellationToken)
                    .ConfigureAwait(false);
            }

            await requestStream.CompleteAsync().ConfigureAwait(false);
        }
        finally
        {
            Array.Clear(buffer, 0, buffer.Length);
            ArrayPool<byte>.Shared.Return(buffer);
        }
    }

    private static int NormalizeChunkSize(int configuredChunkSize)
    {
        if (configuredChunkSize < YaraXGrpcClientOptions.MinChunkSizeBytes)
        {
            return YaraXGrpcClientOptions.MinChunkSizeBytes;
        }

        return configuredChunkSize > YaraXGrpcClientOptions.MaxChunkSizeBytes
            ? YaraXGrpcClientOptions.MaxChunkSizeBytes
            : configuredChunkSize;
    }

    private static TimeSpan ComputeBackoff(
        TimeSpan initialBackoff,
        int attempt)
    {
        var baseMs = initialBackoff > TimeSpan.Zero ? initialBackoff.TotalMilliseconds : 200d;
        var multiplier = Math.Pow(2d, Math.Max(0, attempt - 1));
        var delayMs = Math.Min(baseMs * multiplier, 5_000d);
        return TimeSpan.FromMilliseconds(delayMs);
    }

    private async Task<TResponse> ExecuteUnaryWithRetryAsync<TResponse>(
        Func<CallOptions, Task<TResponse>> callFactory,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(callFactory);

        var options = CurrentOptions;
        var maxAttempts = Math.Max(1, options.MaxUnaryRetryAttempts);

        var hasRefreshedToken = false;

        for (var attempt = 1; attempt <= maxAttempts; attempt++)
        {
            var callOptions = await BuildCallOptionsAsync(forceRefresh: false, cancellationToken).ConfigureAwait(false);
            try
            {
                return await callFactory.Invoke(callOptions).ConfigureAwait(false);
            }
            catch (RpcException ex) when (ex.StatusCode == StatusCode.Unauthenticated
                                          && _tokenProvider is not null
                                          && !hasRefreshedToken)
            {
                hasRefreshedToken = true;
                var refreshedOptions = await BuildCallOptionsAsync(forceRefresh: true, cancellationToken)
                    .ConfigureAwait(false);
                try
                {
                    return await callFactory.Invoke(refreshedOptions).ConfigureAwait(false);
                }
                catch (RpcException retryEx) when (retryEx.StatusCode == StatusCode.Unavailable
                                                   && attempt < maxAttempts
                                                   && !cancellationToken.IsCancellationRequested)
                {
                    var delay = ComputeBackoff(options.InitialRetryBackoff, attempt);
                    await Task.Delay(delay, cancellationToken).ConfigureAwait(false);
                }
            }
            catch (RpcException ex) when (ex.StatusCode == StatusCode.Unavailable
                                          && attempt < maxAttempts
                                          && !cancellationToken.IsCancellationRequested)
            {
                var delay = ComputeBackoff(options.InitialRetryBackoff, attempt);
                await Task.Delay(delay, cancellationToken).ConfigureAwait(false);
            }
        }

        throw new InvalidOperationException("Unreachable gRPC unary retry exit.");
    }

    private async ValueTask<CallOptions> BuildCallOptionsAsync(
        bool forceRefresh,
        CancellationToken cancellationToken)
    {
        var options = CurrentOptions;
        Metadata? headers = null;

        if (_tokenProvider is not null)
        {
            var token = await _tokenProvider
                .GetAccessTokenAsync(forceRefresh, cancellationToken)
                .ConfigureAwait(false);
            if (!string.IsNullOrWhiteSpace(token))
            {
                headers = new Metadata
                {
                    {
                        "authorization", $"Bearer {token}"
                    },
                };
            }
        }

        DateTime? deadline = options.Timeout > TimeSpan.Zero
            ? DateTime.UtcNow + options.Timeout
            : null;

        return new CallOptions(
            headers: headers,
            deadline: deadline,
            cancellationToken: cancellationToken);
    }
}
