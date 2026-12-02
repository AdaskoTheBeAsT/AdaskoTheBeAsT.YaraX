using System;
using System.Net.Http;

namespace AdaskoTheBeAsT.YaraX.Client.Grpc;

/// <summary>
/// Configuration options for <see cref="YaraXGrpcScannerClient"/>.
/// </summary>
public sealed class YaraXGrpcClientOptions
{
    /// <summary>
    /// Default configuration section name.
    /// </summary>
    public const string SectionName = "YaraXGrpcClient";

    /// <summary>
    /// Default chunk size (64 KiB) used when streaming payloads over gRPC client-streaming calls.
    /// </summary>
    public const int DefaultChunkSizeBytes = 64 * 1024;

    /// <summary>
    /// Minimum permitted chunk size (4 KiB).
    /// </summary>
    public const int MinChunkSizeBytes = 4 * 1024;

    /// <summary>
    /// Maximum permitted chunk size (1 MiB).
    /// </summary>
    public const int MaxChunkSizeBytes = 1024 * 1024;

    /// <summary>
    /// Default maximum inbound gRPC message size (16 MiB).
    /// </summary>
    public const int DefaultMaxReceiveMessageSizeBytes = 16 * 1024 * 1024;

    /// <summary>
    /// Default maximum outbound gRPC message size (4 MiB + 64 KiB framing overhead).
    /// </summary>
    public const int DefaultMaxSendMessageSizeBytes = (4 * 1024 * 1024) + (64 * 1024);

    /// <summary>
    /// Gets or sets the gRPC endpoint URL (for example <c>https://yarax.internal:8081</c> or <c>http://127.0.0.1:8081</c>).
    /// </summary>
    public string Url { get; set; } = string.Empty;

    /// <summary>
    /// Gets or sets an alias for <see cref="Url"/>.
    /// </summary>
    public string BaseUrl
    {
        get => Url;
        set => Url = value;
    }

    /// <summary>
    /// Gets or sets the per-call gRPC deadline timeout.
    /// </summary>
    public TimeSpan Timeout { get; set; } = TimeSpan.FromSeconds(60);

    /// <summary>
    /// Gets or sets the TCP connect timeout when creating the default <see cref="SocketsHttpHandler"/>.
    /// </summary>
    public TimeSpan ConnectTimeout { get; set; } = TimeSpan.FromSeconds(10);

    /// <summary>
    /// Gets or sets the chunk size in bytes used by <see cref="IYaraXGrpcScannerClient.ScanStreamAsync"/>.
    /// </summary>
    public int ChunkSizeBytes { get; set; } = DefaultChunkSizeBytes;

    /// <summary>
    /// Gets or sets the maximum inbound gRPC message size in bytes.
    /// </summary>
    public int? MaxReceiveMessageSizeBytes { get; set; } = DefaultMaxReceiveMessageSizeBytes;

    /// <summary>
    /// Gets or sets the maximum outbound gRPC message size in bytes.
    /// </summary>
    public int? MaxSendMessageSizeBytes { get; set; } = DefaultMaxSendMessageSizeBytes;

    /// <summary>
    /// Gets or sets the maximum number of retry attempts for transient <c>UNAVAILABLE</c> errors on unary RPCs.
    /// Non-seekable streaming calls are never automatically retried.
    /// </summary>
    public int MaxUnaryRetryAttempts { get; set; } = 3;

    /// <summary>
    /// Gets or sets the initial exponential backoff delay between unary retry attempts.
    /// </summary>
    public TimeSpan InitialRetryBackoff { get; set; } = TimeSpan.FromMilliseconds(200);

    /// <summary>
    /// Gets or sets an optional custom <see cref="HttpMessageHandler"/> for the gRPC channel (for example a test server handler or custom TLS handler).
    /// </summary>
    public HttpMessageHandler? HttpHandler { get; set; }

    /// <summary>
    /// Gets or sets optional Microsoft Entra ID M2M authentication settings.
    /// </summary>
    public YaraXGrpcClientAuthenticationOptions Authentication { get; set; } = new();
}
