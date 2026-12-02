namespace AdaskoTheBeAsT.YaraX.WebApi.Options;

public sealed class GrpcSettings
{
    public const string SectionName = nameof(Grpc);

    public const int DefaultHttpPort = 8080;

    public const int DefaultMaxSendMessageSizeBytes = 16 * 1024 * 1024;

    public const int MessageFramingHeadroomBytes = 64 * 1024;

    public bool Enabled { get; set; }

    /// <summary>
    /// Optional dedicated plain-HTTP HTTP/2 (<c>h2c</c>) port for gRPC (for example <c>8081</c>).
    /// When null, gRPC shares the host's configured Kestrel endpoints (e.g. TLS ALPN or TestServer).
    /// </summary>
    public int? Port { get; set; }

    /// <summary>
    /// HTTP/1.1 port bound alongside <see cref="Port"/> when dedicated dual-port Kestrel hosting is enabled.
    /// </summary>
    public int HttpPort { get; set; } = DefaultHttpPort;

    /// <summary>
    /// Optional maximum single gRPC receive message size in bytes.
    /// Defaults to <c>YaraXConfiguration:MaxInMemoryScanBytes + 64 KiB</c>.
    /// </summary>
    public int? MaxReceiveMessageSizeBytes { get; set; }

    /// <summary>
    /// Maximum single gRPC response message size in bytes (covers large <c>GetRulesInfo</c> responses).
    /// </summary>
    public int MaxSendMessageSizeBytes { get; set; } = DefaultMaxSendMessageSizeBytes;

    /// <summary>
    /// Whether detailed server exception messages are returned by gRPC. Disabled by default.
    /// </summary>
    public bool EnableDetailedErrors { get; set; }
}
