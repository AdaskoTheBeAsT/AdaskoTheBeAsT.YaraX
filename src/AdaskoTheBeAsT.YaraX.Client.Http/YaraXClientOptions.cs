using System;
using System.Diagnostics.CodeAnalysis;

namespace AdaskoTheBeAsT.YaraX.Client.Http;

public sealed class YaraXClientOptions
{
    public const string SectionName = "YaraXClient";

    public const long DefaultMaxRetryableContentBytes = 4L * 1024L * 1024L;

    private string _url = string.Empty;

    [SuppressMessage(
        "Design",
        "CA1056:URI-like properties should not be strings",
        Justification = "Configuration binding uses string URLs.")]
    [SuppressMessage(
        "Major Code Smell",
        "S3996:URI properties should not be strings",
        Justification = "Configuration binding uses string URLs.")]
    public string Url
    {
        get => _url;
        set => _url = value ?? string.Empty;
    }

    [SuppressMessage(
        "Design",
        "CA1056:URI-like properties should not be strings",
        Justification = "Configuration binding uses string URLs.")]
    [SuppressMessage(
        "Major Code Smell",
        "S3996:URI properties should not be strings",
        Justification = "Configuration binding uses string URLs.")]
    public string BaseUrl
    {
        get => _url;
        set => _url = value ?? string.Empty;
    }

    public TimeSpan Timeout { get; set; } = TimeSpan.FromSeconds(60);

    public TimeSpan ConnectTimeout { get; set; } = TimeSpan.FromSeconds(10);

    public TimeSpan PooledConnectionLifetime { get; set; } = TimeSpan.FromMinutes(2);

    public TimeSpan PooledConnectionIdleTimeout { get; set; } = TimeSpan.FromMinutes(1);

    /// <summary>
    /// Maximum seekable request body size eligible for automatic retry (transient resilience or 401 refresh).
    /// Non-seekable streams and payloads larger than this threshold are never automatically retried or buffered.
    /// </summary>
    public long MaxRetryableContentBytes { get; set; } = DefaultMaxRetryableContentBytes;

    /// <summary>
    /// Optional Microsoft Entra ID M2M authentication settings.
    /// </summary>
    public YaraXClientAuthenticationOptions Authentication { get; set; } = new();
}
