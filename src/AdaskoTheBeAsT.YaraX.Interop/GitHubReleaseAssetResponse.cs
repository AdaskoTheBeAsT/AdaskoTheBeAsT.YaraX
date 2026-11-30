using System.Text.Json.Serialization;

namespace AdaskoTheBeAsT.YaraX.Interop;

internal sealed record GitHubReleaseAssetResponse
{
    [JsonPropertyName("name")]
    public string Name { get; init; } = string.Empty;

    [JsonPropertyName("browser_download_url")]
    public string BrowserDownloadUrl { get; init; } = string.Empty;

    [JsonPropertyName("digest")]
    public string? Digest { get; init; }

    [JsonPropertyName("size")]
    public long Size { get; init; }
}
