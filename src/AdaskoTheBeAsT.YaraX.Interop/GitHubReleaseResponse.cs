using System;
using System.Collections.Generic;
using System.Text.Json.Serialization;

namespace AdaskoTheBeAsT.YaraX.Interop;

internal sealed record GitHubReleaseResponse
{
    [JsonPropertyName("tag_name")]
    public string TagName { get; init; } = string.Empty;

    [JsonPropertyName("name")]
    public string? Name { get; init; }

    [JsonPropertyName("published_at")]
    public DateTimeOffset? PublishedAt { get; init; }

    [JsonPropertyName("assets")]
    public IReadOnlyList<GitHubReleaseAssetResponse> Assets { get; init; } = [];
}
