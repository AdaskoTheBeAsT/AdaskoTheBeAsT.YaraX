using System.Text.Json.Serialization;

namespace AdaskoTheBeAsT.YaraX.Contracts;

public sealed record YaraXCompilerLabel
{
    [JsonPropertyName("level")]
    public string Level { get; init; } = string.Empty;

    [JsonPropertyName("code_origin")]
    public string? CodeOrigin { get; init; }

    [JsonPropertyName("span")]
    public YaraXCompilerSpan? Span { get; init; }

    [JsonPropertyName("text")]
    public string Text { get; init; } = string.Empty;
}
