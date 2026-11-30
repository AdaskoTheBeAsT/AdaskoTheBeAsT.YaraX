using System.Collections.Generic;
using System.Text.Json.Serialization;

namespace AdaskoTheBeAsT.YaraX.Contracts;

public sealed record YaraXCompilerDiagnostic
{
    [JsonPropertyName("type")]
    public string DiagnosticType { get; init; } = string.Empty;

    [JsonPropertyName("code")]
    public string Code { get; init; } = string.Empty;

    [JsonPropertyName("title")]
    public string Title { get; init; } = string.Empty;

    [JsonPropertyName("labels")]
    public IReadOnlyList<YaraXCompilerLabel> Labels { get; init; } = [];

    [JsonPropertyName("text")]
    public string Text { get; init; } = string.Empty;
}
