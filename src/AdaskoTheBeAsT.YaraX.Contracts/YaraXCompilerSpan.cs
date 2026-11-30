using System.Text.Json.Serialization;

namespace AdaskoTheBeAsT.YaraX.Contracts;

public sealed record YaraXCompilerSpan
{
    [JsonPropertyName("start")]
    public int Start { get; init; }

    [JsonPropertyName("end")]
    public int End { get; init; }
}
