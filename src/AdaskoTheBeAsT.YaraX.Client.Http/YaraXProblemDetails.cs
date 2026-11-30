using System.Text.Json.Serialization;

namespace AdaskoTheBeAsT.YaraX.Client.Http;

public sealed class YaraXProblemDetails
{
    [JsonPropertyName("type")]
    public string ProblemType { get; set; } = string.Empty;

    [JsonPropertyName("title")]
    public string Title { get; set; } = string.Empty;

    [JsonPropertyName("status")]
    public int? Status { get; set; }

    [JsonPropertyName("detail")]
    public string Detail { get; set; } = string.Empty;

    [JsonPropertyName("instance")]
    public string Instance { get; set; } = string.Empty;
}
