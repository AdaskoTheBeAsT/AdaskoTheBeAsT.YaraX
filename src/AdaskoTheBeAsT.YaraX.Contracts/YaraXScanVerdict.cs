using System.Text.Json.Serialization;

namespace AdaskoTheBeAsT.YaraX.Contracts;

[JsonConverter(typeof(JsonStringEnumConverter<YaraXScanVerdict>))]
public enum YaraXScanVerdict
{
    Clean = 0,
    Infected = 1,
    Incomplete = 2,
    Failed = 3,
}
