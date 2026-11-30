using System.Text.Json.Serialization;

namespace AdaskoTheBeAsT.YaraX.Contracts;

[JsonConverter(typeof(JsonStringEnumConverter<YaraForgePackage>))]
public enum YaraForgePackage
{
    Core = 0,
    Extended = 1,
    Full = 2,
}
