using System.Text.Json.Serialization;
using AdaskoTheBeAsT.YaraX.Contracts;

namespace AdaskoTheBeAsT.YaraX.Client.Http;

[JsonSourceGenerationOptions(
    PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase,
    PropertyNameCaseInsensitive = true)]
[JsonSerializable(typeof(YaraXScanOptions))]
[JsonSerializable(typeof(YaraXScanBytesRequest))]
[JsonSerializable(typeof(YaraXScanReferenceRequest))]
[JsonSerializable(typeof(YaraXScanResult))]
[JsonSerializable(typeof(YaraXReferenceScanResult))]
[JsonSerializable(typeof(YaraXRulesInfo))]
[JsonSerializable(typeof(YaraXRulesStatus))]
[JsonSerializable(typeof(YaraForgePackage))]
[JsonSerializable(typeof(YaraForgeManifest))]
[JsonSerializable(typeof(YaraForgeSyncResult))]
[JsonSerializable(typeof(YaraXProblemDetails))]
public partial class YaraXClientJsonSerializerContext : JsonSerializerContext;
