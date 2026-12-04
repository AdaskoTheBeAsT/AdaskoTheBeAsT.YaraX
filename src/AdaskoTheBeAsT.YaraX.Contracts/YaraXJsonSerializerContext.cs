using System.Collections.Generic;
using System.Text.Json.Serialization;

namespace AdaskoTheBeAsT.YaraX.Contracts;

[JsonSourceGenerationOptions(
    PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase,
    PropertyNameCaseInsensitive = true)]
[JsonSerializable(typeof(YaraXScanOptions))]
[JsonSerializable(typeof(YaraXScanBytesRequest))]
[JsonSerializable(typeof(YaraXScanReferenceRequest))]
[JsonSerializable(typeof(YaraXScanJob))]
[JsonSerializable(typeof(YaraXScanJobResult))]
[JsonSerializable(typeof(YaraXScanVerdict))]
[JsonSerializable(typeof(YaraXJobFailureCode))]
[JsonSerializable(typeof(YaraXScanResult))]
[JsonSerializable(typeof(YaraXReferenceScanResult))]
[JsonSerializable(typeof(YaraXRuleMatch))]
[JsonSerializable(typeof(YaraXPatternMatchGroup))]
[JsonSerializable(typeof(YaraXPatternMatch))]
[JsonSerializable(typeof(YaraXMetadataEntry))]
[JsonSerializable(typeof(YaraXRuleInfo))]
[JsonSerializable(typeof(YaraXRulesInfo))]
[JsonSerializable(typeof(YaraXRulesStatus))]
[JsonSerializable(typeof(YaraForgePackage))]
[JsonSerializable(typeof(YaraForgeManifest))]
[JsonSerializable(typeof(YaraForgeSyncResult))]
[JsonSerializable(typeof(YaraXRuleProfilingInfo))]
[JsonSerializable(typeof(List<YaraXCompilerDiagnostic>))]
[JsonSerializable(typeof(IReadOnlyList<YaraXCompilerDiagnostic>))]
public partial class YaraXJsonSerializerContext : JsonSerializerContext;
