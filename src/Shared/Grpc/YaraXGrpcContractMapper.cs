using System;
using System.Globalization;
using System.Linq;
using AdaskoTheBeAsT.YaraX.Contracts;
using AdaskoTheBeAsT.YaraX.Grpc.V1;
using Google.Protobuf;

namespace AdaskoTheBeAsT.YaraX.Grpc.Internal;

internal static class YaraXGrpcContractMapper
{
    public static ScanOptions? ToProto(YaraXScanOptions? options)
    {
        if (options is null)
        {
            return null;
        }

        var proto = new ScanOptions
        {
            IncludeTags = options.IncludeTags,
            IncludeMetadata = options.IncludeMetadata,
            IncludePatterns = options.IncludePatterns,
        };

        if (options.FastScan.HasValue)
        {
            proto.FastScan = options.FastScan.Value;
        }

        if (options.TimeoutSeconds.HasValue)
        {
            proto.TimeoutSeconds = options.TimeoutSeconds.Value;
        }

        if (options.MaxMatchesPerPattern.HasValue)
        {
            proto.MaxMatchesPerPattern = options.MaxMatchesPerPattern.Value;
        }

        return proto;
    }

    public static ScanReferenceRequest ToProto(YaraXScanReferenceRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);

        var proto = new ScanReferenceRequest
        {
            StoreName = request.StoreName,
            ObjectKey = request.ObjectKey,
            Options = ToProto(request.Options),
        };

        if (request.ExpectedVersion is not null)
        {
            proto.ExpectedVersion = request.ExpectedVersion;
        }

        if (request.ExpectedLength.HasValue)
        {
            proto.ExpectedLength = request.ExpectedLength.Value;
        }

        return proto;
    }

    public static ScanResponse ToProto(YaraXScanResult result)
    {
        ArgumentNullException.ThrowIfNull(result);

        var proto = new ScanResponse
        {
            IsMatch = result.IsMatch,
            ScannedBytes = result.ScannedBytes,
            DurationMilliseconds = result.DurationMilliseconds,
        };

        foreach (var match in result.Matches)
        {
            proto.Matches.Add(ToProto(match));
        }

        return proto;
    }

    public static ScanReferenceResponse ToProto(YaraXReferenceScanResult result)
    {
        ArgumentNullException.ThrowIfNull(result);

        var proto = new ScanReferenceResponse
        {
            StoreName = result.StoreName,
            ObjectKey = result.ObjectKey,
            RulesVersion = result.RulesVersion,
            ScanResult = ToProto(result.ScanResult),
        };

        if (result.ScannedVersion is not null)
        {
            proto.ScannedVersion = result.ScannedVersion;
        }

        return proto;
    }

    public static RulesInfoResponse ToProto(YaraXRulesInfo info)
    {
        ArgumentNullException.ThrowIfNull(info);

        var proto = new RulesInfoResponse
        {
            Version = info.Version,
            LoadedAtUtc = info.LoadedAtUtc.ToString("O", CultureInfo.InvariantCulture),
            RuleCount = info.RuleCount,
        };

        proto.Imports.AddRange(info.Imports);
        foreach (var rule in info.Rules)
        {
            proto.Rules.Add(ToProto(rule));
        }

        return proto;
    }

    public static RulesStatusResponse ToProto(YaraXRulesStatus status)
    {
        ArgumentNullException.ThrowIfNull(status);

        var proto = new RulesStatusResponse
        {
            Version = status.Version,
            RuleCount = status.RuleCount,
            LoadedAtUtc = status.LoadedAtUtc.ToString("O", CultureInfo.InvariantCulture),
            SourceDescription = status.SourceDescription,
            ForgeManifest = ToProto(status.ForgeManifest),
        };

        proto.Imports.AddRange(status.Imports);
        return proto;
    }

    public static YaraXScanOptions? FromProto(ScanOptions? proto)
    {
        if (proto is null)
        {
            return null;
        }

        return new YaraXScanOptions
        {
            IncludeTags = proto.IncludeTags,
            IncludeMetadata = proto.IncludeMetadata,
            IncludePatterns = proto.IncludePatterns,
            FastScan = proto.HasFastScan ? proto.FastScan : null,
            TimeoutSeconds = proto.HasTimeoutSeconds ? proto.TimeoutSeconds : null,
            MaxMatchesPerPattern = proto.HasMaxMatchesPerPattern ? proto.MaxMatchesPerPattern : null,
        };
    }

    public static YaraXScanReferenceRequest FromProto(ScanReferenceRequest proto)
    {
        ArgumentNullException.ThrowIfNull(proto);

        return new YaraXScanReferenceRequest
        {
            StoreName = proto.StoreName,
            ObjectKey = proto.ObjectKey,
            ExpectedVersion = proto.HasExpectedVersion ? proto.ExpectedVersion : null,
            ExpectedLength = proto.HasExpectedLength ? proto.ExpectedLength : null,
            Options = FromProto(proto.Options),
        };
    }

    public static YaraXScanResult FromProto(ScanResponse proto)
    {
        ArgumentNullException.ThrowIfNull(proto);

        return new YaraXScanResult
        {
            ScannedBytes = proto.ScannedBytes,
            DurationMilliseconds = proto.DurationMilliseconds,
            Matches = proto.Matches.Select(FromProto).ToArray(),
        };
    }

    public static YaraXReferenceScanResult FromProto(ScanReferenceResponse proto)
    {
        ArgumentNullException.ThrowIfNull(proto);

        return new YaraXReferenceScanResult
        {
            StoreName = proto.StoreName,
            ObjectKey = proto.ObjectKey,
            ScannedVersion = proto.HasScannedVersion ? proto.ScannedVersion : null,
            RulesVersion = proto.RulesVersion,
            ScanResult = proto.ScanResult is not null ? FromProto(proto.ScanResult) : new YaraXScanResult(),
        };
    }

    public static YaraXRulesInfo FromProto(RulesInfoResponse proto)
    {
        ArgumentNullException.ThrowIfNull(proto);

        return new YaraXRulesInfo
        {
            Version = proto.Version,
            LoadedAtUtc = ParseTimestamp(proto.LoadedAtUtc),
            RuleCount = proto.RuleCount,
            Imports = [.. proto.Imports],
            Rules = proto.Rules.Select(FromProto).ToArray(),
        };
    }

    public static YaraXRulesStatus FromProto(RulesStatusResponse proto)
    {
        ArgumentNullException.ThrowIfNull(proto);

        return new YaraXRulesStatus
        {
            Version = proto.Version,
            RuleCount = proto.RuleCount,
            Imports = [.. proto.Imports],
            LoadedAtUtc = ParseTimestamp(proto.LoadedAtUtc),
            SourceDescription = proto.SourceDescription,
            ForgeManifest = FromProto(proto.ForgeManifest),
        };
    }

    private static RuleMatch ToProto(YaraXRuleMatch match)
    {
        var proto = new RuleMatch
        {
            Identifier = match.Identifier,
            Namespace = match.Namespace,
        };

        proto.Tags.AddRange(match.Tags);
        foreach (var meta in match.Metadata)
        {
            proto.Metadata.Add(ToProto(meta));
        }

        foreach (var patternGroup in match.Patterns)
        {
            proto.Patterns.Add(ToProto(patternGroup));
        }

        return proto;
    }

    private static RuleInfo ToProto(YaraXRuleInfo rule)
    {
        var proto = new RuleInfo
        {
            Identifier = rule.Identifier,
            Namespace = rule.Namespace,
        };

        proto.Tags.AddRange(rule.Tags);
        foreach (var meta in rule.Metadata)
        {
            proto.Metadata.Add(ToProto(meta));
        }

        proto.PatternIdentifiers.AddRange(rule.PatternIdentifiers);
        return proto;
    }

    private static MetadataEntry ToProto(YaraXMetadataEntry entry)
    {
        var proto = new MetadataEntry
        {
            Identifier = entry.Identifier,
            ValueType = (MetadataType)entry.ValueType,
        };

        switch (entry.ValueType)
        {
            case YaraXMetadataType.Integer when entry.IntegerValue.HasValue:
                proto.IntegerValue = entry.IntegerValue.Value;
                break;
            case YaraXMetadataType.Float when entry.FloatValue.HasValue:
                proto.FloatValue = entry.FloatValue.Value;
                break;
            case YaraXMetadataType.Boolean when entry.BooleanValue.HasValue:
                proto.BooleanValue = entry.BooleanValue.Value;
                break;
            case YaraXMetadataType.String when entry.StringValue is not null:
                proto.StringValue = entry.StringValue;
                break;
            case YaraXMetadataType.Bytes when entry.BytesValue is not null:
                proto.BytesValue = ByteString.CopyFrom(entry.BytesValue);
                break;
            default:
                break;
        }

        return proto;
    }

    private static PatternMatchGroup ToProto(YaraXPatternMatchGroup group)
    {
        var proto = new PatternMatchGroup
        {
            Identifier = group.Identifier,
        };

        foreach (var match in group.Matches)
        {
            proto.Matches.Add(
                new PatternMatch
                {
                    Offset = match.Offset,
                    Length = match.Length,
                    XorKey = match.XorKey,
                });
        }

        return proto;
    }

    private static ForgeManifest? ToProto(YaraForgeManifest? manifest)
    {
        if (manifest is null)
        {
            return null;
        }

        var proto = new ForgeManifest
        {
            Package = (ForgePackage)manifest.Package,
            ReleaseTag = manifest.ReleaseTag,
            AssetName = manifest.AssetName,
            AssetSha256 = manifest.AssetSha256,
            CompiledFileName = manifest.CompiledFileName,
            CompiledFileSha256 = manifest.CompiledFileSha256,
            RuleCount = manifest.RuleCount,
            SyncedAtUtc = manifest.SyncedAtUtc.ToString("O", CultureInfo.InvariantCulture),
        };

        if (manifest.SourceFileName is not null)
        {
            proto.SourceFileName = manifest.SourceFileName;
        }

        return proto;
    }

    private static YaraXRuleMatch FromProto(RuleMatch proto) =>
        new()
        {
            Identifier = proto.Identifier,
            Namespace = proto.Namespace,
            Tags = [.. proto.Tags],
            Metadata = proto.Metadata.Select(FromProto).ToArray(),
            Patterns = proto.Patterns.Select(FromProto).ToArray(),
        };

    private static YaraXRuleInfo FromProto(RuleInfo proto) =>
        new()
        {
            Identifier = proto.Identifier,
            Namespace = proto.Namespace,
            Tags = [.. proto.Tags],
            Metadata = proto.Metadata.Select(FromProto).ToArray(),
            PatternIdentifiers = [.. proto.PatternIdentifiers],
        };

    private static YaraXMetadataEntry FromProto(MetadataEntry proto) =>
        new()
        {
            Identifier = proto.Identifier,
            ValueType = (YaraXMetadataType)proto.ValueType,
            IntegerValue = proto.ValueCase == MetadataEntry.ValueOneofCase.IntegerValue ? proto.IntegerValue : null,
            FloatValue = proto.ValueCase == MetadataEntry.ValueOneofCase.FloatValue ? proto.FloatValue : null,
            BooleanValue = proto.ValueCase == MetadataEntry.ValueOneofCase.BooleanValue ? proto.BooleanValue : null,
            StringValue = proto.ValueCase == MetadataEntry.ValueOneofCase.StringValue ? proto.StringValue : null,
            BytesValue = proto.ValueCase == MetadataEntry.ValueOneofCase.BytesValue
                ? proto.BytesValue.ToByteArray()
                : null,
        };

    private static YaraXPatternMatchGroup FromProto(PatternMatchGroup proto) =>
        new()
        {
            Identifier = proto.Identifier,
            Matches = proto.Matches
                .Select(static m => new YaraXPatternMatch
                {
                    Offset = m.Offset,
                    Length = m.Length,
                    XorKey = (short)m.XorKey,
                })
                .ToArray(),
        };

    private static YaraForgeManifest? FromProto(ForgeManifest? proto)
    {
        if (proto is null)
        {
            return null;
        }

        return new YaraForgeManifest
        {
            Package = (YaraForgePackage)proto.Package,
            ReleaseTag = proto.ReleaseTag,
            AssetName = proto.AssetName,
            AssetSha256 = proto.AssetSha256,
            CompiledFileName = proto.CompiledFileName,
            CompiledFileSha256 = proto.CompiledFileSha256,
            RuleCount = proto.RuleCount,
            SyncedAtUtc = ParseTimestamp(proto.SyncedAtUtc),
            SourceFileName = proto.HasSourceFileName ? proto.SourceFileName : null,
        };
    }

    private static DateTimeOffset ParseTimestamp(string value)
    {
        if (DateTimeOffset.TryParse(
                value,
                CultureInfo.InvariantCulture,
                DateTimeStyles.RoundtripKind,
                out var parsed))
        {
            return parsed;
        }

        return DateTimeOffset.MinValue;
    }
}
