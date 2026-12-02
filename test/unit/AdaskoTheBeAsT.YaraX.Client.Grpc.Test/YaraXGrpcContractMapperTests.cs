using System;
using AdaskoTheBeAsT.YaraX.Contracts;
using AdaskoTheBeAsT.YaraX.Grpc.Internal;
using AdaskoTheBeAsT.YaraX.Grpc.V1;
using AwesomeAssertions;
using Xunit;

namespace AdaskoTheBeAsT.YaraX.Client.Grpc.Test;

public sealed class YaraXGrpcContractMapperTests
{
    [Fact]
    public void ScanOptions_RoundTripsNullAndPopulatedValues()
    {
        YaraXGrpcContractMapper.ToProto((YaraXScanOptions?)null).Should().BeNull();
        YaraXGrpcContractMapper.FromProto((ScanOptions?)null).Should().BeNull();

        var source = new YaraXScanOptions
        {
            IncludeTags = false,
            IncludeMetadata = true,
            IncludePatterns = false,
            FastScan = true,
            TimeoutSeconds = 15,
            MaxMatchesPerPattern = 250,
        };

        var roundTripped = YaraXGrpcContractMapper.FromProto(YaraXGrpcContractMapper.ToProto(source));
        roundTripped.Should().NotBeNull();
        roundTripped.IncludeTags.Should().BeFalse();
        roundTripped.IncludeMetadata.Should().BeTrue();
        roundTripped.IncludePatterns.Should().BeFalse();
        roundTripped.FastScan.Should().BeTrue();
        roundTripped.TimeoutSeconds.Should().Be(15);
        roundTripped.MaxMatchesPerPattern.Should().Be(250);
    }

    [Fact]
    public void ScanResult_RoundTripsAllMetadataTypesTagsAndPatternMatches()
    {
        var source = new YaraXScanResult
        {
            ScannedBytes = 4096,
            DurationMilliseconds = 12.5,
            Matches =
            [
                new YaraXRuleMatch
                {
                    Identifier = "Rule_AllMeta",
                    Namespace = "custom",
                    Tags = ["malware", "test"],
                    Metadata =
                    [
                        new YaraXMetadataEntry
                        {
                            Identifier = "int_k",
                            ValueType = YaraXMetadataType.Integer,
                            IntegerValue = 42,
                        },
                        new YaraXMetadataEntry
                        {
                            Identifier = "flt_k",
                            ValueType = YaraXMetadataType.Float,
                            FloatValue = 3.5,
                        },
                        new YaraXMetadataEntry
                        {
                            Identifier = "bool_k",
                            ValueType = YaraXMetadataType.Boolean,
                            BooleanValue = true,
                        },
                        new YaraXMetadataEntry
                        {
                            Identifier = "str_k",
                            ValueType = YaraXMetadataType.String,
                            StringValue = "val",
                        },
                        new YaraXMetadataEntry
                        {
                            Identifier = "bytes_k",
                            ValueType = YaraXMetadataType.Bytes,
                            BytesValue = [0xDE, 0xAD, 0xBE, 0xEF],
                        },
                    ],
                    Patterns =
                    [
                        new YaraXPatternMatchGroup
                        {
                            Identifier = "$a",
                            Matches =
                            [
                                new YaraXPatternMatch
                                {
                                    Offset = 10,
                                    Length = 6,
                                    XorKey = 0x5A,
                                },
                            ],
                        },
                    ],
                },
            ],
        };

        var roundTripped = YaraXGrpcContractMapper.FromProto(YaraXGrpcContractMapper.ToProto(source));
        roundTripped.IsMatch.Should().BeTrue();
        roundTripped.ScannedBytes.Should().Be(4096);
        roundTripped.DurationMilliseconds.Should().Be(12.5);
        roundTripped.Matches.Should().ContainSingle();

        var match = roundTripped.Matches[0];
        match.Identifier.Should().Be("Rule_AllMeta");
        match.Namespace.Should().Be("custom");
        match.Tags.Should().Equal("malware", "test");
        match.Metadata.Should().HaveCount(5);
        match.Metadata[0].IntegerValue.Should().Be(42);
        match.Metadata[1].FloatValue.Should().Be(3.5);
        match.Metadata[2].BooleanValue.Should().BeTrue();
        match.Metadata[3].StringValue.Should().Be("val");
        match.Metadata[4].BytesValue.Should().Equal(0xDE, 0xAD, 0xBE, 0xEF);
        match.Patterns.Should().ContainSingle();
        match.Patterns[0].Matches.Should().ContainSingle();
        match.Patterns[0].Matches[0].Offset.Should().Be(10);
        match.Patterns[0].Matches[0].Length.Should().Be(6);
        match.Patterns[0].Matches[0].XorKey.Should().Be(0x5A);
    }

    [Fact]
    public void ScanReferenceAndRulesContracts_RoundTripCleanly()
    {
        var req = new YaraXScanReferenceRequest
        {
            StoreName = "staging",
            ObjectKey = "tenant/file.bin",
            ExpectedVersion = "128:999999",
            ExpectedLength = 128,
            Options = new YaraXScanOptions
            {
                FastScan = true,
            },
        };
        var rtReq = YaraXGrpcContractMapper.FromProto(YaraXGrpcContractMapper.ToProto(req));
        rtReq.StoreName.Should().Be("staging");
        rtReq.ObjectKey.Should().Be("tenant/file.bin");
        rtReq.ExpectedVersion.Should().Be("128:999999");
        rtReq.ExpectedLength.Should().Be(128);
        rtReq.Options!.FastScan.Should().BeTrue();

        var refRes = new YaraXReferenceScanResult
        {
            StoreName = "staging",
            ObjectKey = "tenant/file.bin",
            ScannedVersion = "128:999999",
            RulesVersion = 1,
            ScanResult = new YaraXScanResult
            {
                ScannedBytes = 128,
            },
        };
        var rtRefRes = YaraXGrpcContractMapper.FromProto(YaraXGrpcContractMapper.ToProto(refRes));
        rtRefRes.StoreName.Should().Be("staging");
        rtRefRes.ScannedVersion.Should().Be("128:999999");
        rtRefRes.RulesVersion.Should().Be(1);
        rtRefRes.ScanResult.ScannedBytes.Should().Be(128);

        var now = DateTimeOffset.UtcNow;
        var info = new YaraXRulesInfo
        {
            Version = 2,
            LoadedAtUtc = now,
            RuleCount = 1,
            Imports = ["pe"],
            Rules =
            [
                new YaraXRuleInfo
                {
                    Identifier = "R1",
                    Namespace = "default",
                    Tags = ["t1"],
                    PatternIdentifiers = ["$s"],
                },
            ],
        };
        var rtInfo = YaraXGrpcContractMapper.FromProto(YaraXGrpcContractMapper.ToProto(info));
        rtInfo.Version.Should().Be(2);
        rtInfo.RuleCount.Should().Be(1);
        rtInfo.Imports.Should().Equal("pe");
        rtInfo.Rules.Should().ContainSingle().Which.Identifier.Should().Be("R1");

        var status = new YaraXRulesStatus
        {
            Version = 3,
            RuleCount = 1,
            Imports = ["pe"],
            LoadedAtUtc = now,
            SourceDescription = "forge",
            ForgeManifest = new YaraForgeManifest
            {
                Package = YaraForgePackage.Core,
                ReleaseTag = "20260401",
                AssetName = "core.zip",
                AssetSha256 = "abc",
                CompiledFileName = "core.yrx",
                CompiledFileSha256 = "def",
                RuleCount = 1,
                SyncedAtUtc = now,
                SourceFileName = "core.yar",
            },
        };
        var rtStatus = YaraXGrpcContractMapper.FromProto(YaraXGrpcContractMapper.ToProto(status));
        rtStatus.SourceDescription.Should().Be("forge");
        rtStatus.ForgeManifest.Should().NotBeNull();
        rtStatus.ForgeManifest.Package.Should().Be(YaraForgePackage.Core);
        rtStatus.ForgeManifest.SourceFileName.Should().Be("core.yar");
    }
}
