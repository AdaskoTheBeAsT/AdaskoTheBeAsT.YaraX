using System;
using System.IO;
using System.Linq;
using System.Text;
using AdaskoTheBeAsT.YaraX.Contracts;
using AwesomeAssertions;
using Xunit;

#pragma warning disable IDISP016, SCS0018, SEC0116 // Test files write isolated temp files and verify lifetime safety after dispose.

namespace AdaskoTheBeAsT.YaraX.Interop.Test;

public sealed class YaraXRulesTests
{
    private const string RichRuleSource = """
                                          import "pe"

                                          rule metadata_and_tags_rule : alpha beta
                                          {
                                              meta:
                                                  int_val = 12345
                                                  float_val = 2.5
                                                  bool_val = true
                                                  str_val = "hello-yara"
                                              strings:
                                                  $s1 = "NEEDLE-ONE" ascii
                                                  $s2 = { 4E 45 45 44 4C 45 }
                                              condition:
                                                  $s1 or $s2 or pe.is_pe
                                          }
                                          """;

    [Fact]
    public void GetInfo_ExtractsRulesTagsMetadataPatternsAndImports()
    {
        using var rules = YaraXRules.Compile(RichRuleSource);

        var info = rules.GetInfo();
        info.RuleCount.Should().Be(1);
        info.Imports.Should().ContainSingle().Which.Should().Be("pe");

        var rule = info.Rules.Should().ContainSingle().Subject;
        rule.Identifier.Should().Be("metadata_and_tags_rule");
        rule.Namespace.Should().Be("default");
        rule.Tags.Should().Equal("alpha", "beta");
        rule.PatternIdentifiers.Should().Equal("$s1", "$s2");

        var metaById = rule.Metadata.ToDictionary(m => m.Identifier, StringComparer.Ordinal);
        metaById["int_val"].ValueType.Should().Be(YaraXMetadataType.Integer);
        metaById["int_val"].IntegerValue.Should().Be(12345L);
        metaById["float_val"].ValueType.Should().Be(YaraXMetadataType.Float);
        metaById["float_val"].FloatValue.Should().BeApproximately(2.5d, 1e-6);
        metaById["bool_val"].ValueType.Should().Be(YaraXMetadataType.Boolean);
        metaById["bool_val"].BooleanValue.Should().BeTrue();
        metaById["str_val"].ValueType.Should().Be(YaraXMetadataType.String);
        metaById["str_val"].StringValue.Should().Be("hello-yara");
    }

    [Fact]
    public void SerializeAndDeserialize_InMemoryAndFile_RoundTripsCompiledRules()
    {
        using var original = YaraXRules.Compile(
            """
            rule roundtrip_rule : tag1 {
                strings:
                    $sig = "ROUNDTRIP-TOKEN"
                condition:
                    $sig
            }
            """);

        var serialized = original.Serialize();
        serialized.Should().NotBeEmpty();

        using var restored = YaraXRules.Deserialize(serialized);
        restored.Count.Should().Be(1);
        restored.GetRules().Should().ContainSingle(r => r.Identifier == "roundtrip_rule");

        using var scanner = restored.CreateScanner();
        var matchResult = scanner.Scan("prefix ROUNDTRIP-TOKEN suffix"u8);
        matchResult.IsMatch.Should().BeTrue();

        var tempFile = Path.Combine(Path.GetTempPath(), $"yara-rules-{Guid.NewGuid():N}.yrxc");
        try
        {
            original.SerializeToFile(tempFile);
            using var fromFile = YaraXRules.DeserializeFromFile(tempFile);
            fromFile.Count.Should().Be(1);
            using var fileScanner = fromFile.CreateScanner();
            fileScanner.Scan("ROUNDTRIP-TOKEN"u8).IsMatch.Should().BeTrue();
            fileScanner.Scan("CLEAN"u8).IsMatch.Should().BeFalse();
        }
        finally
        {
            if (File.Exists(tempFile))
            {
                File.Delete(tempFile);
            }
        }
    }

    [Fact]
    public void Deserialize_CorruptedBytes_ThrowsYaraXExceptionWithSerializationError()
    {
        var garbage = Encoding.UTF8.GetBytes("definitely-not-serialized-yara-x-rules");

        var act = () => YaraXRules.Deserialize(garbage);

        var ex = act.Should().Throw<YaraXException>().Which;
        ex.ResultCode.Should().Be(YaraXResultCode.SerializationError);
    }

    [Fact]
    public void RulesDisposedBeforeScanner_ScannerContinuesWorkingUntilDisposed()
    {
        YaraXScanner scanner;
        YaraXRules disposedRules;
        using (var rules = YaraXRules.Compile(
                   """
                   rule lifetime_rule {
                       strings:
                           $a = "STILL-ALIVE"
                       condition:
                           $a
                   }
                   """))
        {
            using (disposedRules = rules)
            {
                scanner = rules.CreateScanner();
            }
        }

        using (scanner)
        {
            var actRules = () => disposedRules.Count;
            actRules.Should().Throw<ObjectDisposedException>();

            var result = scanner.Scan("payload STILL-ALIVE end"u8);
            result.IsMatch.Should().BeTrue();
            result.Matches.Should().ContainSingle(m => m.Identifier == "lifetime_rule");
        }
    }
}
