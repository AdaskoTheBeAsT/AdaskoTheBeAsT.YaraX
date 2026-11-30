using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text;
using System.Threading.Tasks;
using AdaskoTheBeAsT.YaraX.Contracts;
using AwesomeAssertions;
using Xunit;

#pragma warning disable IDISP013, SCS0018, SEC0116 // Test files write isolated temp files and run parallel tasks against shared YaraXRules.

namespace AdaskoTheBeAsT.YaraX.Interop.Test;

public sealed class YaraXScannerTests
{
    [Fact]
    public void Scan_MatchingAndNonMatchingPayloads_ReturnsExpectedDetails()
    {
        using var rules = YaraXRules.Compile(
            """
            rule detect_marker : sample
            {
                meta:
                    category = "test"
                    rank = 7
                strings:
                    $a = "SECRET-MARKER" ascii
                    $b = "XOR-TARGET" xor(0x01-0x05)
                condition:
                    $a or $b
            }
            """);

        using var scanner = rules.CreateScanner();

        var cleanResult = scanner.Scan("totally benign content"u8);
        cleanResult.IsMatch.Should().BeFalse();
        cleanResult.Matches.Should().BeEmpty();
        cleanResult.ScannedBytes.Should().Be("totally benign content"u8.Length);
        cleanResult.DurationMilliseconds.Should().BeGreaterThanOrEqualTo(0);

        var emptyResult = scanner.Scan(ReadOnlySpan<byte>.Empty);
        emptyResult.IsMatch.Should().BeFalse();
        emptyResult.ScannedBytes.Should().Be(0);

        // Build payload with plain marker at offset 4 and XOR(0x03) marker later.
        var xorTarget = Encoding.ASCII.GetBytes("XOR-TARGET");
        for (var i = 0; i < xorTarget.Length; i++)
        {
            xorTarget[i] ^= 0x03;
        }

        var prefix = "----SECRET-MARKER----"u8.ToArray();
        var payload = new byte[prefix.Length + xorTarget.Length];
        Buffer.BlockCopy(prefix, 0, payload, 0, prefix.Length);
        Buffer.BlockCopy(xorTarget, 0, payload, prefix.Length, xorTarget.Length);

        var matchResult = scanner.Scan(payload);
        matchResult.IsMatch.Should().BeTrue();
        matchResult.ScannedBytes.Should().Be(payload.Length);

        var ruleMatch = matchResult.Matches.Should().ContainSingle().Subject;
        ruleMatch.Identifier.Should().Be("detect_marker");
        ruleMatch.Namespace.Should().Be("default");
        ruleMatch.Tags.Should().Equal("sample");
        ruleMatch.Metadata.Should().HaveCount(2);

        var patternA = ruleMatch.Patterns.Should().ContainSingle(p => p.Identifier == "$a").Subject;
        patternA.Matches.Should().ContainSingle(m => m.Offset == 4 && m.Length == "SECRET-MARKER".Length);

        var patternB = ruleMatch.Patterns.Should().ContainSingle(p => p.Identifier == "$b").Subject;
        patternB.Matches.Should()
            .ContainSingle(m => m.Offset == prefix.Length && m.Length == xorTarget.Length && m.XorKey == 0x03);
    }

    [Fact]
    public void Scan_WithOptionOverrides_FiltersOutputAndRestoresBaselineSettings()
    {
        using var rules = YaraXRules.Compile(
            """
            rule multi_match : t1
            {
                meta:
                    note = "meta-present"
                strings:
                    $a = "AA"
                condition:
                    $a
            }
            """);

        using var scanner = rules.CreateScanner();
        var payload = "AA-AA-AA-AA"u8;

        var stripped = scanner.Scan(
            payload,
            new YaraXScanOptions
            {
                IncludeTags = false,
                IncludeMetadata = false,
                IncludePatterns = false,
                MaxMatchesPerPattern = 1,
                FastScan = true,
                TimeoutSeconds = 5,
            });

        stripped.IsMatch.Should().BeTrue();
        var strippedMatch = stripped.Matches.Should().ContainSingle().Subject;
        strippedMatch.Tags.Should().BeEmpty();
        strippedMatch.Metadata.Should().BeEmpty();
        strippedMatch.Patterns.Should().BeEmpty();

        // Baseline settings (no fast scan, default timeout, default max matches) must be restored on the next scan.
        var full = scanner.Scan(payload);
        var fullMatch = full.Matches.Should().ContainSingle().Subject;
        fullMatch.Tags.Should().Equal("t1");
        fullMatch.Metadata.Should().ContainSingle(m => m.Identifier == "note");
        fullMatch.Patterns.Should()
            .ContainSingle(p => p.Identifier == "$a")
            .Which.Matches.Should()
            .HaveCount(4);
    }

    [Fact]
    public void ScanFile_ScansDiskFileAccurately()
    {
        using var rules = YaraXRules.Compile(
            """
            rule file_rule {
                strings:
                    $token = "DISK-FILE-SIGNATURE"
                condition:
                    $token
            }
            """);

        var tempFile = Path.Combine(Path.GetTempPath(), $"yara-scan-{Guid.NewGuid():N}.bin");
        try
        {
            File.WriteAllText(tempFile, "header DISK-FILE-SIGNATURE footer", Encoding.UTF8);

            using var scanner = rules.CreateScanner();
            var result = scanner.ScanFile(tempFile);

            result.IsMatch.Should().BeTrue();
            result.ScannedBytes.Should().Be(new FileInfo(tempFile).Length);
            result.Matches.Should().ContainSingle(m => m.Identifier == "file_rule");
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
    public void Scanner_SetGlobalOverridesCompilerDefault()
    {
        using var compiler = new YaraXCompiler();
        compiler
            .DefineGlobal("threshold", 100L)
            .DefineGlobal("label", "initial")
            .DefineGlobal("enabled", value: false)
            .DefineGlobal("ratio", 0.5d)
            .DefineGlobalJson("cfg", """{"allowed": false}""")
            .AddSource(
                """
                rule dynamic_globals {
                    condition:
                        threshold == 5
                        and label == "override"
                        and enabled
                        and ratio > 1.5
                        and cfg.allowed
                }
                """);

        using var rules = compiler.Build();
        using var scanner = rules.CreateScanner();

        scanner.Scan("x"u8).IsMatch.Should().BeFalse();

        scanner
            .SetGlobal("threshold", 5L)
            .SetGlobal("label", "override")
            .SetGlobal("enabled", value: true)
            .SetGlobal("ratio", 2.0d)
            .SetGlobalJson("cfg", """{"allowed": true}""");

        scanner.Scan("x"u8).IsMatch.Should().BeTrue();
    }

    [Fact]
    public void Scanner_OnConsoleLog_CapturesConsoleOutput()
    {
        using var rules = YaraXRules.Compile(
            """
            import "console"
            rule logging_rule {
                condition:
                    console.log("yara-console-hello")
            }
            """);

        var messages = new List<string>();
        using var scanner = rules.CreateScanner();
        scanner.OnConsoleLog(messages.Add);

        var result = scanner.Scan("data"u8);

        result.IsMatch.Should().BeTrue();
        messages.Should().ContainSingle().Which.Should().Be("yara-console-hello");
    }

    [Fact]
    public void Scanner_ProfilingApis_HandleFeatureAvailabilityCleanly()
    {
        using var rules = YaraXRules.Compile("rule profile_target { condition: true }");
        using var scanner = rules.CreateScanner();
        scanner.Scan("sample"u8);

        var supported = scanner.TryGetSlowestRules(5, out var profilingInfos);
        var cleared = scanner.TryClearProfilingData();

        cleared.Should().Be(supported);
        if (supported)
        {
            profilingInfos.Should().NotBeNull();
            scanner.ClearProfilingData();
        }
        else
        {
            profilingInfos.Should().BeEmpty();
            var clearAct = () => scanner.ClearProfilingData();
            clearAct.Should().Throw<NotSupportedException>();
        }
    }

    [Fact]
    public async Task Scanner_SharedRulesAcrossConcurrentScanners_SucceedsWithoutCorruptionAsync()
    {
        using var rules = YaraXRules.Compile(
            """
            rule concurrent_match {
                strings:
                    $sig = "CONCURRENT-HIT"
                condition:
                    $sig
            }
            """);

        var tasks = Enumerable.Range(0, 64)
            .Select(index => Task.Run(
                () =>
                {
                    using var scanner = rules.CreateScanner();
                    var hit = index % 2 == 0;
                    var text = hit
                        ? string.Create(CultureInfo.InvariantCulture, $"item-{index}-CONCURRENT-HIT-end")
                        : string.Create(CultureInfo.InvariantCulture, $"item-{index}-clean-end");
                    var payload = Encoding.UTF8.GetBytes(text);

                    var result = scanner.Scan(payload);
                    result.IsMatch.Should().Be(hit);
                },
                TestContext.Current.CancellationToken))
            .ToArray();

        await Task.WhenAll(tasks);
    }
}
