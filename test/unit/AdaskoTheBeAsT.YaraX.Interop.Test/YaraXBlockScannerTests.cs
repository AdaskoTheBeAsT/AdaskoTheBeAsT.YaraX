using System;
using System.Collections.Generic;
using System.Text;
using AdaskoTheBeAsT.YaraX.Contracts;
using AwesomeAssertions;
using Xunit;

#pragma warning disable IDISP016, IDISP017 // Tests verify ObjectDisposedException behavior after explicit Dispose.

namespace AdaskoTheBeAsT.YaraX.Interop.Test;

public sealed class YaraXBlockScannerTests
{
    [Fact]
    public void ScanBlockAndFinish_MatchesAcrossMultipleBlocksWithAccurateOffsets()
    {
        using var rules = YaraXRules.Compile(
            """
            rule multi_block_rule : streamed
            {
                meta:
                    mode = "block"
                strings:
                    $first = "BLOCK-ONE-MARKER"
                    $second = "BLOCK-TWO-MARKER"
                condition:
                    $first and $second
            }
            """);

        using var blockScanner = rules.CreateBlockScanner();
        blockScanner
            .SetTimeout(TimeSpan.FromSeconds(10))
            .SetFastScan(enabled: false)
            .SetMaxMatchesPerPattern(10);

        var block1 = Encoding.ASCII.GetBytes("0123BLOCK-ONE-MARKER");
        var block2 = Encoding.ASCII.GetBytes("____BLOCK-TWO-MARKER");

        blockScanner
            .ScanBlock(baseOffset: 0, block1)
            .ScanBlock(baseOffset: 1000, block2);

        var result = blockScanner.Finish();

        result.IsMatch.Should().BeTrue();
        result.ScannedBytes.Should().Be(block1.Length + block2.Length);

        var match = result.Matches.Should().ContainSingle().Subject;
        match.Identifier.Should().Be("multi_block_rule");
        match.Tags.Should().Equal("streamed");
        match.Metadata.Should().ContainSingle(m => m.Identifier == "mode" && m.StringValue == "block");

        var firstPattern = match.Patterns.Should().ContainSingle(p => p.Identifier == "$first").Subject;
        firstPattern.Matches.Should().ContainSingle(m => m.Offset == 4 && m.Length == "BLOCK-ONE-MARKER".Length);

        var secondPattern = match.Patterns.Should().ContainSingle(p => p.Identifier == "$second").Subject;
        secondPattern.Matches.Should().ContainSingle(m => m.Offset == 1004 && m.Length == "BLOCK-TWO-MARKER".Length);
    }

    [Fact]
    public void BlockScanner_GlobalsAndConsoleLog_WorkDuringFinish()
    {
        using var compiler = new YaraXCompiler();
        compiler
            .DefineGlobal("block_flag", value: false)
            .AddSource(
                """
                import "console"
                rule block_global_rule {
                    condition:
                        block_flag and console.log("block-console-msg")
                }
                """);

        using var rules = compiler.Build();
        var logs = new List<string>();

        using var blockScanner = rules.CreateBlockScanner();
        blockScanner
            .SetGlobal("block_flag", value: true)
            .OnConsoleLog(logs.Add)
            .ScanBlock(0, "abc"u8);

        var result = blockScanner.Finish(
            new YaraXScanOptions
            {
                IncludeTags = false,
                IncludeMetadata = false,
                IncludePatterns = false,
            });

        result.IsMatch.Should().BeTrue();
        logs.Should().ContainSingle().Which.Should().Be("block-console-msg");
    }

    [Fact]
    public void BlockScanner_AfterDispose_ThrowsObjectDisposedException()
    {
        using var rules = YaraXRules.Compile("rule disposed_block { condition: true }");
        var blockScanner = rules.CreateBlockScanner();
        blockScanner.Dispose();

        var act = () => blockScanner.ScanBlock(0, "abc"u8);
        act.Should().Throw<ObjectDisposedException>();
    }
}
