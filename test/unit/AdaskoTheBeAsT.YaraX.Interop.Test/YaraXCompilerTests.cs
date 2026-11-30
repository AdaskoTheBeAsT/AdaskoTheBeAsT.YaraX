using System;
using System.IO;
using System.Text;
using AdaskoTheBeAsT.YaraX.Contracts;
using AwesomeAssertions;
using Xunit;

#pragma warning disable IDISP016, IDISP017, SCS0018, SEC0116 // Test files write isolated temp files and verify ObjectDisposedException behavior.

namespace AdaskoTheBeAsT.YaraX.Interop.Test;

public sealed class YaraXCompilerTests
{
    private static readonly UTF8Encoding Utf8WithoutBom = new(encoderShouldEmitUTF8Identifier: false);

    [Fact]
    public void Compile_ValidRule_ProducesCompiledRules()
    {
        using var rules = YaraXRules.Compile("rule simple_ok { condition: true }");

        rules.Count.Should().Be(1);
        var info = rules.GetInfo();
        info.RuleCount.Should().Be(1);
        info.Rules.Should().ContainSingle(r => r.Identifier == "simple_ok" && r.Namespace == "default");
    }

    [Fact]
    public void Compile_InvalidSyntax_ThrowsYaraXExceptionWithSyntaxError()
    {
        var act = static () => YaraXRules.Compile("rule broken { condition: }");

        var ex = act.Should().Throw<YaraXException>().Which;
        ex.ResultCode.Should().Be(YaraXResultCode.SyntaxError);
        ex.Message.Should().NotBeNullOrWhiteSpace();
    }

    [Fact]
    public void Compiler_AddSourceWithOriginAndNamespaces_CompilesRulesInSeparateNamespaces()
    {
        using var compiler = new YaraXCompiler(YaraXCompilerFlags.EnableConditionOptimization);
        compiler
            .AddSource("rule r1 { condition: true }", "first.yar")
            .NewNamespace("custom_ns")
            .AddSource("rule r2 { condition: true }", "second.yar");

        using var rules = compiler.Build();
        var ruleList = rules.GetRules();

        ruleList.Should().HaveCount(2);
        ruleList.Should().Contain(r => r.Identifier == "r1" && r.Namespace == "default");
        ruleList.Should().Contain(r => r.Identifier == "r2" && r.Namespace == "custom_ns");
    }

    [Fact]
    public void Compiler_InvalidSource_PopulatesErrorsJsonAndDiagnostics()
    {
        using var compiler = new YaraXCompiler();

        var act = () => compiler.AddSource("rule bad_syntax { condition: ??? }", "broken.yar");

        var ex = act.Should().Throw<YaraXException>().Which;
        ex.ResultCode.Should().Be(YaraXResultCode.SyntaxError);
        ex.Diagnostics.Should().NotBeEmpty();

        var errorsJson = compiler.GetErrorsJson();
        errorsJson.Should().Contain("broken.yar");
    }

    [Fact]
    public void Compiler_RuleWithWarning_PopulatesWarningsJson()
    {
        using var compiler = new YaraXCompiler();
        compiler.SetMaxWarnings(10);
        compiler.AddSource(
            """
            rule slow_or_redundant {
                strings:
                    $a = /a.*b/
                condition:
                    $a
            }
            """,
            "warn.yar");

        var warningsJson = compiler.GetWarningsJson();
        warningsJson.Should().StartWith("[");
        warningsJson.Should().EndWith("]");

        using var rules = compiler.Build();
        rules.Count.Should().Be(1);
    }

    [Fact]
    public void Compiler_AddIncludeDirectoryAndAddSourceFile_ResolvesIncludedRules()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), $"yara-inc-{Guid.NewGuid():N}");
        var includeDir = Path.Combine(tempDir, "includes");
        Directory.CreateDirectory(includeDir);
        try
        {
            var includedFile = Path.Combine(includeDir, "shared.yar");
            File.WriteAllText(includedFile, "rule from_include { condition: true }", Utf8WithoutBom);

            var mainFile = Path.Combine(tempDir, "main.yar");
            File.WriteAllText(
                mainFile,
                """
                include "shared.yar"
                rule from_main { condition: true }
                """,
                Utf8WithoutBom);

            using var compiler = new YaraXCompiler();
            compiler
                .AddIncludeDirectory(includeDir)
                .AddSourceFile(mainFile);

            using var rules = compiler.Build();
            rules.Count.Should().Be(2);
            rules.GetRules().Should().Contain(r => r.Identifier == "from_include");
            rules.GetRules().Should().Contain(r => r.Identifier == "from_main");
        }
        finally
        {
            if (Directory.Exists(tempDir))
            {
                Directory.Delete(tempDir, recursive: true);
            }
        }
    }

    [Fact]
    public void Compiler_DisableIncludesFlag_RejectsIncludeDirective()
    {
        using var compiler = new YaraXCompiler(YaraXCompilerFlags.DisableIncludes);

        var act = () => compiler.AddSource("""include "other.yar" """);

        act.Should().Throw<YaraXException>();
    }

    [Fact]
    public void Compiler_AddSourceDirectory_LoadsYarAndYaraFilesRecursivelyOrTopLevel()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), $"yara-dir-{Guid.NewGuid():N}");
        var nestedDir = Path.Combine(tempDir, "nested");
        Directory.CreateDirectory(nestedDir);
        try
        {
            File.WriteAllText(Path.Combine(tempDir, "a.yar"), "rule top_rule { condition: true }", Utf8WithoutBom);
            File.WriteAllText(
                Path.Combine(nestedDir, "b.yara"),
                "rule nested_rule { condition: true }",
                Utf8WithoutBom);
            File.WriteAllText(Path.Combine(tempDir, "ignore.txt"), "not a yara rule", Utf8WithoutBom);

            using (var nonRecursive = new YaraXCompiler())
            {
                nonRecursive.AddSourceDirectory(tempDir, recursive: false);
                using var rules = nonRecursive.Build();
                rules.Count.Should().Be(1);
                rules.GetRules().Should().ContainSingle(r => r.Identifier == "top_rule");
            }

            using (var recursive = new YaraXCompiler())
            {
                recursive.AddSourceDirectory(tempDir, recursive: true);
                using var rules = recursive.Build();
                rules.Count.Should().Be(2);
                rules.GetRules().Should().Contain(r => r.Identifier == "top_rule");
                rules.GetRules().Should().Contain(r => r.Identifier == "nested_rule");
            }
        }
        finally
        {
            if (Directory.Exists(tempDir))
            {
                Directory.Delete(tempDir, recursive: true);
            }
        }
    }

    [Fact]
    public void Compiler_IgnoreModule_SkipsRulesUsingIgnoredModuleAndCompilesOthers()
    {
        using var compiler = new YaraXCompiler();
        compiler
            .IgnoreModule("nonexistent_module")
            .AddSource(
                """
                import "nonexistent_module"
                rule uses_ignored {
                    condition:
                        nonexistent_module.value == 1
                }
                rule unaffected_rule {
                    condition:
                        true
                }
                """);

        // Capture warnings before Build(), as yrx_compiler_build resets compiler state.
        compiler.GetWarnings().Should().NotBeEmpty();

        using var rules = compiler.Build();
        rules.Count.Should().Be(1);
        rules.GetRules().Should().ContainSingle(r => r.Identifier == "unaffected_rule");
    }

    [Fact]
    public void Compiler_BanModule_ProducesCompileErrorForBannedModule()
    {
        using var compiler = new YaraXCompiler();
        compiler.BanModule("pe", "PE module disabled", "Do not import pe in this ruleset.");

        var act = () => compiler.AddSource(
            """
            import "pe"
            rule uses_pe {
                condition:
                    pe.is_pe
            }
            """);

        var ex = act.Should().Throw<YaraXException>().Which;
        ex.Message.Should().Contain("PE module disabled");
    }

    [Fact]
    public void Compiler_DefineGlobals_AllTypesCompileAndEvaluate()
    {
        using var compiler = new YaraXCompiler();
        compiler
            .DefineGlobal("g_str", "hello")
            .DefineGlobal("g_bool", value: true)
            .DefineGlobal("g_int", 42L)
            .DefineGlobal("g_float", 3.5d)
            .DefineGlobalJson("g_obj", """{"nested": 7, "flag": true}""")
            .AddSource(
                """
                rule globals_check {
                    condition:
                        g_str == "hello"
                        and g_bool
                        and g_int == 42
                        and g_float > 3.0
                        and g_obj.nested == 7
                        and g_obj.flag
                }
                """);

        using var rules = compiler.Build();
        using var scanner = rules.CreateScanner();
        var result = scanner.Scan("payload"u8);

        result.IsMatch.Should().BeTrue();
        result.Matches.Should().ContainSingle(m => m.Identifier == "globals_check");
    }

    [Fact]
    public void Compiler_AfterDispose_ThrowsObjectDisposedException()
    {
        var compiler = new YaraXCompiler();
        compiler.Dispose();

        var act = () => compiler.AddSource("rule after_dispose { condition: true }");

        act.Should().Throw<ObjectDisposedException>();
    }
}
