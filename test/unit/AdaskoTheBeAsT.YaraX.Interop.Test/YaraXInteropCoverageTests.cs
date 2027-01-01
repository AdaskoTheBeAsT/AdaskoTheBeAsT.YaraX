using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Diagnostics.Metrics;
using System.IO;
using System.IO.Compression;
using System.Net;
using System.Net.Http;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using AdaskoTheBeAsT.Interop.Execution;
using AdaskoTheBeAsT.YaraX.Contracts;
using AdaskoTheBeAsT.YaraX.Interop.Native;
using AwesomeAssertions;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Xunit;

#pragma warning disable IDISP014, SCS0018, SEC0112, SEC0116 // Unit tests manage isolated HttpClient instances and temp directories.

namespace AdaskoTheBeAsT.YaraX.Interop.Test;

public sealed class YaraXInteropCoverageTests
{
    [Fact]
    public void ExceptionsAndOptions_CoverAllConstructorsAndProperties()
    {
        var inner = new InvalidOperationException("inner");

        var y1 = new YaraXException();
        y1.ResultCode.Should().Be(YaraXResultCode.ScanError);
        var y2 = new YaraXException("msg");
        y2.Message.Should().Be("msg");
        var y3 = new YaraXException("msg", inner);
        y3.InnerException.Should().BeSameAs(inner);

        var p1 = new YaraXPayloadTooLargeException();
        p1.MaximumBytes.Should().Be(0);
        var p2 = new YaraXPayloadTooLargeException("too big");
        p2.Message.Should().Be("too big");
        var p3 = new YaraXPayloadTooLargeException("too big", inner);
        p3.InnerException.Should().BeSameAs(inner);

        var b1 = new YaraXStagingBusyException();
        b1.Message.Should().Contain("exhausted");
        var b2 = new YaraXStagingBusyException("busy");
        b2.Message.Should().Be("busy");
        var b3 = new YaraXStagingBusyException("busy", inner);
        b3.InnerException.Should().BeSameAs(inner);

        var opts = new YaraForgeOptions();
        opts.IsSyncEnabled.Should().BeFalse();
        opts.AutoUpdate = true;
        opts.IsSyncEnabled.Should().BeTrue();
        opts.AutoUpdate = false;
        opts.AllowOnDemandSync = true;
        opts.IsSyncEnabled.Should().BeTrue();
    }

    [Fact]
    public void YaraXTelemetry_CoversAllActivityFailureReloadSyncAndDisposedGaugePaths()
    {
        using var activityListener = new ActivityListener();
        using var meterListener = new MeterListener();
        activityListener.ShouldListenTo =
            source => string.Equals(source.Name, YaraXTelemetry.ActivitySourceName, StringComparison.Ordinal);
        activityListener.Sample = (ref _) => ActivitySamplingResult.AllDataAndRecorded;
        ActivitySource.AddActivityListener(activityListener);

        meterListener.InstrumentPublished = (
            instrument,
            listener) =>
        {
            if (string.Equals(instrument.Meter.Name, YaraXTelemetry.MeterName, StringComparison.Ordinal))
            {
                listener.EnableMeasurementEvents(instrument);
            }
        };
        meterListener.Start();

        using var scanActivity = YaraXTelemetry.StartScanActivity("scan", rulesVersion: 7, expectedBytes: 128);
        scanActivity.Should().NotBeNull();
        YaraXTelemetry.RecordScanFailure(
            scanActivity,
            new YaraXException(YaraXResultCode.ScanTimeout, "timed out"),
            durationMilliseconds: 12.5,
            scannedBytes: 128);
        YaraXTelemetry.RecordScanFailure(
            scanActivity,
            new TimeoutException("timeout"),
            durationMilliseconds: 5.0,
            scannedBytes: null);

        using var reloadActivity = YaraXTelemetry.StartScanActivity("reload", rulesVersion: 7);
        YaraXTelemetry.RecordRulesReload(reloadActivity, succeeded: true, version: 8, ruleCount: 42);
        YaraXTelemetry.RecordRulesReload(reloadActivity, succeeded: false);

        using var forgeActivity = YaraXTelemetry.StartScanActivity("forge", rulesVersion: 8);
        YaraXTelemetry.RecordForgeSync(forgeActivity, "updated", releaseTag: "20261129", ruleCount: 100);
        YaraXTelemetry.RecordForgeSync(forgeActivity, "error");

        // Register real provider & worker pool, observe gauges while alive, then dispose both and observe again
        // to cover both healthy gauge paths and ObjectDisposedException catch blocks.
        var services = new ServiceCollection();
        services.AddYaraXInterop(c =>
        {
            c.WorkerCount = 1;
            c.RuleSources.Add("rule tel_r { condition: true }");
        });
        using var sp = services.BuildServiceProvider();
        var liveProvider = sp.GetRequiredService<IYaraXRulesProvider>();
        var livePool = sp.GetRequiredService<IExecutionWorkerPool<YaraXScannerSession>>();
        using var reg = YaraXTelemetry.RegisterMetricsSource(liveProvider, livePool);
        meterListener.RecordObservableInstruments();

        liveProvider.Dispose();
        livePool.Dispose();
        meterListener.RecordObservableInstruments();

        // Register stubs that throw ObjectDisposedException to hit all 4 gauge catch blocks.
        using var disposedProvider = new DisposedRulesProviderStub();
        using var disposedPool = new DisposedWorkerPoolStub();
        using var disposedReg = YaraXTelemetry.RegisterMetricsSource(disposedProvider, disposedPool);
        meterListener.RecordObservableInstruments();
    }

    [Fact]
    public void YaraXScanner_CoversFastScanModuleDataOutputProfilingValidationAndDoubleDispose()
    {
        using var compiler = new YaraXCompiler();
        compiler.DefineGlobal("f_val", 1.0);
        compiler.AddSource(
            """
            import "console"
            import "pe"
            import "cuckoo"

            rule cov_scan_rule
            {
                strings:
                    $a = "SCAN-COV"
                condition:
                    console.log("cov-log") and $a and f_val > 0.0
            }
            """);
        using var rules = compiler.Build();
        var scanner = rules.CreateScanner();
        try
        {
            scanner.SetFastScan(enabled: true);
            scanner.SetFastScan(enabled: false);

            scanner.Invoking(s => s.SetGlobal("f_val", double.NaN))
                .Should()
                .Throw<ArgumentOutOfRangeException>();
            scanner.Invoking(s => s.SetGlobal("f_val", double.PositiveInfinity))
                .Should()
                .Throw<ArgumentOutOfRangeException>();

            var badTimeout = () => YaraXScanner.ValidateScanOptions(
                new YaraXScanOptions
                {
                    TimeoutSeconds = 0,
                });
            badTimeout.Should().Throw<ArgumentOutOfRangeException>();
            var badMax = () => YaraXScanner.ValidateScanOptions(
                new YaraXScanOptions
                {
                    MaxMatchesPerPattern = 0,
                });
            badMax.Should().Throw<ArgumentOutOfRangeException>();

            // OnConsoleLog throwing callback + replacement covers console catch and previous pin disposal
            scanner.OnConsoleLog(_ => throw new InvalidOperationException("swallowed-console"));
            _ = scanner.Scan("hello SCAN-COV world"u8);
            var logged = new List<string>();
            scanner.OnConsoleLog(msg => logged.Add(msg));

            // SetModuleOutput error (PE requires fields) and success (cuckoo allows empty protobuf)
            scanner.Invoking(s => s.SetModuleOutput("pe", ReadOnlySpan<byte>.Empty))
                .Should()
                .Throw<YaraXException>();
            scanner.SetModuleOutput("cuckoo", ReadOnlySpan<byte>.Empty);

            // SetModuleData with JSON for cuckoo (covers PinnedModuleData + ReleasePendingModuleData)
            scanner.SetModuleData("cuckoo", "{}"u8);
            var scanResult = scanner.Scan("hello SCAN-COV world"u8);
            scanResult.IsMatch.Should().BeTrue();
            logged.Should().Contain("cov-log");

            // SetModuleData with empty span also exercises zero-length PinnedModuleData path
            scanner.SetModuleData("cuckoo", ReadOnlySpan<byte>.Empty);

            // Profiling APIs (either succeed if built with profiling or throw NotSupportedException via ThrowIfFailed)
            try
            {
                _ = scanner.GetSlowestRules(5);
            }
            catch (NotSupportedException ex)
            {
                ex.Message.Should().NotBeNullOrEmpty();
            }

            _ = scanner.TryGetSlowestRules(5, out _);

            try
            {
                scanner.ClearProfilingData();
            }
            catch (NotSupportedException ex)
            {
                ex.Message.Should().NotBeNullOrEmpty();
            }

            _ = scanner.TryClearProfilingData();

            // Double dispose is idempotent
#pragma warning disable IDISP016, IDISP017 // Deliberately verifying idempotent double-Dispose.
            scanner.Dispose();
        }
        finally
        {
            scanner.Dispose();
        }
#pragma warning restore IDISP016, IDISP017
    }

    [Fact]
    public void YaraXBlockScanner_CoversAllGlobalOverloadsValidationAndDoubleDispose()
    {
        using var compiler = new YaraXCompiler();
        compiler.DefineGlobal("g_str", "init");
        compiler.DefineGlobal("g_bool", value: false);
        compiler.DefineGlobal("g_int", 0L);
        compiler.DefineGlobal("g_float", 0.5);
        compiler.DefineGlobalJson("g_json", "{\"k\":1}");
        compiler.AddSource(
            """
            rule block_globals_rule
            {
                strings:
                    $m = "BLK"
                condition:
                    $m and g_str == "ok" and g_bool and g_int == 42 and g_float > 1.0 and g_json.k == 2
            }
            """);
        using var rules = compiler.Build();
        var blockScanner = rules.CreateBlockScanner();
        try
        {
            blockScanner.SetTimeout(TimeSpan.FromSeconds(5));
            blockScanner.SetFastScan(enabled: true);
            blockScanner.SetFastScan(enabled: false);
            blockScanner.SetMaxMatchesPerPattern(10);
            blockScanner.OnConsoleLog(_ => throw new InvalidOperationException("swallowed"));
            blockScanner.SetGlobal("g_str", "ok");
            blockScanner.SetGlobal("g_bool", value: true);
            blockScanner.SetGlobal("g_int", 42L);
            blockScanner.SetGlobal("g_float", 2.5);
            blockScanner.SetGlobalJson("g_json", "{\"k\":2}");

            blockScanner.Invoking(s => s.SetGlobal("g_float", double.NaN))
                .Should()
                .Throw<ArgumentOutOfRangeException>();

            blockScanner.ScanBlock(baseOffset: 0, "xxBLKyy"u8);
            var result = blockScanner.Finish();
            result.IsMatch.Should().BeTrue();

#pragma warning disable IDISP016, IDISP017 // Deliberately verifying idempotent double-Dispose.
            blockScanner.Dispose();
        }
        finally
        {
            blockScanner.Dispose();
        }
#pragma warning restore IDISP016, IDISP017
    }

    [Fact]
    public void YaraXCompilerAndRules_CoverBomMissingDirFeatureGlobalsDiagnosticsAndEmptyDeserialize()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), $"yarax-comp-cov-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            var bomFile = Path.Combine(tempDir, "bom.yar");
            File.WriteAllText(
                bomFile,
                "\uFEFFrule bom_rule { condition: true }",
                new UTF8Encoding(encoderShouldEmitUTF8Identifier: true));

            var compiler = new YaraXCompiler();
            try
            {
                compiler.EnableFeature("experimental_feature");
                compiler.AddSourceFile(bomFile);
                compiler.GetErrors().Should().BeEmpty();

                var missingDir = Path.Combine(tempDir, "does-not-exist");
                compiler.Invoking(c => c.AddSourceDirectory(missingDir))
                    .Should()
                    .Throw<DirectoryNotFoundException>();

                compiler.Invoking(c => c.DefineGlobal("x", double.NaN))
                    .Should()
                    .Throw<ArgumentOutOfRangeException>();

                YaraXCompiler.ParseDiagnostics(string.Empty).Should().BeEmpty();

#pragma warning disable IDISP016, IDISP017 // Deliberately verifying idempotent double-Dispose.
                compiler.Dispose();
            }
            finally
            {
                compiler.Dispose();
            }
#pragma warning restore IDISP016, IDISP017

            var emptyDeserAct = () => YaraXRules.Deserialize(ReadOnlySpan<byte>.Empty);
            emptyDeserAct.Should().Throw<ArgumentException>();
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
    public void YaraXNativeApiAndLibrary_CoverGuardHelpersAndErrorBranches()
    {
        var nullCharAct = () => YaraXNativeApi.ValidateNoEmbeddedNull("abc\0def", "value");
        nullCharAct.Should().Throw<ArgumentException>();

        YaraXNativeApi.ReadUtf8Slice(nint.Zero, 0).Should().BeEmpty();
        var hugeUtf8 = () => YaraXNativeApi.ReadUtf8Slice(1, (nuint)int.MaxValue + 1);
        hugeUtf8.Should().Throw<InvalidOperationException>();

        YaraXNativeApi.ReadBytes(nint.Zero, 0).Should().BeEmpty();
        var hugeBytes = () => YaraXNativeApi.ReadBytes(1, (nuint)int.MaxValue + 1);
        hugeBytes.Should().Throw<InvalidOperationException>();

        var api = YaraXNativeLibrary.GetApi();
        var timeoutAct = () => api.ThrowIfFailed(YaraXResultCode.ScanTimeout, "op");
        timeoutAct.Should().Throw<TimeoutException>();

        var notSupAct = () => api.ThrowIfFailed(YaraXResultCode.NotSupported, "op");
        notSupAct.Should().Throw<NotSupportedException>();

        api.CopyBufferAndDestroy(nint.Zero).Should().BeEmpty();
        api.CopyBufferUtf8StringAndDestroy(nint.Zero).Should().BeEmpty();

        // Bare filename resolution (no path separator)
        YaraXNativeLibrary.ResolveLibraryPath(
                "yara_x_capi.dll",
                AppContext.BaseDirectory,
                "yara_x_capi.dll",
                "win-x64",
                "win-x64")
            .Should()
            .Be("yara_x_capi.dll");

        // Missing absolute path -> DllNotFoundException
        var missingPath = Path.Combine(Path.GetTempPath(), $"missing-{Guid.NewGuid():N}.dll");
        var missingAct = () => YaraXNativeLibrary.EnsureLoaded(missingPath);
        missingAct.Should().Throw<DllNotFoundException>();

        // Corrupt native file -> catch block disposes library and rethrows
        var corruptFile = Path.Combine(Path.GetTempPath(), $"corrupt-{Guid.NewGuid():N}.dll");
        try
        {
            File.WriteAllText(corruptFile, "not a valid native binary");
            var corruptAct = () => YaraXNativeLibrary.EnsureLoaded(corruptFile);
            corruptAct.Should().Throw<Exception>();
        }
        finally
        {
            if (File.Exists(corruptFile))
            {
                File.Delete(corruptFile);
            }
        }

        // DetectMuslLinux across architectures
        foreach (var arch in new[]
                 {
                     Architecture.X64,
                     Architecture.Arm64,
                     Architecture.X86,
                     Architecture.Arm,
                     Architecture.Wasm,
                 })
        {
            _ = YaraXNativeLibrary.DetectMuslLinux(arch);
        }
    }

    [Fact]
    public async Task YaraXRulesProviderSnapshotMonitorAndSession_CoverEdgeAndLifecyclePathsAsync()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), $"yarax-prov-cov-{Guid.NewGuid():N}");
        var includeDir = Path.Combine(tempDir, "inc");
        Directory.CreateDirectory(includeDir);
        try
        {
            // Relative path fallback in ResolveConfiguredPath
            var rel = YaraXRulesProvider.ResolveConfiguredPath("nonexistent-rel-path-xyz.yar", isDirectory: false);
            Path.IsPathRooted(rel).Should().BeTrue();

            // TryReadManifestFromDirectory: missing dir and corrupt JSON
            YaraXRulesProvider.TryReadManifestFromDirectory(string.Empty).Should().BeNull();
            YaraXRulesProvider.TryReadManifestFromDirectory(Path.Combine(tempDir, "missing")).Should().BeNull();

            var badManifestDir = Path.Combine(tempDir, "bad-manifest");
            Directory.CreateDirectory(badManifestDir);
            await File.WriteAllTextAsync(
                Path.Combine(badManifestDir, YaraForgeOptions.ManifestFileName),
                "{ invalid json",
                TestContext.Current.CancellationToken);
            YaraXRulesProvider.TryReadManifestFromDirectory(badManifestDir).Should().BeNull();

            // TryResolveManifestCompiledPath edge cases
            YaraXRulesProvider.TryResolveManifestCompiledPath(
                    tempDir,
                    new YaraForgeManifest
                    {
                        CompiledFileName = string.Empty,
                    })
                .Should()
                .BeNull();
            YaraXRulesProvider.TryResolveManifestCompiledPath(
                    tempDir,
                    new YaraForgeManifest
                    {
                        CompiledFileName = "../evil.yrxc",
                    })
                .Should()
                .BeNull();
            YaraXRulesProvider.TryResolveManifestCompiledPath(
                    tempDir,
                    new YaraForgeManifest
                    {
                        CompiledFileName = "missing.yrxc",
                    })
                .Should()
                .BeNull();

            // CompiledRulesFilePath missing -> FileNotFoundException
            var missingCompiledConfig = new YaraXConfiguration
            {
                CompiledRulesFilePath = Path.Combine(tempDir, "missing.yrxc"),
            };
            using var missingCompiledProvider =
                new YaraXRulesProvider(Options.Create(missingCompiledConfig));
            missingCompiledProvider.Invoking(p => p.AcquireRules())
                .Should()
                .Throw<FileNotFoundException>();

            // Empty rules with AllowEmptyRules = false -> InvalidOperationException
            var emptyConfig = new YaraXConfiguration
            {
                AllowEmptyRules = false,
            };
            using var emptyProvider = new YaraXRulesProvider(Options.Create(emptyConfig));
            emptyProvider.HasCachedYaraForgeRulesForConfiguredPackage().Should().BeFalse();
            emptyProvider.Invoking(p => p.AcquireRules())
                .Should()
                .Throw<InvalidOperationException>();

            // CompileFromSources with IgnoredModules + IncludeDirectories + inline rule
            await File.WriteAllTextAsync(
                Path.Combine(includeDir, "inc.yar"),
                "rule inc_rule { condition: true }",
                TestContext.Current.CancellationToken);
            var compileConfig = new YaraXConfiguration
            {
                IgnoredModules =
                {
                    "cuckoo",
                },
                IncludeDirectories =
                {
                    includeDir,
                },
                RuleSources =
                {
                    """include "inc.yar" """,
                },
            };
            var compiledPath = Path.Combine(tempDir, "yara-forge-core.yrxc");
            YaraForgeManifest manifest;
            var compiledProvider = new YaraXRulesProvider(Options.Create(compileConfig));
            try
            {
                using (var compiledLease = compiledProvider.AcquireRules())
                {
                    compiledLease.Version.Should().Be(1);

                    // Serialize rules to disk with matching manifest, then load via CompiledRulesFilePath and via Manifest in directory
                    compiledLease.Rules.SerializeToFile(compiledPath);
                    manifest = new YaraForgeManifest
                    {
                        Package = YaraForgePackage.Core,
                        ReleaseTag = "20261129",
                        CompiledFileName = "yara-forge-core.yrxc",
                        CompiledFileSha256 = "abc",
                        RuleCount = compiledLease.Rules.Count,
                    };
                }

                // SwapRules after Dispose throws ObjectDisposedException and disposes passed rules; double Dispose is idempotent
#pragma warning disable IDISP016, IDISP017 // Deliberately verifying idempotent double-Dispose and post-dispose SwapRules behavior.
                compiledProvider.Dispose();
                using var swapRules = YaraXRules.Compile("rule swap_after_dispose { condition: true }");
                (compiledProvider, swapRules)
                    .Invoking(x => x.compiledProvider.SwapRules(x.swapRules, "after-dispose"))
                    .Should()
                    .Throw<ObjectDisposedException>();
            }
            finally
            {
                compiledProvider.Dispose();
            }
#pragma warning restore IDISP016, IDISP017

            await File.WriteAllTextAsync(
                Path.Combine(tempDir, YaraForgeOptions.ManifestFileName),
                JsonSerializer.Serialize(manifest),
                TestContext.Current.CancellationToken);

            // Load via CompiledRulesFilePath
            var fileConfig = new YaraXConfiguration
            {
                CompiledRulesFilePath = compiledPath,
            };
            using var fileProvider = new YaraXRulesProvider(Options.Create(fileConfig));
            fileProvider.GetRulesStatus().ForgeManifest.Should().NotBeNull();

            // Load via Manifest in RulesDirectory + HasCachedYaraForgeRulesForConfiguredPackage
            var manifestDirConfig = new YaraXConfiguration
            {
                RulesDirectory = tempDir,
            };
            using var manifestDirProvider =
                new YaraXRulesProvider(Options.Create(manifestDirConfig));
            manifestDirProvider.HasCachedYaraForgeRulesForConfiguredPackage().Should().BeTrue();
            manifestDirProvider.GetRulesStatus().ForgeManifest.Should().NotBeNull();

            // Manifest with missing compiled file falls back to CompileFromSources
            var fallbackDir = Path.Combine(tempDir, "fallback");
            Directory.CreateDirectory(fallbackDir);
            await File.WriteAllTextAsync(
                Path.Combine(fallbackDir, YaraForgeOptions.ManifestFileName),
                JsonSerializer.Serialize(
                    manifest with
                    {
                        CompiledFileName = "does-not-exist.yrxc",
                    }),
                TestContext.Current.CancellationToken);
            await File.WriteAllTextAsync(
                Path.Combine(fallbackDir, "local.yar"),
                "rule local_fb { condition: true }",
                TestContext.Current.CancellationToken);
            using var fbProvider = new YaraXRulesProvider(
                Options.Create(
                    new YaraXConfiguration
                    {
                        RulesDirectory = fallbackDir,
                    }));
            fbProvider.GetRulesStatus().RuleCount.Should().Be(1);

            // Disposing a YaraXRulesSnapshot disposes the underlying rules; accessing a disposed lease throws
            using var snapRules = YaraXRules.Compile("rule snap_rule { condition: true }");
            using (var snap = new YaraXRulesSnapshot(snapRules, "snap", forgeManifest: null))
            {
                var status = snap.GetOrCreateStatus(1, DateTimeOffset.UtcNow);
                status.Version.Should().Be(1);
                snap.GetOrCreateStatus(1, DateTimeOffset.UtcNow).Should().BeSameAs(status);
                var info = snap.GetOrBuildInfo(1, status.LoadedAtUtc);
                info.Version.Should().Be(1);
                snap.GetOrBuildInfo(1, status.LoadedAtUtc).Should().BeSameAs(info);
            }

            // YaraXScannerSession: FastScan=true, LoadedRulesVersion, payload too large, double Dispose
            var sessionConfig = new YaraXConfiguration
            {
                MaxFileBytes = 4,
                FastScan = true,
                RuleSources =
                {
                    "rule sess_r { condition: true }",
                },
            };
            using var sessionProvider =
                new YaraXRulesProvider(Options.Create(sessionConfig));
            var session = new YaraXScannerSession(sessionProvider, sessionConfig);
            try
            {
                session.LoadedRulesVersion.Should().Be(1);
                session.Invoking(s => s.ScanBytes(
                        "12345"u8,
                        cancellationToken: TestContext.Current.CancellationToken))
                    .Should()
                    .Throw<YaraXPayloadTooLargeException>();
#pragma warning disable IDISP016, IDISP017 // Deliberately verifying idempotent double-Dispose.
                session.Dispose();
            }
            finally
            {
                session.Dispose();
            }
#pragma warning restore IDISP016, IDISP017

            // YaraXRulesMonitorHostedService helpers
            YaraXRulesMonitorHostedService.TryComputeFingerprint(fileConfig).Should().NotBeNullOrWhiteSpace();
            YaraXRulesMonitorHostedService.TryComputeFingerprint(new YaraXConfiguration()).Should().BeEmpty();
            YaraXRulesMonitorHostedService.TryComputeFingerprint(
                    new YaraXConfiguration
                    {
                        RulesDirectory = Path.Combine(tempDir, "nope"),
                    })
                .Should()
                .Be("MISSING");
            YaraXRulesMonitorHostedService.IsWatchedRuleFile(".hidden.yar").Should().BeFalse();
            YaraXRulesMonitorHostedService.IsWatchedRuleFile("temp.tmp").Should().BeFalse();
            YaraXRulesMonitorHostedService.IsWatchedRuleFile("ok.yar").Should().BeTrue();

            // Locked files trigger IOException -> TryComputeFingerprint returns null across all 3 call sites
            await using (new FileStream(compiledPath, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
            {
                YaraXRulesMonitorHostedService.TryComputeFingerprint(fileConfig).Should().BeNull();
            }

            var manifestFilePath = Path.Combine(tempDir, YaraForgeOptions.ManifestFileName);
            await using (new FileStream(manifestFilePath, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
            {
                YaraXRulesMonitorHostedService.TryComputeFingerprint(fileConfig).Should().BeNull();
                YaraXRulesMonitorHostedService.TryComputeFingerprint(manifestDirConfig).Should().BeNull();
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
    public async Task YaraXSpoolGateHostedServiceAndScannerService_CoverCleanupAndBufferEdgePathsAsync()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), $"yarax-spool-cov-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            var config = new YaraXConfiguration
            {
                TempDirectory = tempDir,
                MaxFileBytes = 10,
                RuleSources =
                {
                    "rule sp_rule { condition: true }",
                },
            };
            var opts = Options.Create(config);
            var gate = new YaraXSpoolAdmissionGate(opts);

            // UnregisterActiveFile null/whitespace no-op and IsValidSpoolFileName mismatch
            gate.UnregisterActiveFile(fullPath: null);
            gate.UnregisterActiveFile("   ");
            YaraXSpoolAdmissionGate.IsValidSpoolFileName("other.txt").Should().BeFalse();

            // Invalid spool file name is skipped
            var invalidSpool = Path.Combine(tempDir, "scan-not-a-guid.tmp");
            await File.WriteAllTextAsync(invalidSpool, "x", TestContext.Current.CancellationToken);

            // Valid spool file younger than minimumAge is skipped
            var freshSpool = Path.Combine(tempDir, $"scan-{Guid.NewGuid():N}.tmp");
            await File.WriteAllTextAsync(freshSpool, "x", TestContext.Current.CancellationToken);
            gate.CleanupAbandonedSpoolFiles(tempDir, minimumAge: TimeSpan.FromHours(1)).Should().Be(0);
            File.Exists(freshSpool).Should().BeTrue();

            if (OperatingSystem.IsWindows())
            {
                // Read-only spool file triggers UnauthorizedAccessException catch in DeleteSpoolFileQuietly
                var readOnlySpool = Path.Combine(tempDir, $"scan-{Guid.NewGuid():N}.tmp");
                await File.WriteAllTextAsync(readOnlySpool, "ro", TestContext.Current.CancellationToken);
                File.SetAttributes(readOnlySpool, FileAttributes.ReadOnly);
                try
                {
                    YaraXScannerService.DeleteSpoolFileQuietly(readOnlySpool, gate);
                    File.Exists(readOnlySpool).Should().BeTrue();
                }
                finally
                {
                    if (File.Exists(readOnlySpool))
                    {
                        File.SetAttributes(readOnlySpool, FileAttributes.Normal);
                        File.Delete(readOnlySpool);
                    }
                }

                // Locked spool file hits IOException catch cleanly on Windows
                var lockedSpool = Path.Combine(tempDir, $"scan-{Guid.NewGuid():N}.tmp");
                await using (new FileStream(
                                 lockedSpool,
                                 FileMode.CreateNew,
                                 FileAccess.ReadWrite,
                                 FileShare.None))
                {
                    gate.CleanupAbandonedSpoolFiles(tempDir, minimumAge: TimeSpan.Zero).Should().Be(1);
                    File.Exists(freshSpool).Should().BeFalse();
                    File.Exists(lockedSpool).Should().BeTrue();
                    YaraXScannerService.DeleteSpoolFileQuietly(lockedSpool, gate);
                }
            }
            else
            {
                // POSIX unlink succeeds on open or read-only files; deleting from a non-writable parent
                // directory triggers UnauthorizedAccessException when running as a non-root user.
                gate.CleanupAbandonedSpoolFiles(tempDir, minimumAge: TimeSpan.Zero).Should().Be(1);
                File.Exists(freshSpool).Should().BeFalse();

                var readOnlyDir = Path.Combine(tempDir, "readonly-spool");
                Directory.CreateDirectory(readOnlyDir);
                var protectedSpool = Path.Combine(readOnlyDir, $"scan-{Guid.NewGuid():N}.tmp");
                await File.WriteAllTextAsync(protectedSpool, "ro", TestContext.Current.CancellationToken);
                File.SetUnixFileMode(readOnlyDir, UnixFileMode.UserRead | UnixFileMode.UserExecute);
                try
                {
                    var removed = gate.CleanupAbandonedSpoolFiles(readOnlyDir, minimumAge: TimeSpan.Zero);
                    YaraXScannerService.DeleteSpoolFileQuietly(protectedSpool, gate);
                    if (!Environment.IsPrivilegedProcess)
                    {
                        removed.Should().Be(0);
                        File.Exists(protectedSpool).Should().BeTrue();
                    }
                }
                finally
                {
                    File.SetUnixFileMode(
                        readOnlyDir,
                        UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
                }
            }

            // Re-create abandoned spool file and start YaraXSpoolAndMetricsHostedService (logs removed > 0 + double Dispose)
            var startupSpool = Path.Combine(tempDir, $"scan-{Guid.NewGuid():N}.tmp");
            await File.WriteAllTextAsync(startupSpool, "abandoned", TestContext.Current.CancellationToken);
            using var provider = new YaraXRulesProvider(opts);
            var hosted = new YaraXSpoolAndMetricsHostedService(
                gate,
                provider,
                opts,
                NullLogger<YaraXSpoolAndMetricsHostedService>.Instance);
            try
            {
                await hosted.StartAsync(TestContext.Current.CancellationToken);
                await hosted.StopAsync(TestContext.Current.CancellationToken);
#pragma warning disable IDISP016, IDISP017 // Deliberately verifying idempotent double-Dispose.
                hosted.Dispose();
            }
            finally
            {
                hosted.Dispose();
            }
#pragma warning restore IDISP016, IDISP017

            // YaraXScannerService: 3-arg ctor, expectedLength > MaxFileBytes, ExtractMemoryBuffer empty & non-public buffer
            var svcCollection = new ServiceCollection();
            svcCollection.AddYaraXInterop(c =>
            {
                c.WorkerCount = 1;
                c.TempDirectory = tempDir;
                c.MaxFileBytes = 10;
                c.RuleSources.Add("rule sp_rule { condition: true }");
            });
            await using var svcSp = svcCollection.BuildServiceProvider();
            var dispatcher = svcSp.GetRequiredService<IExecutionDispatcher<YaraXScannerSession>>();
            await dispatcher.InitializeAsync(TestContext.Current.CancellationToken);
            var service = new YaraXScannerService(dispatcher, provider, opts);

            await using var smallStream = new MemoryStream("abc"u8.ToArray());
            await smallStream.Awaiting(s => service.ScanStreamAsync(
                    s,
                    expectedLength: 999,
                    cancellationToken: TestContext.Current.CancellationToken))
                .Should()
                .ThrowAsync<YaraXPayloadTooLargeException>();

            await using var emptyStream = new MemoryStream([]);
            var emptyResult = await service.ScanStreamAsync(
                emptyStream,
                expectedLength: null,
                cancellationToken: TestContext.Current.CancellationToken);
            emptyResult.ScannedBytes.Should().Be(0);

            await using var emptyMs = new MemoryStream();
            YaraXScannerService.ExtractMemoryBuffer(emptyMs).IsEmpty.Should().BeTrue();
            await using var nonPublicMs = new MemoryStream(
                "hello"u8.ToArray(),
                0,
                5,
                writable: false,
                publiclyVisible: false);
            YaraXScannerService.ExtractMemoryBuffer(nonPublicMs).Length.Should().Be(5);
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
    public async Task YaraForgeRuleSyncServiceAndHandler_CoverRemainingBranchesAsync()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), $"yarax-forge-cov-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            YaraForgeRuleSyncService.NormalizeSha256Digest(digest: null).Should().BeNull();
            YaraForgeRuleSyncService.NormalizeSha256Digest("   ").Should().BeNull();

            // EnforceOutboundUrlValidation = false builds plain SocketsHttpHandler
            var noValidationConfig = new YaraXConfiguration();
            noValidationConfig.YaraForge.EnforceOutboundUrlValidation = false;
            var svcNoVal = new YaraForgeRuleSyncService(noValidationConfig);
            try
            {
#pragma warning disable IDISP016, IDISP017 // Deliberately verifying idempotent double-Dispose.
                svcNoVal.Dispose();
            }
            finally
            {
                svcNoVal.Dispose();
            }
#pragma warning restore IDISP016, IDISP017

            // EnforceOutboundUrlValidation = true default ctor builds YaraForgeOutboundValidationHandler cleanly
            using (var svcDefaultVal = new YaraForgeRuleSyncService(new YaraXConfiguration()))
            {
                svcDefaultVal.Should().NotBeNull();
            }

            // 4-arg HttpClient ctor with logger: null, missing target directory -> InvalidOperationException
            using var sharedHttp = new HttpClient();
            using var noDirSvc = new YaraForgeRuleSyncService(
                new YaraXConfiguration(),
                sharedHttp,
                rulesProvider: null,
                logger: null);
            await noDirSvc.Awaiting(s => s.SyncAsync(cancellationToken: TestContext.Current.CancellationToken))
                .Should()
                .ThrowAsync<InvalidOperationException>()
                .WithMessage("*No target directory*");

            // Release missing expected asset -> InvalidOperationException
            var cfg = new YaraXConfiguration
            {
                RulesDirectory = tempDir,
                IgnoredModules =
                {
                    "cuckoo",
                },
            };
            cfg.YaraForge.ApiBaseUrl = "https://mock.github.local";
            cfg.YaraForge.GitHubToken = "test-gh-token";
            cfg.YaraForge.TargetDirectory = tempDir;

            using var missingAssetHandler = new StubForgeHandler(
                releaseJson: """{"tag_name":"20261129","assets":[]}""",
                assetZip: []);
            using var missingAssetHttp = new HttpClient(missingAssetHandler);
            using var missingAssetSvc = new YaraForgeRuleSyncService(cfg, missingAssetHttp);
            await missingAssetSvc.Awaiting(s => s.SyncAsync(cancellationToken: TestContext.Current.CancellationToken))
                .Should()
                .ThrowAsync<InvalidOperationException>()
                .WithMessage("*does not contain asset*");

            // Zip with no .yar file -> InvalidDataException
            byte[] emptyZip;
            await using (var ms = new MemoryStream())
            {
                await using (var za = new ZipArchive(ms, ZipArchiveMode.Create, leaveOpen: true))
                {
                    var e = za.CreateEntry("README.txt");
                    await using var entryStream = await e.OpenAsync(TestContext.Current.CancellationToken);
                    await using var sw = new StreamWriter(entryStream);
                    await sw.WriteAsync("no rules here".AsMemory(), TestContext.Current.CancellationToken);
                }

                emptyZip = ms.ToArray();
            }

            var emptyZipSha = Convert.ToHexStringLower(SHA256.HashData(emptyZip));
            var assetName = YaraForgeRuleSyncService.GetAssetFileName(YaraForgePackage.Core);
            var emptyZipReleaseJson = JsonSerializer.Serialize(
                new
                {
                    tag_name = "20261129",
                    assets = new[]
                    {
                        new
                        {
                            name = assetName,
                            browser_download_url = $"https://mock.github.local/download/{assetName}",
                            digest = $"sha256:{emptyZipSha}",
                            size = emptyZip.LongLength,
                        },
                    },
                });
            using var emptyZipHandler = new StubForgeHandler(emptyZipReleaseJson, emptyZip);
            using var emptyZipHttp = new HttpClient(emptyZipHandler);
            using var emptyZipSvc = new YaraForgeRuleSyncService(cfg, emptyZipHttp);
            await emptyZipSvc.Awaiting(s => s.SyncAsync(cancellationToken: TestContext.Current.CancellationToken))
                .Should()
                .ThrowAsync<InvalidDataException>()
                .WithMessage("*does not contain a .yar*");

            // Valid zip sync with GitHubToken + IgnoredModules + ReloadProvider=false, then up-to-date sync with ReloadProvider=false & ReloadProvider=true (out-of-sync provider)
            byte[] validZip;
            await using (var ms = new MemoryStream())
            {
                await using (var za = new ZipArchive(ms, ZipArchiveMode.Create, leaveOpen: true))
                {
                    var e = za.CreateEntry("yara-rules-core.yar");
                    await using var entryStream = await e.OpenAsync(TestContext.Current.CancellationToken);
                    await using var sw = new StreamWriter(entryStream);
                    await sw.WriteAsync(
                        "rule forge_cov { condition: true }".AsMemory(),
                        TestContext.Current.CancellationToken);
                }

                validZip = ms.ToArray();
            }

            var validSha = Convert.ToHexStringLower(SHA256.HashData(validZip));
            var validReleaseJson = JsonSerializer.Serialize(
                new
                {
                    tag_name = "20261129",
                    assets = new[]
                    {
                        new
                        {
                            name = assetName,
                            browser_download_url = $"https://mock.github.local/download/{assetName}",
                            digest = $"sha256:{validSha}",
                            size = validZip.LongLength,
                        },
                    },
                });
            using var validHandler = new StubForgeHandler(validReleaseJson, validZip);
            using var validHttp = new HttpClient(validHandler);
            using var validSvcNoProvider = new YaraForgeRuleSyncService(cfg, validHttp);

            // First sync publishes rules without provider (covers TrySwapCompiledRules false + GitHubToken + IgnoredModules)
            var firstSync = await validSvcNoProvider.SyncAsync(
                new YaraForgeSyncRequest
                {
                    ReloadProvider = false,
                },
                TestContext.Current.CancellationToken);
            firstSync.Updated.Should().BeTrue();
            firstSync.Reloaded.Should().BeFalse();

            // Second sync without provider is up-to-date (covers ReloadProviderIfOutOfSync false)
            var secondSync = await validSvcNoProvider.SyncAsync(
                new YaraForgeSyncRequest
                {
                    ReloadProvider = false,
                },
                TestContext.Current.CancellationToken);
            secondSync.Updated.Should().BeFalse();
            secondSync.Reloaded.Should().BeFalse();

            // Third sync WITH a provider serving older/no manifest reloads out-of-sync provider (covers lines 767-768)
            var providerConfig = new YaraXConfiguration
            {
                RulesDirectory = tempDir,
            };
            using var outOfSyncProvider =
                new YaraXRulesProvider(Options.Create(providerConfig));
            using var validSvcWithProvider = new YaraForgeRuleSyncService(cfg, validHttp, outOfSyncProvider);
            var thirdSync = await validSvcWithProvider.SyncAsync(
                new YaraForgeSyncRequest
                {
                    ReloadProvider = true,
                },
                TestContext.Current.CancellationToken);
            thirdSync.Updated.Should().BeFalse();
            thirdSync.Reloaded.Should().BeTrue();

            // Same-origin redirect preserves headers in YaraForgeOutboundValidationHandler (covers lines 218-219)
            using var redirectInner = new SameOriginRedirectStubHandler();
            using var validationHandler = new YaraForgeOutboundValidationHandler(
                ["example.com"],
                redirectInner,
                (
                    _,
                    _) => Task.FromResult(
                    new[]
                    {
                        IPAddress.Parse("93.184.216.34"),
                    }));
            using var redirectInvoker = new HttpMessageInvoker(validationHandler);
            using var req = new HttpRequestMessage(HttpMethod.Get, "https://example.com/start");
            req.Headers.TryAddWithoutValidation("X-Custom-Test", "val-1");
            using var resp = await redirectInvoker.SendAsync(req, TestContext.Current.CancellationToken);
            resp.StatusCode.Should().Be(HttpStatusCode.OK);
            redirectInner.FinalCustomHeader.Should().Be("val-1");
        }
        finally
        {
            if (Directory.Exists(tempDir))
            {
                Directory.Delete(tempDir, recursive: true);
            }
        }
    }

    private sealed class DisposedRulesProviderStub : IYaraXRulesProvider
    {
        public event EventHandler<YaraXRulesReloadedEventArgs>? RulesReloaded
        {
            add => _ = value;
            remove => _ = value;
        }

        public long CurrentVersion => throw new ObjectDisposedException(nameof(DisposedRulesProviderStub));

        public YaraXRules Rules => throw new ObjectDisposedException(nameof(DisposedRulesProviderStub));

        public YaraXRulesInfo GetRulesInfo() => throw new ObjectDisposedException(nameof(DisposedRulesProviderStub));

        public YaraXRulesStatus GetRulesStatus() =>
            throw new ObjectDisposedException(nameof(DisposedRulesProviderStub));

        public YaraXRulesLease AcquireRules() => throw new ObjectDisposedException(nameof(DisposedRulesProviderStub));

        public YaraXRulesStatus Reload() => throw new ObjectDisposedException(nameof(DisposedRulesProviderStub));

        public YaraXRulesStatus SwapRules(
            YaraXRules rules,
            string sourceDescription,
            YaraForgeManifest? forgeManifest = null) =>
            throw new ObjectDisposedException(nameof(DisposedRulesProviderStub));

        public void Dispose()
        {
        }
    }

    private sealed class DisposedWorkerPoolStub : IExecutionWorkerPool<YaraXScannerSession>
    {
        public event EventHandler<WorkerFaultedEventArgs>? WorkerFaulted
        {
            add => _ = value;
            remove => _ = value;
        }

        public int WorkerCount => 0;

        public bool IsAnyFaulted => false;

        public IReadOnlyList<Exception> WorkerFaults => [];

        public int QueueDepth => 0;

        public string Name => "disposed-stub";

        public ExecutionWorkerPoolSnapshot GetSnapshot() =>
            throw new ObjectDisposedException(nameof(DisposedWorkerPoolStub));

        public void Initialize() => throw new ObjectDisposedException(nameof(DisposedWorkerPoolStub));

        public Task InitializeAsync(CancellationToken cancellationToken = default) =>
            throw new ObjectDisposedException(nameof(DisposedWorkerPoolStub));

        public Task ExecuteAsync(
            Action<YaraXScannerSession, CancellationToken> action,
            ExecutionRequestOptions? options = null,
            CancellationToken cancellationToken = default) =>
            throw new ObjectDisposedException(nameof(DisposedWorkerPoolStub));

        public Task<TResult> ExecuteAsync<TResult>(
            Func<YaraXScannerSession, CancellationToken, TResult> action,
            ExecutionRequestOptions? options = null,
            CancellationToken cancellationToken = default) =>
            throw new ObjectDisposedException(nameof(DisposedWorkerPoolStub));

        public ValueTask ExecuteValueAsync(
            Action<YaraXScannerSession, CancellationToken> action,
            ExecutionRequestOptions? options = null,
            CancellationToken cancellationToken = default) =>
            throw new ObjectDisposedException(nameof(DisposedWorkerPoolStub));

        public ValueTask<TResult> ExecuteValueAsync<TResult>(
            Func<YaraXScannerSession, CancellationToken, TResult> action,
            ExecutionRequestOptions? options = null,
            CancellationToken cancellationToken = default) =>
            throw new ObjectDisposedException(nameof(DisposedWorkerPoolStub));

        public Task ShutdownAsync(
            ExecutionShutdownMode? shutdownMode = null,
            CancellationToken cancellationToken = default) =>
            Task.CompletedTask;

        public void Dispose()
        {
        }

        public ValueTask DisposeAsync() => ValueTask.CompletedTask;
    }

    private sealed class StubForgeHandler(
        string releaseJson,
        byte[] assetZip) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request,
            CancellationToken cancellationToken)
        {
            var uri = request.RequestUri?.AbsoluteUri ?? string.Empty;
            if (uri.Contains("/releases/", StringComparison.OrdinalIgnoreCase))
            {
                return Task.FromResult(
                    new HttpResponseMessage(HttpStatusCode.OK)
                    {
                        Content = new StringContent(releaseJson, Encoding.UTF8, "application/json"),
                    });
            }

            return Task.FromResult(
                new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new ByteArrayContent(assetZip),
                });
        }
    }

    private sealed class SameOriginRedirectStubHandler : HttpMessageHandler
    {
        private int _calls;

        public string? FinalCustomHeader { get; private set; }

        protected override Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request,
            CancellationToken cancellationToken)
        {
            if (Interlocked.Increment(ref _calls) == 1)
            {
                var redirect = new HttpResponseMessage(HttpStatusCode.Found);
                redirect.Headers.Location = new Uri("https://example.com/final");
                return Task.FromResult(redirect);
            }

            if (request.Headers.TryGetValues("X-Custom-Test", out var values))
            {
                foreach (var v in values)
                {
                    FinalCustomHeader = v;
                }
            }

            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK));
        }
    }
}
