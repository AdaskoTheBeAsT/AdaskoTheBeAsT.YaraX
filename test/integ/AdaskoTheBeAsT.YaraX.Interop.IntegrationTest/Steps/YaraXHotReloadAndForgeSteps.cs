using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using System.Threading.Tasks;
using AdaskoTheBeAsT.YaraX.Contracts;
using AdaskoTheBeAsT.YaraX.Interop.IntegrationTest.Support;
using AwesomeAssertions;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;
using Reqnroll;
using Xunit;

#pragma warning disable IDISP003, IDISP013, SCS0018, SEC0116 // Integration tests manage hosts, providers, and isolated temp directories per scenario.

namespace AdaskoTheBeAsT.YaraX.Interop.IntegrationTest.Steps;

[Binding]
[Scope(Feature = "YaraXHotReloadAndForge")]
public sealed class YaraXHotReloadAndForgeSteps : IAsyncDisposable
{
    private const string RuleV1 = """
                                  rule dynamic_v1 : v1
                                  {
                                      strings:
                                          $s = "HOT-RELOAD-TOKEN-V1"
                                      condition:
                                          $s
                                  }
                                  """;

    private const string RuleV2 = """
                                  rule dynamic_v2 : v2
                                  {
                                      strings:
                                          $s = "HOT-RELOAD-TOKEN-V2"
                                      condition:
                                          $s
                                  }
                                  """;

    private string? _tempRulesDir;
    private string? _ruleFile;
    private IHost? _host;
    private bool _hostStarted;
    private YaraXRulesProvider? _provider;
    private YaraForgeRuleSyncService? _syncService;
    private MockYaraForgeHttpHandler? _mockHandler;
    private TaskCompletionSource<YaraXRulesStatus>? _reloadedSignal;
    private Exception? _brokenReloadException;
    private YaraForgeSyncResult? _coreResult;
    private YaraForgeSyncResult? _cachedResult;
    private YaraForgeSyncResult? _repairedResult;
    private YaraForgeSyncResult? _extendedResult;
    private YaraForgeSyncResult? _fullResult;
    private int _downloadsAfterCore;
    private int _downloadsAfterCache;
    private int _downloadsAfterRepair;
    private int _downloadsAfterExtended;
    private bool _coreMatchedAfterCore;
    private bool _extendedMatchedAfterSwitch;
    private bool _coreMatchedAfterSwitch;
    private Exception? _tamperedDigestException;

    [Given("a hosted YaraX scanner service backed by a temporary rules directory with version 1 rules")]
    public async Task GivenHostedScannerServiceWithTempRulesV1Async()
    {
        _tempRulesDir = CreateTempDirectory("yarax-hotreload-manual");
        _ruleFile = Path.Combine(_tempRulesDir, "active.yar");
        await File.WriteAllTextAsync(_ruleFile, RuleV1, TestContext.Current.CancellationToken);

        _host = Host.CreateDefaultBuilder()
            .ConfigureServices(services => services.AddYaraXInterop(cfg =>
            {
                cfg.RulesDirectory = _tempRulesDir;
                cfg.WorkerCount = 2;
                cfg.HotReload.Enabled = false;
            }))
            .Build();

        await _host.StartAsync(TestContext.Current.CancellationToken);
        _hostStarted = true;

        var scanner = _host.Services.GetRequiredService<IYaraXScannerService>();
        var status1 = scanner.GetRulesStatus();
        status1.Version.Should().Be(1);
        status1.RuleCount.Should().Be(1);

        (await scanner.ScanBytesAsync(
                Encoding.UTF8.GetBytes("HOT-RELOAD-TOKEN-V1"),
                cancellationToken: TestContext.Current.CancellationToken))
            .IsMatch.Should()
            .BeTrue();
        (await scanner.ScanBytesAsync(
                Encoding.UTF8.GetBytes("HOT-RELOAD-TOKEN-V2"),
                cancellationToken: TestContext.Current.CancellationToken))
            .IsMatch.Should()
            .BeFalse();
    }

    [When("I replace the rules with version 2 and trigger a manual reload")]
    public async Task WhenIReplaceRulesWithVersion2AndManualReloadAsync()
    {
        await File.WriteAllTextAsync(_ruleFile!, RuleV2, TestContext.Current.CancellationToken);
        var scanner = _host!.Services.GetRequiredService<IYaraXScannerService>();
        var status2 = scanner.ReloadRules();
        status2.Version.Should().Be(2);
        status2.RuleCount.Should().Be(1);
    }

    [Then("concurrent scans reflect version 2 rules")]
    public async Task ThenConcurrentScansReflectVersion2RulesAsync()
    {
        var scanner = _host!.Services.GetRequiredService<IYaraXScannerService>();
        var scansAfterV2 = await Task.WhenAll(
            Enumerable.Range(0, 12)
                .Select(i => scanner.ScanBytesAsync(
                    Encoding.UTF8.GetBytes(i % 2 == 0 ? "HOT-RELOAD-TOKEN-V2" : "HOT-RELOAD-TOKEN-V1"),
                    cancellationToken: TestContext.Current.CancellationToken)));
        for (var i = 0; i < scansAfterV2.Length; i++)
        {
            scansAfterV2[i].IsMatch.Should().Be(i % 2 == 0);
        }
    }

    [When("I write broken YARA syntax and attempt a manual reload")]
    public async Task WhenIWriteBrokenSyntaxAndAttemptManualReloadAsync()
    {
        await File.WriteAllTextAsync(
            _ruleFile!,
            "rule broken { condition: ??? }",
            TestContext.Current.CancellationToken);

        var scanner = _host!.Services.GetRequiredService<IYaraXScannerService>();
        try
        {
            scanner.ReloadRules();
        }
        catch (Exception ex)
        {
            _brokenReloadException = ex;
        }
    }

    [Then("the manual reload fails with YaraXException while version 2 rules remain active")]
    public async Task ThenManualReloadFailsAndVersion2RemainsActiveAsync()
    {
        _brokenReloadException.Should().BeOfType<YaraXException>();

        var scanner = _host!.Services.GetRequiredService<IYaraXScannerService>();
        scanner.GetRulesStatus().Version.Should().Be(2);
        (await scanner.ScanBytesAsync(
                Encoding.UTF8.GetBytes("HOT-RELOAD-TOKEN-V2"),
                cancellationToken: TestContext.Current.CancellationToken))
            .IsMatch.Should()
            .BeTrue();
    }

    [Given("a hosted YaraX scanner service monitoring a temporary rules directory with version 1 rules")]
    public async Task GivenHostedScannerServiceMonitoringTempRulesAsync()
    {
        _tempRulesDir = CreateTempDirectory("yarax-hotreload-poll");
        _ruleFile = Path.Combine(_tempRulesDir, "mounted.yar");
        await File.WriteAllTextAsync(_ruleFile, RuleV1, TestContext.Current.CancellationToken);

        _host = Host.CreateDefaultBuilder()
            .ConfigureServices(services => services.AddYaraXInterop(cfg =>
            {
                cfg.RulesDirectory = _tempRulesDir;
                cfg.WorkerCount = 2;
                cfg.HotReload.Enabled = true;
                cfg.HotReload.PollInterval = TimeSpan.FromMilliseconds(50);
                cfg.HotReload.DebounceDelay = TimeSpan.FromMilliseconds(50);
            }))
            .Build();

        await _host.StartAsync(TestContext.Current.CancellationToken);
        _hostStarted = true;

        var scanner = _host.Services.GetRequiredService<IYaraXScannerService>();
        var provider = _host.Services.GetRequiredService<IYaraXRulesProvider>();
        _reloadedSignal = new TaskCompletionSource<YaraXRulesStatus>(
            TaskCreationOptions.RunContinuationsAsynchronously);
        provider.RulesReloaded += (
            _,
            args) =>
        {
            if (args.Status.Version >= 2)
            {
                _reloadedSignal.TrySetResult(args.Status);
            }
        };

        (await scanner.ScanBytesAsync(
                Encoding.UTF8.GetBytes("HOT-RELOAD-TOKEN-V1"),
                cancellationToken: TestContext.Current.CancellationToken))
            .IsMatch.Should()
            .BeTrue();
    }

    [When("the mounted rule file is overwritten externally with version 2 rules")]
    public Task WhenMountedRuleFileIsOverwrittenExternallyAsync() =>
        File.WriteAllTextAsync(_ruleFile!, RuleV2, TestContext.Current.CancellationToken);

    [Then("the background monitor automatically reloads the scanner to version 2 rules")]
    public async Task ThenBackgroundMonitorAutomaticallyReloadsToVersion2Async()
    {
        var reloadedStatus = await _reloadedSignal!.Task.WaitAsync(
            TimeSpan.FromSeconds(5),
            TestContext.Current.CancellationToken);
        reloadedStatus.Version.Should().BeGreaterThanOrEqualTo(2);

        var scanner = _host!.Services.GetRequiredService<IYaraXScannerService>();
        (await scanner.ScanBytesAsync(
                Encoding.UTF8.GetBytes("HOT-RELOAD-TOKEN-V2"),
                cancellationToken: TestContext.Current.CancellationToken))
            .IsMatch.Should()
            .BeTrue();
        (await scanner.ScanBytesAsync(
                Encoding.UTF8.GetBytes("HOT-RELOAD-TOKEN-V1"),
                cancellationToken: TestContext.Current.CancellationToken))
            .IsMatch.Should()
            .BeFalse();
    }

    [Given("a YARA Forge sync service backed by a mock release feed for tag '(.*)'")]
    public void GivenYaraForgeSyncServiceBackedByMockReleaseFeed(string releaseTag)
    {
        _tempRulesDir = CreateTempDirectory("yarax-forge-sync");
        var coreZip = ForgeArchiveHelper.CreateYaraForgeZip(
            "packages/core/yara-rules-core.yar",
            """rule forge_core { strings: $a = "FORGE-CORE-HIT" condition: $a }""");
        var extendedZip = ForgeArchiveHelper.CreateYaraForgeZip(
            "packages/extended/yara-rules-extended.yar",
            """rule forge_ext { strings: $a = "FORGE-EXTENDED-HIT" condition: $a }""");
        var fullZip = ForgeArchiveHelper.CreateYaraForgeZip(
            "packages/full/yara-rules-full.yar",
            """rule forge_full { strings: $a = "FORGE-FULL-HIT" condition: $a }""");

        _mockHandler = new MockYaraForgeHttpHandler(
            releaseTag,
            new Dictionary<YaraForgePackage, (byte[] Bytes, string? DigestOverride)>
            {
                [YaraForgePackage.Core] = (coreZip, null),
                [YaraForgePackage.Extended] = (extendedZip, null),
                [YaraForgePackage.Full] = (fullZip, null),
            });

        var config = new YaraXConfiguration
        {
            RulesDirectory = _tempRulesDir,
            AllowEmptyRules = true,
        };
        config.YaraForge.ApiBaseUrl = "https://mock.github.local";
        config.YaraForge.Package = YaraForgePackage.Core;

        _provider = new YaraXRulesProvider(Options.Create(config));
        _syncService = new YaraForgeRuleSyncService(config, _provider, _mockHandler);
    }

    [When(
        "I synchronize Core, re-sync cached Core, repair a corrupted compiled rule file, switch to Extended, switch to Full keeping source, and attempt a tampered Core sync")]
    public async Task WhenIExerciseFullYaraForgeSyncLifecycleAsync()
    {
        _coreResult = await _syncService!.SyncAsync(
            new YaraForgeSyncRequest
            {
                Package = YaraForgePackage.Core,
            },
            TestContext.Current.CancellationToken);
        _downloadsAfterCore = _mockHandler!.AssetDownloadCount;
        using (var coreScanner = _provider!.Rules.CreateScanner())
        {
            _coreMatchedAfterCore = coreScanner.Scan("FORGE-CORE-HIT"u8).IsMatch;
        }

        _cachedResult = await _syncService.SyncAsync(
            new YaraForgeSyncRequest
            {
                Package = YaraForgePackage.Core,
            },
            TestContext.Current.CancellationToken);
        _downloadsAfterCache = _mockHandler.AssetDownloadCount;

        await File.WriteAllBytesAsync(
            _coreResult.CompiledFilePath,
            "corrupted"u8.ToArray(),
            TestContext.Current.CancellationToken);
        _repairedResult = await _syncService.SyncAsync(
            new YaraForgeSyncRequest
            {
                Package = YaraForgePackage.Core,
            },
            TestContext.Current.CancellationToken);
        _downloadsAfterRepair = _mockHandler.AssetDownloadCount;

        _extendedResult = await _syncService.SyncAsync(
            new YaraForgeSyncRequest
            {
                Package = YaraForgePackage.Extended,
            },
            TestContext.Current.CancellationToken);
        _downloadsAfterExtended = _mockHandler.AssetDownloadCount;
        using (var extScanner = _provider.Rules.CreateScanner())
        {
            _extendedMatchedAfterSwitch = extScanner.Scan("FORGE-EXTENDED-HIT"u8).IsMatch;
            _coreMatchedAfterSwitch = extScanner.Scan("FORGE-CORE-HIT"u8).IsMatch;
        }

        _fullResult = await _syncService.SyncAsync(
            new YaraForgeSyncRequest
            {
                Package = YaraForgePackage.Full,
                KeepSourceRuleFile = true,
            },
            TestContext.Current.CancellationToken);

        _mockHandler.SetDigestOverride(
            YaraForgePackage.Core,
            "sha256:0000000000000000000000000000000000000000000000000000000000000000");
        try
        {
            await _syncService.SyncAsync(
                new YaraForgeSyncRequest
                {
                    Package = YaraForgePackage.Core,
                    Force = true,
                },
                TestContext.Current.CancellationToken);
        }
        catch (Exception ex)
        {
            _tamperedDigestException = ex;
        }
    }

    [Then(
        "caching avoids duplicate downloads, tier switches swap live rules, source retention works, and tampered digests are rejected without overwriting Full")]
    public void ThenYaraForgeSyncLifecycleBehavesAsExpected()
    {
        _coreResult!.Updated.Should().BeTrue();
        _coreResult.Reloaded.Should().BeTrue();
        _coreResult.Package.Should().Be(YaraForgePackage.Core);
        _coreResult.ReleaseTag.Should().Be("20261129");
        _coreResult.RuleCount.Should().Be(1);
        File.Exists(_coreResult.CompiledFilePath).Should().BeTrue();
        _downloadsAfterCore.Should().Be(1);
        _coreMatchedAfterCore.Should().BeTrue();

        _cachedResult!.Updated.Should().BeFalse();
        _cachedResult.Reloaded.Should().BeFalse();
        _downloadsAfterCache.Should().Be(1);

        _repairedResult!.Updated.Should().BeTrue();
        _downloadsAfterRepair.Should().Be(2);

        _extendedResult!.Updated.Should().BeTrue();
        _extendedResult.Reloaded.Should().BeTrue();
        _extendedResult.Package.Should().Be(YaraForgePackage.Extended);
        _downloadsAfterExtended.Should().Be(3);
        _extendedMatchedAfterSwitch.Should().BeTrue();
        _coreMatchedAfterSwitch.Should().BeFalse();

        _fullResult!.Updated.Should().BeTrue();
        _fullResult.Package.Should().Be(YaraForgePackage.Full);
        File.Exists(Path.Combine(_tempRulesDir!, "yara-rules-full.yar")).Should().BeTrue();

        _tamperedDigestException.Should().BeOfType<InvalidDataException>();
        _provider!.GetRulesStatus().ForgeManifest!.Package.Should().Be(YaraForgePackage.Full);
    }

    [Given(
        "a hosted YaraX scanner service with startup YARA Forge auto-update for tier Extended on an empty directory")]
    public void GivenHostedServiceWithStartupForgeAutoUpdate()
    {
        _tempRulesDir = CreateTempDirectory("yarax-forge-startup");
        var extendedZip = ForgeArchiveHelper.CreateYaraForgeZip(
            "packages/extended/yara-rules-extended.yar",
            """rule startup_ext_rule { strings: $a = "STARTUP-EXTENDED-HIT" condition: $a }""");
        _mockHandler = new MockYaraForgeHttpHandler(
            "20261129",
            new Dictionary<YaraForgePackage, (byte[] Bytes, string? DigestOverride)>
            {
                [YaraForgePackage.Extended] = (extendedZip, null),
            });

        _host = Host.CreateDefaultBuilder()
            .ConfigureServices(services =>
            {
                services.AddSingleton<IYaraForgeRuleSyncService>(sp =>
                    new YaraForgeRuleSyncService(
                        sp.GetRequiredService<IOptions<YaraXConfiguration>>().Value,
                        sp.GetRequiredService<IYaraXRulesProvider>(),
                        _mockHandler));
                services.AddYaraXInterop(cfg =>
                {
                    cfg.RulesDirectory = _tempRulesDir;
                    cfg.YaraForge.AutoUpdate = true;
                    cfg.YaraForge.Package = YaraForgePackage.Extended;
                    cfg.YaraForge.SyncOnStartup = true;
                    cfg.YaraForge.ApiBaseUrl = "https://mock.github.local";
                    cfg.HotReload.Enabled = false;
                });
            })
            .Build();
    }

    [When("the host starts")]
    public async Task WhenTheHostStartsAsync()
    {
        await _host!.StartAsync(TestContext.Current.CancellationToken);
        _hostStarted = true;
    }

    [Then("the Extended manifest is loaded and scans match the synced startup rule")]
    public async Task ThenExtendedManifestIsLoadedAndStartupRuleMatchesAsync()
    {
        var scanner = _host!.Services.GetRequiredService<IYaraXScannerService>();
        var status = scanner.GetRulesStatus();
        status.ForgeManifest.Should().NotBeNull();
        status.ForgeManifest.Package.Should().Be(YaraForgePackage.Extended);

        var scan = await scanner.ScanBytesAsync(
            Encoding.UTF8.GetBytes("payload STARTUP-EXTENDED-HIT end"),
            cancellationToken: TestContext.Current.CancellationToken);
        scan.IsMatch.Should().BeTrue();
        scan.Matches.Should().ContainSingle(m => m.Identifier == "startup_ext_rule");
    }

    [AfterScenario]
    public async Task CleanupScenarioAsync()
    {
        await DisposeAsync();
    }

    public async ValueTask DisposeAsync()
    {
        try
        {
            if (_host is not null)
            {
                if (_hostStarted)
                {
                    await _host.StopAsync(TestContext.Current.CancellationToken);
                    _hostStarted = false;
                }

                _host.Dispose();
                _host = null;
            }

            _syncService?.Dispose();
            _syncService = null;

            _provider?.Dispose();
            _provider = null;

            _mockHandler?.Dispose();
            _mockHandler = null;
        }
        finally
        {
            if (_tempRulesDir is not null)
            {
                DeleteDirectoryQuietly(_tempRulesDir);
            }
        }
    }

    private static string CreateTempDirectory(string prefix)
    {
        var path = Path.Combine(Path.GetTempPath(), $"{prefix}-{Guid.NewGuid():N}");
        Directory.CreateDirectory(path);
        return path;
    }

    private static void DeleteDirectoryQuietly(string path)
    {
        try
        {
            if (Directory.Exists(path))
            {
                Directory.Delete(path, recursive: true);
            }
        }
        catch (IOException ex)
        {
            _ = ex;
        }
    }
}
