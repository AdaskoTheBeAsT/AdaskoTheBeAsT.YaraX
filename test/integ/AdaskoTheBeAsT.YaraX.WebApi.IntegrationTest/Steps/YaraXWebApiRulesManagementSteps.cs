using System;
using System.Collections.Generic;
using System.IO;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;
using AdaskoTheBeAsT.YaraX.Contracts;
using AdaskoTheBeAsT.YaraX.Interop;
using AdaskoTheBeAsT.YaraX.WebApi.IntegrationTest.Support;
using Alba;
using AwesomeAssertions;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;
using Reqnroll;
using Xunit;

#pragma warning disable IDISP003, SCS0018, SEC0116 // Scenario manages Alba host, mock handler, and isolated temp rules directory.

namespace AdaskoTheBeAsT.YaraX.WebApi.IntegrationTest.Steps;

[Binding]
[Scope(Feature = "YaraXWebApiRulesManagement")]
public sealed class YaraXWebApiRulesManagementSteps : IAsyncDisposable
{
    private string? _tempRulesDir;
    private string? _ruleFile;
    private YaraXWebApiTestSupport.SinglePackageForgeHttpHandler? _mockHandler;
    private IAlbaHost? _host;
    private IScenarioResult? _lastResult;
    private YaraXRulesStatus? _initialStatus;
    private YaraXScanResult? _initialScan;
    private YaraXRulesStatus? _reloadedStatus;
    private YaraXScanResult? _v2ScanAfterReload;
    private YaraXScanResult? _v1ScanAfterReload;
    private YaraForgeSyncResult? _syncResult;
    private YaraXRulesStatus? _syncedStatus;
    private YaraXScanResult? _syncedScan;

    [Given(
        "a running YaraX WebApi Alba host using a temporary rules directory with version 1 rules and on-demand sync disabled")]
    public async Task GivenAlbaHostWithTempRulesV1AndSyncDisabledAsync()
    {
        _tempRulesDir = CreateTempRulesDir();
        _ruleFile = Path.Combine(_tempRulesDir, "live.yar");
        await File.WriteAllTextAsync(
            _ruleFile,
            """rule webapi_v1 { strings: $a = "WEBAPI-V1-TOKEN" condition: $a }""",
            TestContext.Current.CancellationToken);

        _host = await AlbaHost.For<Program>(builder => builder.ConfigureAppConfiguration((
            _,
            config) => config.AddInMemoryCollection(
            new Dictionary<string, string?>(StringComparer.Ordinal)
            {
                ["YaraXConfiguration:RulesDirectory"] = _tempRulesDir,
                ["YaraXConfiguration:HotReload:Enabled"] = "false",
                ["YaraXConfiguration:YaraForge:AutoUpdate"] = "false",
                ["YaraXConfiguration:YaraForge:AllowOnDemandSync"] = "false",
            })));
    }

    [Given("a running YaraX WebApi Alba host with on-demand YARA Forge sync enabled for package Full and tag '(.*)'")]
    public async Task GivenAlbaHostWithOnDemandForgeSyncEnabledAsync(string releaseTag)
    {
        _tempRulesDir = CreateTempRulesDir();
        _ruleFile = Path.Combine(_tempRulesDir, "live.yar");
        await File.WriteAllTextAsync(
            _ruleFile,
            """rule webapi_seed { strings: $a = "WEBAPI-SEED-TOKEN" condition: $a }""",
            TestContext.Current.CancellationToken);

        var fullZip = YaraXWebApiTestSupport.CreateForgeZip(
            "packages/full/yara-rules-full.yar",
            """rule webapi_forge_full { strings: $a = "WEBAPI-FORGE-FULL-TOKEN" condition: $a }""");
        _mockHandler = new YaraXWebApiTestSupport.SinglePackageForgeHttpHandler(
            releaseTag,
            YaraForgePackage.Full,
            fullZip);

        _host = await AlbaHost.For<Program>(builder =>
        {
            builder.ConfigureAppConfiguration((
                _,
                config) => config.AddInMemoryCollection(
                new Dictionary<string, string?>(StringComparer.Ordinal)
                {
                    ["YaraXConfiguration:RulesDirectory"] = _tempRulesDir,
                    ["YaraXConfiguration:HotReload:Enabled"] = "false",
                    ["YaraXConfiguration:YaraForge:AllowOnDemandSync"] = "true",
                    ["YaraXConfiguration:YaraForge:ApiBaseUrl"] = "https://mock.github.local",
                }));
            builder.ConfigureServices(services =>
            {
                services.RemoveAll<IYaraForgeRuleSyncService>();
                services.AddSingleton<IYaraForgeRuleSyncService>(sp =>
                    new YaraForgeRuleSyncService(
                        sp.GetRequiredService<IOptions<YaraXConfiguration>>().Value,
                        sp.GetRequiredService<IYaraXRulesProvider>(),
                        _mockHandler));
            });
        });
    }

    [When("I inspect the rules status and scan for '(.*)'")]
    public async Task WhenIInspectRulesStatusAndScanAsync(string token)
    {
        _initialStatus = await GetRulesStatusAsync();
        _initialScan = await ScanBytesAsync(token);
    }

    [Then("the rules version is (.*) with (.*) rule and the scan is a match")]
    public void ThenInitialRulesStatusAndScanMatch(
        long expectedVersion,
        int expectedRuleCount)
    {
        _initialStatus!.Version.Should().Be(expectedVersion);
        _initialStatus.RuleCount.Should().Be(expectedRuleCount);
        _initialScan!.IsMatch.Should().BeTrue();
    }

    [When("I update the mounted rule file to version 2 and POST '(.*)'")]
    public async Task WhenIUpdateMountedRuleFileToVersion2AndPostReloadAsync(string reloadUrl)
    {
        await File.WriteAllTextAsync(
            _ruleFile!,
            """rule webapi_v2 { strings: $a = "WEBAPI-V2-TOKEN" condition: $a }""",
            TestContext.Current.CancellationToken);

        var reloadResult = await _host!.Scenario(scenario =>
        {
            scenario.Post.Url(reloadUrl);
            scenario.StatusCodeShouldBeOk();
        });
        _reloadedStatus = JsonSerializer.Deserialize(
            await reloadResult.ReadAsBytesAsync(),
            YaraXJsonSerializerContext.Default.YaraXRulesStatus);

        _v2ScanAfterReload = await ScanBytesAsync("WEBAPI-V2-TOKEN");
        _v1ScanAfterReload = await ScanBytesAsync("WEBAPI-V1-TOKEN");
    }

    [Then("the reloaded rules version is (.*), '(.*)' matches, and '(.*)' does not match")]
    public void ThenReloadedRulesVersionMatchesOnlyNewToken(
        long expectedVersion,
        string expectedMatchingToken,
        string expectedNonMatchingToken)
    {
        expectedMatchingToken.Should().NotBeNullOrWhiteSpace();
        expectedNonMatchingToken.Should().NotBeNullOrWhiteSpace();
        _reloadedStatus!.Version.Should().Be(expectedVersion);
        _reloadedStatus.RuleCount.Should().Be(1);
        _v2ScanAfterReload!.IsMatch.Should().BeTrue();
        _v1ScanAfterReload!.IsMatch.Should().BeFalse();
    }

    [When("I trigger YARA Forge sync for package Full")]
    public async Task WhenITriggerYaraForgeSyncForFullAsync()
    {
        var syncScenario = await _host!.Scenario(scenario =>
        {
            scenario.Post.Url("/api/v1/yarax/rules/sync?package=Full");
            scenario.StatusCodeShouldBeOk();
        });
        _syncResult = JsonSerializer.Deserialize(
            await syncScenario.ReadAsBytesAsync(),
            YaraXJsonSerializerContext.Default.YaraForgeSyncResult);
        _syncedStatus = await GetRulesStatusAsync();
        _syncedScan = await ScanBytesAsync("WEBAPI-FORGE-FULL-TOKEN");
    }

    [Then("the sync updates and reloads Full tag '(.*)', status reports the Full manifest, and '(.*)' matches")]
    public void ThenForgeSyncUpdatesManifestAndLiveScanner(
        string expectedTag,
        string expectedToken)
    {
        expectedToken.Should().NotBeNullOrWhiteSpace();
        _syncResult!.Updated.Should().BeTrue();
        _syncResult.Reloaded.Should().BeTrue();
        _syncResult.Package.Should().Be(YaraForgePackage.Full);
        _syncResult.ReleaseTag.Should().Be(expectedTag);

        _syncedStatus!.ForgeManifest.Should().NotBeNull();
        _syncedStatus.ForgeManifest.Package.Should().Be(YaraForgePackage.Full);
        _syncedScan!.IsMatch.Should().BeTrue();
    }

    [When("I POST '(.*)'")]
    public async Task WhenIPostUrlAsync(string url)
    {
        _lastResult = await _host!.Scenario(scenario =>
        {
            scenario.Post.Url(url);
            scenario.IgnoreStatusCode();
        });
    }

    [Then("the HTTP status code is (.*)")]
    public void ThenTheHttpStatusCodeIs(int expectedStatusCode)
    {
        _lastResult!.Context.Response.StatusCode.Should().Be(expectedStatusCode);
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
                await _host.DisposeAsync();
                _host = null;
            }

            _mockHandler?.Dispose();
            _mockHandler = null;
        }
        finally
        {
            if (_tempRulesDir is not null
                && Directory.Exists(_tempRulesDir))
            {
                Directory.Delete(_tempRulesDir, recursive: true);
            }
        }
    }

    private static string CreateTempRulesDir()
    {
        var path = Path.Combine(Path.GetTempPath(), $"yarax-webapi-rules-{Guid.NewGuid():N}");
        Directory.CreateDirectory(path);
        return path;
    }

    private async Task<YaraXRulesStatus> GetRulesStatusAsync()
    {
        var statusScenario = await _host!.Scenario(scenario =>
        {
            scenario.Get.Url("/api/v1/yarax/rules/status");
            scenario.StatusCodeShouldBeOk();
        });
        var status = JsonSerializer.Deserialize(
            await statusScenario.ReadAsBytesAsync(),
            YaraXJsonSerializerContext.Default.YaraXRulesStatus);
        status.Should().NotBeNull();
        return status;
    }

    private async Task<YaraXScanResult> ScanBytesAsync(string payloadText)
    {
        var request = new YaraXScanBytesRequest
        {
            Data = Encoding.UTF8.GetBytes(payloadText),
        };
        var json = JsonSerializer.Serialize(
            request,
            YaraXJsonSerializerContext.Default.YaraXScanBytesRequest);

        var scanScenario = await _host!.Scenario(scenario =>
        {
            scenario.Post.Text(json).ToUrl("/api/v1/yarax/scan/bytes");
            scenario.WithRequestHeader("Content-Type", "application/json");
            scenario.StatusCodeShouldBeOk();
        });
        var result = JsonSerializer.Deserialize(
            await scanScenario.ReadAsBytesAsync(),
            YaraXJsonSerializerContext.Default.YaraXScanResult);
        result.Should().NotBeNull();
        return result;
    }
}
