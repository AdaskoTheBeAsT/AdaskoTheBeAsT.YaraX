using System;
using System.Collections.Generic;
using System.IO;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;
using AdaskoTheBeAsT.YaraX.Client.Http;
using AdaskoTheBeAsT.YaraX.Contracts;
using AdaskoTheBeAsT.YaraX.WebApi.IntegrationTest.Support;
using Alba;
using AwesomeAssertions;
using Microsoft.Extensions.Configuration;
using Reqnroll;
using Xunit;

#pragma warning disable IDISP003 // Scenario lifecycle manages and disposes the Alba host.

namespace AdaskoTheBeAsT.YaraX.WebApi.IntegrationTest.Steps;

[Binding]
[Scope(Feature = "YaraXWebApiScanning")]
public sealed class YaraXWebApiScanningSteps : IAsyncDisposable
{
    private IAlbaHost? _host;
    private IScenarioResult? _result;
    private YaraXRulesInfo? _clientRulesInfo;
    private YaraXScanResult? _clientBytesResult;
    private YaraXScanResult? _clientStreamResult;
    private bool _clientStreamRemainedOpen;

    [Given("a running YaraX WebApi Alba host with default rules")]
    public async Task GivenRunningAlbaHostWithDefaultRulesAsync()
    {
        _host = await AlbaHost.For<Program>();
    }

    [Given("a running YaraX WebApi Alba host with maximum file size (.*) bytes")]
    public async Task GivenRunningAlbaHostWithMaximumFileSizeAsync(int maxFileBytes)
    {
        _host = await AlbaHost.For<Program>(builder => builder.ConfigureAppConfiguration((
            _,
            config) => config.AddInMemoryCollection(
            new Dictionary<string, string?>(StringComparer.Ordinal)
            {
                ["YaraXConfiguration:MaxFileBytes"] =
                    maxFileBytes.ToString(System.Globalization.CultureInfo.InvariantCulture),
            })));
    }

    [When("I request the compiled rules list")]
    public async Task WhenIRequestCompiledRulesListAsync()
    {
        _result = await _host!.Scenario(scenario =>
        {
            scenario.Get.Url("/api/v1/yarax/rules");
            scenario.IgnoreStatusCode();
        });
    }

    [When("I post a clean octet-stream payload to '(.*)'")]
    public Task WhenIPostCleanOctetStreamPayloadAsync(string url) =>
        PostOctetStreamAsync(url, Encoding.UTF8.GetBytes("benign text payload"));

    [When("I post a smoke-marker octet-stream payload to '(.*)'")]
    public Task WhenIPostSmokeMarkerOctetStreamPayloadAsync(string url) =>
        PostOctetStreamAsync(
            url,
            Encoding.UTF8.GetBytes($"prefix {YaraXWebApiTestSupport.SmokeMarker} suffix"));

    [When("I post a (.*) byte octet-stream payload to '(.*)'")]
    public Task WhenIPostSizedOctetStreamPayloadAsync(
        int byteCount,
        string url) =>
        PostOctetStreamAsync(url, new byte[byteCount]);

    [When("I post a small octet-stream payload to '(.*)'")]
    public Task WhenIPostSmallOctetStreamPayloadAsync(string url) => PostOctetStreamAsync(url, "abc"u8.ToArray());

    [When("I post a smoke-marker JSON bytes payload to '(.*)'")]
    public async Task WhenIPostSmokeMarkerJsonBytesPayloadAsync(string url)
    {
        var request = new YaraXScanBytesRequest
        {
            Data = Encoding.UTF8.GetBytes(YaraXWebApiTestSupport.SmokeMarker),
        };
        var payloadJson = JsonSerializer.Serialize(
            request,
            YaraXJsonSerializerContext.Default.YaraXScanBytesRequest);

        _result = await _host!.Scenario(scenario =>
        {
            scenario.Post.Text(payloadJson).ToUrl(url);
            scenario.WithRequestHeader("Content-Type", "application/json");
            scenario.IgnoreStatusCode();
        });
    }

    [When("I call the WebApi through YaraXScannerClient for rules, bytes, and stream scanning")]
    public async Task WhenICallWebApiThroughTypedClientAsync()
    {
        using var httpClient = _host!.Server.CreateClient();
        var optionsMonitor = new YaraXWebApiTestSupport.StaticOptionsMonitor(new YaraXClientOptions());
        var yaraXClient = new YaraXScannerClient(httpClient, optionsMonitor);

        _clientRulesInfo = await yaraXClient.GetRulesInfoAsync(TestContext.Current.CancellationToken);
        _clientBytesResult = await yaraXClient.ScanBytesAsync(
            Encoding.UTF8.GetBytes(YaraXWebApiTestSupport.SmokeMarker),
            cancellationToken: TestContext.Current.CancellationToken);

        var streamPayload = Encoding.UTF8.GetBytes($"abc {YaraXWebApiTestSupport.SmokeMarker} xyz");
        await using var stream = new MemoryStream(streamPayload);
        _clientStreamResult = await yaraXClient.ScanStreamAsync(
            stream,
            expectedLength: streamPayload.Length,
            cancellationToken: TestContext.Current.CancellationToken);
        _clientStreamRemainedOpen = stream.CanRead;
    }

    [Then("the HTTP status code is (.*)")]
    public void ThenTheHttpStatusCodeIs(int expectedStatusCode)
    {
        _result!.Context.Response.StatusCode.Should().Be(expectedStatusCode);
    }

    [Then("the compiled rules list includes '(.*)'")]
    public async Task ThenTheCompiledRulesListIncludesAsync(string expectedRuleIdentifier)
    {
        var bytes = await _result!.ReadAsBytesAsync();
        var rulesInfo = JsonSerializer.Deserialize(
            bytes,
            YaraXJsonSerializerContext.Default.YaraXRulesInfo);

        rulesInfo.Should().NotBeNull();
        rulesInfo.RuleCount.Should().BeGreaterThanOrEqualTo(1);
        rulesInfo.Rules.Should().Contain(r => r.Identifier == expectedRuleIdentifier);
    }

    [Then("the scan verdict is clean")]
    public async Task ThenTheScanVerdictIsCleanAsync()
    {
        var scanResult = await ReadScanResultAsync();
        scanResult.IsMatch.Should().BeFalse();
    }

    [Then("the scan verdict is a match")]
    public async Task ThenTheScanVerdictIsMatchAsync()
    {
        var scanResult = await ReadScanResultAsync();
        scanResult.IsMatch.Should().BeTrue();
    }

    [Then("the scan matches '(.*)' with pattern '(.*)' and without tags or metadata")]
    public async Task ThenTheScanMatchesRuleWithPatternWithoutTagsOrMetadataAsync(
        string expectedRuleIdentifier,
        string expectedPatternIdentifier)
    {
        var scanResult = await ReadScanResultAsync();
        scanResult.IsMatch.Should().BeTrue();
        var ruleMatch = scanResult.Matches.Should().ContainSingle().Subject;
        ruleMatch.Identifier.Should().Be(expectedRuleIdentifier);
        ruleMatch.Tags.Should().BeEmpty();
        ruleMatch.Metadata.Should().BeEmpty();
        ruleMatch.Patterns.Should().ContainSingle(p => p.Identifier == expectedPatternIdentifier);
    }

    [Then("the typed client receives rules, matches both payloads, and leaves the caller stream open")]
    public void ThenTypedClientSucceedsAndLeavesStreamOpen()
    {
        _clientRulesInfo!.RuleCount.Should().BeGreaterThanOrEqualTo(1);
        _clientBytesResult!.IsMatch.Should().BeTrue();
        _clientStreamResult!.IsMatch.Should().BeTrue();
        _clientStreamRemainedOpen.Should().BeTrue();
    }

    [AfterScenario]
    public async Task CleanupScenarioAsync()
    {
        await DisposeAsync();
    }

    public async ValueTask DisposeAsync()
    {
        if (_host is not null)
        {
            await _host.DisposeAsync();
            _host = null;
        }
    }

    private async Task PostOctetStreamAsync(
        string url,
        byte[] payload)
    {
        _result = await _host!.Scenario(scenario =>
        {
            scenario.Post.Url(url);
            scenario.ByteArray(payload);
            scenario.WithRequestHeader("Content-Type", "application/octet-stream");
            scenario.IgnoreStatusCode();
        });
    }

    private async Task<YaraXScanResult> ReadScanResultAsync()
    {
        var bytes = await _result!.ReadAsBytesAsync();
        var scanResult = JsonSerializer.Deserialize(
            bytes,
            YaraXJsonSerializerContext.Default.YaraXScanResult);
        scanResult.Should().NotBeNull();
        return scanResult;
    }
}
