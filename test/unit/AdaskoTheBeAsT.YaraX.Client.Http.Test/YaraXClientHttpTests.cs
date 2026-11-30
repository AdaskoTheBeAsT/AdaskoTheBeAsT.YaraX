using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using AdaskoTheBeAsT.YaraX.Contracts;
using AwesomeAssertions;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Xunit;

#pragma warning disable IDISP014 // Unit tests construct isolated HttpClient instances with per-test handlers or BaseAddress.

namespace AdaskoTheBeAsT.YaraX.Client.Http.Test;

public sealed class YaraXClientHttpTests
{
    [Fact]
    public void BuildEndpointUri_HandlesBasePathTrailingSlashFallbackAndValidation()
    {
        using var httpClient = new HttpClient
        {
            BaseAddress = new Uri("https://fallback.example/root/"),
        };

        var withSubPath = new YaraXScannerClient(
            httpClient,
            new StaticOptionsMonitor(
                new YaraXClientOptions
                {
                    Url = "https://yara.example/service/",
                }));
        withSubPath.BuildEndpointUri(YaraXScannerClient.RulesEndpointPath)
            .Should()
            .Be(new Uri("https://yara.example/service/api/v1/yarax/rules"));

        var withFallback = new YaraXScannerClient(
            httpClient,
            new StaticOptionsMonitor(new YaraXClientOptions()));
        withFallback.BuildEndpointUri(YaraXScannerClient.ScanBytesEndpointPath)
            .Should()
            .Be(new Uri("https://fallback.example/root/api/v1/yarax/scan/bytes"));

        var withInvalidScheme = new YaraXScannerClient(
            httpClient,
            new StaticOptionsMonitor(
                new YaraXClientOptions
                {
                    Url = "ftp://invalid.example",
                }));
        var invalidAct = () => withInvalidScheme.BuildEndpointUri(YaraXScannerClient.RulesEndpointPath);
        invalidAct.Should().Throw<InvalidOperationException>();

        using var noBaseClient = new HttpClient();
        var missingBoth = new YaraXScannerClient(
            noBaseClient,
            new StaticOptionsMonitor(new YaraXClientOptions()));
        var missingAct = () => missingBoth.BuildEndpointUri(YaraXScannerClient.RulesEndpointPath);
        missingAct.Should().Throw<InvalidOperationException>();
    }

    [Fact]
    public void BuildScanStreamUri_EncodesAllNonDefaultScanOptions()
    {
        using var httpClient = new HttpClient
        {
            BaseAddress = new Uri("https://yara.example"),
        };
        var client = new YaraXScannerClient(httpClient, new StaticOptionsMonitor(new YaraXClientOptions()));

        var defaultUri = client.BuildScanStreamUri(options: null);
        defaultUri.Should().Be(new Uri("https://yara.example/api/v1/yarax/scan"));

        var customUri = client.BuildScanStreamUri(
            new YaraXScanOptions
            {
                IncludeTags = false,
                IncludeMetadata = false,
                IncludePatterns = false,
                FastScan = true,
                TimeoutSeconds = 12,
                MaxMatchesPerPattern = 3,
            });

        customUri.Query.Should().Contain("includeTags=false");
        customUri.Query.Should().Contain("includeMetadata=false");
        customUri.Query.Should().Contain("includePatterns=false");
        customUri.Query.Should().Contain("fastScan=true");
        customUri.Query.Should().Contain("timeoutSeconds=12");
        customUri.Query.Should().Contain("maxMatchesPerPattern=3");
    }

    [Fact]
    public async Task ScanStreamAsync_SendsOctetStreamWithoutDisposingSourceAndValidatesLengthAsync()
    {
        byte[]? capturedBody = null;
        string? capturedContentType = null;
        long? capturedContentLength = null;
        Uri? capturedUri = null;

        using var handler = new DelegateHttpMessageHandler(async (
            request,
            cancellationToken) =>
        {
            capturedUri = request.RequestUri;
            capturedContentType = request.Content?.Headers.ContentType?.MediaType;
            capturedContentLength = request.Content?.Headers.ContentLength;
            capturedBody = request.Content is not null
                ? await request.Content.ReadAsByteArrayAsync(cancellationToken)
                : null;

            var scanResult = new YaraXScanResult
            {
                ScannedBytes = capturedBody?.Length ?? 0,
                DurationMilliseconds = 1.25,
                Matches =
                [
                    new YaraXRuleMatch
                    {
                        Identifier = "test_rule",
                        Namespace = "default",
                    },
                ],
            };

            var json = JsonSerializer.Serialize(scanResult, YaraXClientJsonSerializerContext.Default.YaraXScanResult);
            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(json, Encoding.UTF8, "application/json"),
            };
        });

        using var httpClient = new HttpClient(handler);
        var client = new YaraXScannerClient(
            httpClient,
            new StaticOptionsMonitor(
                new YaraXClientOptions
                {
                    Url = "https://scanner.local/v1",
                }));

        var payload = "binary-payload-123"u8.ToArray();
        await using var source = new MemoryStream(payload);

        var result = await client.ScanStreamAsync(
            source,
            expectedLength: payload.Length,
            options: new YaraXScanOptions
            {
                FastScan = true,
            },
            cancellationToken: TestContext.Current.CancellationToken);

        source.CanRead.Should().BeTrue();
        capturedUri.Should().Be(new Uri("https://scanner.local/v1/api/v1/yarax/scan?fastScan=true"));
        capturedContentType.Should().Be("application/octet-stream");
        capturedContentLength.Should().Be(payload.Length);
        capturedBody.Should().Equal(payload);
        result.IsMatch.Should().BeTrue();
        result.Matches.Should().ContainSingle(m => m.Identifier == "test_rule");

        // Mismatched expectedLength fails cleanly without disposing stream
        source.Position = 0;
        Func<Task> shortAct = async () => await client.ScanStreamAsync(
            source,
            expectedLength: payload.Length + 5,
            cancellationToken: TestContext.Current.CancellationToken);
        await shortAct.Should().ThrowAsync<InvalidDataException>();
        source.CanRead.Should().BeTrue();

        source.Position = 0;
        Func<Task> longAct = async () => await client.ScanStreamAsync(
            source,
            expectedLength: 4,
            cancellationToken: TestContext.Current.CancellationToken);
        await longAct.Should().ThrowAsync<InvalidDataException>();
        source.CanRead.Should().BeTrue();
    }

    [Fact]
    public async Task ErrorResponses_AreMappedToHttpRequestExceptionWithProblemDetailsAsync()
    {
        using var handler = new DelegateHttpMessageHandler((
            _,
            _) => Task.FromResult(
            new HttpResponseMessage(HttpStatusCode.RequestEntityTooLarge)
            {
                Content = new StringContent(
                    """{"title":"Payload too large.","status":413,"detail":"File exceeds 64 MiB limit."}""",
                    Encoding.UTF8,
                    "application/problem+json"),
            }));

        using var httpClient = new HttpClient(handler)
        {
            BaseAddress = new Uri("https://scanner.local"),
        };
        var client = new YaraXScannerClient(httpClient, new StaticOptionsMonitor(new YaraXClientOptions()));

        Func<Task> act = async () => await client.ScanBytesAsync(
            "data"u8.ToArray(),
            cancellationToken: TestContext.Current.CancellationToken);

        var ex = (await act.Should().ThrowAsync<HttpRequestException>()).Which;
        ex.StatusCode.Should().Be(HttpStatusCode.RequestEntityTooLarge);
        ex.Message.Should().Contain("Payload too large.");
        ex.Message.Should().Contain("File exceeds 64 MiB limit.");
    }

    [Fact]
    public void AddYaraXHttpClient_RegistersTypedClientAndBindsConfigurationAndBaseUrlAlias()
    {
        var config = new ConfigurationBuilder()
            .AddInMemoryCollection(
                new Dictionary<string, string?>(StringComparer.Ordinal)
                {
                    ["YaraXClient:BaseUrl"] = "https://yara-api.internal/sub",
                    ["YaraXClient:Timeout"] = "00:00:45",
                })
            .Build();

        var services = new ServiceCollection();
        services.AddYaraXHttpClient(config);

        using var provider = services.BuildServiceProvider();
        var options = provider.GetRequiredService<IOptions<YaraXClientOptions>>().Value;
        options.Url.Should().Be("https://yara-api.internal/sub");
        options.BaseUrl.Should().Be("https://yara-api.internal/sub");
        options.Timeout.Should().Be(TimeSpan.FromSeconds(45));

        var client = provider.GetRequiredService<IYaraXScannerClient>();
        client.Should().BeOfType<YaraXScannerClient>();
    }

    [Fact]
    public async Task RulesStatusReloadAndSyncMethods_SendExpectedRequestsAndDeserializeResponsesAsync()
    {
        var requests = new List<(HttpMethod Method, string Uri)>();
        using var handler = new DelegateHttpMessageHandler((
            request,
            _) =>
        {
            var pathAndQuery = request.RequestUri?.PathAndQuery ?? string.Empty;
            requests.Add((request.Method, pathAndQuery));

            if (pathAndQuery.StartsWith("/api/v1/yarax/rules/sync", StringComparison.Ordinal))
            {
                return Task.FromResult(
                    new HttpResponseMessage(HttpStatusCode.OK)
                    {
                        Content = new StringContent(
                            """{"updated":true,"reloaded":true,"package":"Extended","releaseTag":"20261129","compiledFilePath":"rules/yara-forge-extended.yrxc","ruleCount":10851,"assetSha256":"abc","compiledFileSha256":"def","syncedAtUtc":"2026-11-29T08:00:00Z","message":"ok"}""",
                            Encoding.UTF8,
                            "application/json"),
                    });
            }

            return Task.FromResult(
                new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new StringContent(
                        """{"version":3,"ruleCount":5081,"imports":["pe"],"loadedAtUtc":"2026-11-29T08:00:00Z","sourceDescription":"YARA Forge"}""",
                        Encoding.UTF8,
                        "application/json"),
                });
        });

        using var httpClient = new HttpClient(handler)
        {
            BaseAddress = new Uri("https://scanner.local"),
        };
        var client = new YaraXScannerClient(httpClient, new StaticOptionsMonitor(new YaraXClientOptions()));

        var status = await client.GetRulesStatusAsync(TestContext.Current.CancellationToken);
        status.Version.Should().Be(3);
        status.RuleCount.Should().Be(5081);

        var reloaded = await client.ReloadRulesAsync(TestContext.Current.CancellationToken);
        reloaded.Version.Should().Be(3);

        var synced = await client.SyncYaraForgeRulesAsync(
            YaraForgePackage.Extended,
            force: true,
            releaseTag: "20261129",
            cancellationToken: TestContext.Current.CancellationToken);
        synced.Updated.Should().BeTrue();
        synced.Package.Should().Be(YaraForgePackage.Extended);
        synced.RuleCount.Should().Be(10851);

        requests.Should()
            .Equal(
                (HttpMethod.Get, "/api/v1/yarax/rules/status"),
                (HttpMethod.Post, "/api/v1/yarax/rules/reload"),
                (HttpMethod.Post, "/api/v1/yarax/rules/sync?package=Extended&force=true&releaseTag=20261129"));
    }

    private sealed class StaticOptionsMonitor(YaraXClientOptions value)
        : IOptionsMonitor<YaraXClientOptions>
    {
        public YaraXClientOptions CurrentValue { get; } = value;

        public YaraXClientOptions Get(string? name) => CurrentValue;

        public IDisposable? OnChange(Action<YaraXClientOptions, string?> listener) => null;
    }

    private sealed class DelegateHttpMessageHandler(
        Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> handler)
        : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request,
            CancellationToken cancellationToken) =>
            handler?.Invoke(request, cancellationToken)
            ?? throw new InvalidOperationException("Handler delegate was null.");
    }
}
