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

        var defaultObjectUri = client.BuildScanStreamUri(new YaraXScanOptions());
        defaultObjectUri.Should().Be(new Uri("https://yara.example/api/v1/yarax/scan"));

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

    [Fact]
    public async Task ScanReferenceAsync_PostsJsonRequestAndDeserializesReferenceResultAsync()
    {
        Uri? capturedUri = null;
        string? capturedBody = null;
        string? capturedContentType = null;

        using var handler = new DelegateHttpMessageHandler(async (
            request,
            cancellationToken) =>
        {
            capturedUri = request.RequestUri;
            capturedContentType = request.Content?.Headers.ContentType?.MediaType;
            capturedBody = request.Content is not null
                ? await request.Content.ReadAsStringAsync(cancellationToken)
                : null;

            var referenceResult = new YaraXReferenceScanResult
            {
                StoreName = "staging-mount",
                ObjectKey = "2026/sample.bin",
                ScannedVersion = "256:638800000000000000",
                RulesVersion = 7,
                ScanResult = new YaraXScanResult
                {
                    ScannedBytes = 256,
                    DurationMilliseconds = 1.4,
                    Matches =
                    [
                        new YaraXRuleMatch
                        {
                            Identifier = "SmokeRule",
                            Namespace = "default",
                        },
                    ],
                },
            };

            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(
                    JsonSerializer.Serialize(referenceResult),
                    Encoding.UTF8,
                    "application/json"),
            };
        });

        using var httpClient = new HttpClient(handler)
        {
            BaseAddress = new Uri("https://scanner.local/sub/"),
        };
        var client = new YaraXScannerClient(httpClient, new StaticOptionsMonitor(new YaraXClientOptions()));

        var response = await client.ScanReferenceAsync(
            new YaraXScanReferenceRequest
            {
                StoreName = "staging-mount",
                ObjectKey = "2026/sample.bin",
                ExpectedVersion = "256:638800000000000000",
                ExpectedLength = 256,
                Options = new YaraXScanOptions
                {
                    FastScan = true,
                },
            },
            TestContext.Current.CancellationToken);

        capturedUri.Should().Be(new Uri("https://scanner.local/sub/api/v1/yarax/scan/reference"));
        capturedContentType.Should().Be("application/json");
        capturedBody.Should().Contain("staging-mount");
        capturedBody.Should().Contain("2026/sample.bin");
        response.StoreName.Should().Be("staging-mount");
        response.ObjectKey.Should().Be("2026/sample.bin");
        response.ScannedVersion.Should().Be("256:638800000000000000");
        response.RulesVersion.Should().Be(7);
        response.ScanResult.IsMatch.Should().BeTrue();
        response.ScanResult.Matches.Should().ContainSingle().Which.Identifier.Should().Be("SmokeRule");

        Func<Task> nullAct = async () => await client.ScanReferenceAsync(null!, TestContext.Current.CancellationToken);
        await nullAct.Should().ThrowAsync<ArgumentNullException>();
    }

    [Fact]
    public async Task ErrorResponses_WithNonJsonBody_FallBackToStatusAndRawBodyAsync()
    {
        using var handler = new DelegateHttpMessageHandler((
            _,
            _) => Task.FromResult(
            new HttpResponseMessage(HttpStatusCode.BadGateway)
            {
                Content = new StringContent("<html>Bad Gateway</html>", Encoding.UTF8, "text/html"),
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
        ex.StatusCode.Should().Be(HttpStatusCode.BadGateway);
        ex.Message.Should().Contain("502");
    }

    [Fact]
    public void AddYaraXHttpClient_SupportsNamedSectionDirectSectionAndRejectsInvalidUrl()
    {
        var config = new ConfigurationBuilder()
            .AddInMemoryCollection(
                new Dictionary<string, string?>(StringComparer.Ordinal)
                {
                    ["CustomYara:Url"] = "https://custom.example/api",
                })
            .Build();

        var namedServices = new ServiceCollection();
        namedServices.AddYaraXHttpClient("CustomYara", config);
        using var namedProvider = namedServices.BuildServiceProvider();
        namedProvider.GetRequiredService<IOptions<YaraXClientOptions>>()
            .Value.Url
            .Should()
            .Be("https://custom.example/api");

        var sectionServices = new ServiceCollection();
        sectionServices.AddYaraXHttpClient(config.GetSection("CustomYara"));
        using var sectionProvider = sectionServices.BuildServiceProvider();
        sectionProvider.GetRequiredService<IOptions<YaraXClientOptions>>()
            .Value.Url
            .Should()
            .Be("https://custom.example/api");

        var emptyConfig = new ConfigurationBuilder().Build();
        var emptyServices = new ServiceCollection();
        emptyServices.AddYaraXHttpClient(emptyConfig);
        using var emptyProvider = emptyServices.BuildServiceProvider();
        emptyProvider.GetRequiredService<IOptions<YaraXClientOptions>>().Value.Url.Should().BeEmpty();

        var invalidServices = new ServiceCollection();
        invalidServices.AddYaraXHttpClient(options => options.Url = "ftp://invalid.example");
        using var invalidProvider = invalidServices.BuildServiceProvider();
        using var httpClient = new HttpClient();
        var act = () => YaraXClientServiceCollectionExtensions.ConfigureHttpClient(invalidProvider, httpClient);
        act.Should().Throw<InvalidOperationException>().WithMessage("*HTTP/HTTPS*");
    }

    [Fact]
    public async Task NonDisposingStreamContent_CoversSeekableNonSeekableLengthAndCopyToAsync()
    {
        var data = "0123456789"u8.ToArray();

        await using var seekable = new MemoryStream(data)
        {
            Position = 3,
        };
        using var contentWithoutExpected = new NonDisposingStreamContent(seekable, expectedLength: null);
        contentWithoutExpected.CanReplay.Should().BeTrue();
        contentWithoutExpected.KnownLength.Should().Be(7);
        contentWithoutExpected.Headers.ContentLength.Should().Be(7);
        await contentWithoutExpected.LoadIntoBufferAsync(TestContext.Current.CancellationToken);

        await using var dest = new MemoryStream();
        await contentWithoutExpected.CopyToAsync(dest, TestContext.Current.CancellationToken);
        dest.ToArray().Should().Equal("3456789"u8.ToArray());

        // Exercise TryComputeLength directly across all branches (expectedLength, seekable, past-end, non-seekable)
        const System.Reflection.BindingFlags nonPublicDeclaredInstance =
            System.Reflection.BindingFlags.NonPublic
            | System.Reflection.BindingFlags.Instance
            | System.Reflection.BindingFlags.DeclaredOnly;
        var tryComputeLength = typeof(NonDisposingStreamContent).GetMethod(
            "TryComputeLength",
            nonPublicDeclaredInstance,
            [typeof(long).MakeByRefType()])!;
        var serialize2Arg = typeof(NonDisposingStreamContent).GetMethod(
            "SerializeToStreamAsync",
            System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic,
            [typeof(Stream), typeof(TransportContext)])!;

        object?[] seekableArgs = [0L];
        ((bool)tryComputeLength.Invoke(contentWithoutExpected, seekableArgs)!).Should().BeTrue();
        ((long)seekableArgs[0]!).Should().Be(7);

        // Exercise 2-arg SerializeToStreamAsync(Stream, TransportContext?)
        await using var seekableLegacy = new MemoryStream(data)
        {
            Position = 3,
        };
        using var legacyContent = new NonDisposingStreamContent(seekableLegacy, expectedLength: null);
        await using var destLegacy = new MemoryStream();
        await (Task)serialize2Arg.Invoke(legacyContent, [destLegacy, null])!;
        destLegacy.ToArray().Should().Equal("3456789"u8.ToArray());

        // Exercise TryComputeLength when _expectedLength is specified
        await using var seekableExpected = new MemoryStream(data);
        using var contentWithExpected = new NonDisposingStreamContent(seekableExpected, expectedLength: 10);
        object?[] expectedArgs = [0L];
        ((bool)tryComputeLength.Invoke(contentWithExpected, expectedArgs)!).Should().BeTrue();
        ((long)expectedArgs[0]!).Should().Be(10);

        // Exercise negative remaining (Position > Length) on seekable stream
        await using var positionedPastEnd = new MemoryStream(data)
        {
            Position = 20,
        };
        using var pastEndContent = new NonDisposingStreamContent(positionedPastEnd, expectedLength: null);
        pastEndContent.KnownLength.Should().BeNull();
        object?[] pastEndArgs = [0L];
        ((bool)tryComputeLength.Invoke(pastEndContent, pastEndArgs)!).Should().BeFalse();

        // Exercise non-seekable stream KnownLength and TryComputeLength -> false
        await using var nonSeekable = new NonSeekableMemoryStream(data);
        using var nonSeekableContent = new NonDisposingStreamContent(nonSeekable, expectedLength: null);
        nonSeekableContent.CanReplay.Should().BeFalse();
        nonSeekableContent.KnownLength.Should().BeNull();
        await nonSeekableContent.LoadIntoBufferAsync(TestContext.Current.CancellationToken);
        nonSeekableContent.Headers.ContentLength.Should().Be(data.Length);

        // Cover YaraXRuleProfilingInfo contract defaults
        var profiling = new YaraXRuleProfilingInfo();
        profiling.Namespace.Should().BeEmpty();
        profiling.RuleName.Should().BeEmpty();
    }

    [Fact]
    public void YaraXHttpRequestOptions_CoversNullMethodsAndAllContentKinds()
    {
        YaraXHttpRequestOptions.CanSafelyRetry(request: null, maxRetryableContentBytes: 1024).Should().BeFalse();
        YaraXHttpRequestOptions.CanSafelyReplayContent(request: null, maxRetryableContentBytes: 1024)
            .Should()
            .BeFalse();

        using var postRequest = new HttpRequestMessage(HttpMethod.Post, "https://yara.example/scan");
        YaraXHttpRequestOptions.CanSafelyRetry(postRequest, maxRetryableContentBytes: 1024).Should().BeFalse();

        using var getRequest = new HttpRequestMessage(HttpMethod.Get, "https://yara.example/rules");
        YaraXHttpRequestOptions.CanSafelyRetry(getRequest, maxRetryableContentBytes: 1024).Should().BeTrue();

        using var headRequest = new HttpRequestMessage(HttpMethod.Head, "https://yara.example/rules");
        YaraXHttpRequestOptions.CanSafelyRetry(headRequest, maxRetryableContentBytes: 1024).Should().BeTrue();

        using var optionsRequest = new HttpRequestMessage(HttpMethod.Options, "https://yara.example/rules");
        YaraXHttpRequestOptions.CanSafelyRetry(optionsRequest, maxRetryableContentBytes: 1024).Should().BeTrue();

        using var streamForRequest = new MemoryStream("abc"u8.ToArray());
        using var streamContentRequest = new HttpRequestMessage(HttpMethod.Get, "https://yara.example/scan")
        {
            Content = new StreamContent(streamForRequest),
        };
        YaraXHttpRequestOptions.CanSafelyReplayContent(streamContentRequest, maxRetryableContentBytes: 1024)
            .Should()
            .BeFalse();

        using var smallStringRequest = new HttpRequestMessage(HttpMethod.Get, "https://yara.example/scan")
        {
            Content = new StringContent("abc", Encoding.UTF8, "text/plain"),
        };
        YaraXHttpRequestOptions.CanSafelyReplayContent(smallStringRequest, maxRetryableContentBytes: 1024)
            .Should()
            .BeTrue();
        YaraXHttpRequestOptions.CanSafelyReplayContent(smallStringRequest, maxRetryableContentBytes: 1)
            .Should()
            .BeFalse();

        using var multipartRequest = new HttpRequestMessage(HttpMethod.Get, "https://yara.example/scan")
        {
            Content = new MultipartContent(),
        };
        YaraXHttpRequestOptions.CanSafelyReplayContent(multipartRequest, maxRetryableContentBytes: 1024)
            .Should()
            .BeFalse();
    }

    private sealed class NonSeekableMemoryStream(byte[] data) : Stream
    {
        private int _index;

        public override bool CanRead => true;

        public override bool CanSeek => false;

        public override bool CanWrite => false;

        public override long Length => throw new NotSupportedException();

        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }

        public override void Flush()
        {
        }

        public override int Read(
            byte[] buffer,
            int offset,
            int count)
        {
            var remaining = data.Length - _index;
            if (remaining <= 0)
            {
                return 0;
            }

            var toCopy = Math.Min(count, remaining);
            Buffer.BlockCopy(data, _index, buffer, offset, toCopy);
            _index += toCopy;
            return toCopy;
        }

        public override long Seek(
            long offset,
            SeekOrigin origin) =>
            throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

        public override void Write(
            byte[] buffer,
            int offset,
            int count) =>
            throw new NotSupportedException();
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
