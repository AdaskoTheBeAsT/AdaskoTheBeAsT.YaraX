using System;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using AdaskoTheBeAsT.YaraX.Contracts;
using AwesomeAssertions;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Reqnroll;
using Xunit;

#pragma warning disable IDISP003, IDISP006, IDISP013 // Reqnroll scenario manages Kestrel server across steps.

namespace AdaskoTheBeAsT.YaraX.Client.Http.IntegrationTest.Steps;

[Binding]
[Scope(Feature = "HttpClientIntegration")]
public sealed class HttpClientIntegrationSteps : IAsyncDisposable
{
    private const string ExpiredToken = "expired-token-v1";
    private const string ValidToken = "valid-token-v2";
    private const string InfectedMarker = "HTTP-CLIENT-INFECTED-MARKER";

    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web);

    private WebApplication? _kestrelApp;
    private string _baseUrl = string.Empty;
    private int _statusAttempts;
    private int _referenceAttempts;
    private int _forceRefreshCount;

    private YaraXRulesInfo? _rulesInfo;
    private YaraXRulesStatus? _rulesStatus;
    private YaraXRulesStatus? _reloadedStatus;
    private YaraForgeSyncResult? _syncResult;
    private YaraXScanResult? _bytesScanResult;
    private YaraXScanResult? _streamScanResult;
    private YaraXReferenceScanResult? _referenceScanResult;
    private bool _callerStreamRemainedOpen;
    private HttpRequestException? _problemException;

    [Given("a real Kestrel YARA-X REST endpoint requiring refreshed Bearer tokens")]
    public Task GivenKestrelRestEndpointWithBearerAuthAsync() =>
        StartKestrelServerAsync(requireBearerAuth: true, transientStatus503: false, failReferenceWith422: false);

    [Given(
        "a real Kestrel YARA-X REST endpoint with transient 503 on rules status and 422 ProblemDetails on reference scan")]
    public Task GivenKestrelRestEndpointWithFaultsAsync() =>
        StartKestrelServerAsync(requireBearerAuth: false, transientStatus503: true, failReferenceWith422: true);

    [When(
        "I execute GetRulesInfo, GetRulesStatus, ReloadRules, SyncYaraForgeRules, ScanBytes, ScanStream, and ScanReference via AddYaraXHttpClient")]
    public async Task WhenIExecuteAllHttpClientOperationsAsync()
    {
        var ct = TestContext.Current.CancellationToken;
        var tokenProvider = new RotatingTokenProvider(
            ExpiredToken,
            ValidToken,
            () => Interlocked.Increment(ref _forceRefreshCount));

        var services = new ServiceCollection();
        services.AddLogging();
        services.AddSingleton<IYaraXAccessTokenProvider>(tokenProvider);
        services.AddYaraXHttpClient(
            options =>
            {
                options.Url = _baseUrl;
                options.Authentication.Enabled = true;
            },
            resilience =>
            {
                resilience.Retry.Delay = TimeSpan.FromMilliseconds(20);
                resilience.Retry.UseJitter = false;
            });

        await using var provider = services.BuildServiceProvider();
        var client = provider.GetRequiredService<IYaraXScannerClient>();

        _rulesInfo = await client.GetRulesInfoAsync(ct);
        _rulesStatus = await client.GetRulesStatusAsync(ct);
        _reloadedStatus = await client.ReloadRulesAsync(ct);
        _syncResult = await client.SyncYaraForgeRulesAsync(
            package: YaraForgePackage.Extended,
            force: true,
            releaseTag: "20261207",
            cancellationToken: ct);

        _bytesScanResult = await client.ScanBytesAsync(
            Encoding.UTF8.GetBytes($"prefix-{InfectedMarker}-suffix"),
            new YaraXScanOptions
            {
                FastScan = true,
                TimeoutSeconds = 15,
            },
            ct);

        var streamBytes = Encoding.UTF8.GetBytes($"stream-{InfectedMarker}-payload");
        await using (var stream = new MemoryStream(streamBytes))
        {
            _streamScanResult = await client.ScanStreamAsync(
                stream,
                expectedLength: streamBytes.LongLength,
                options: new YaraXScanOptions
                {
                    IncludePatterns = false,
                },
                cancellationToken: ct);

            _callerStreamRemainedOpen = stream.CanRead && stream.Length == streamBytes.LongLength;
        }

        _referenceScanResult = await client.ScanReferenceAsync(
            new YaraXScanReferenceRequest
            {
                StoreName = "local-store",
                ObjectKey = "uploads/file.bin",
                ExpectedVersion = "v1",
            },
            ct);
    }

    [When("I call GetRulesStatusAsync and ScanReferenceAsync through AddYaraXHttpClient")]
    public async Task WhenICallFaultingHttpEndpointsAsync()
    {
        var ct = TestContext.Current.CancellationToken;
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddYaraXHttpClient(
            options => options.Url = _baseUrl,
            resilience =>
            {
                resilience.Retry.Delay = TimeSpan.FromMilliseconds(20);
                resilience.Retry.UseJitter = false;
            });

        await using var provider = services.BuildServiceProvider();
        var client = provider.GetRequiredService<IYaraXScannerClient>();

        _rulesStatus = await client.GetRulesStatusAsync(ct);

        try
        {
            await client.ScanReferenceAsync(
                new YaraXScanReferenceRequest
                {
                    StoreName = "local-store",
                    ObjectKey = "uploads/stale.bin",
                },
                ct);
        }
        catch (HttpRequestException ex)
        {
            _problemException = ex;
        }
    }

    [Then(
        "all responses deserialize accurately, the caller stream stays open, and token refresh recovers from an initial 401")]
    public void ThenAllHttpResponsesMatchExpectations()
    {
        Volatile.Read(ref _forceRefreshCount).Should().Be(1);
        _callerStreamRemainedOpen.Should().BeTrue();

        _rulesInfo.Should().NotBeNull();
        _rulesInfo.Version.Should().Be(4);
        _rulesInfo.RuleCount.Should().Be(1);

        _rulesStatus.Should().NotBeNull();
        _rulesStatus.Version.Should().Be(4);
        _rulesStatus.SourceDescription.Should().Be("kestrel-test-rules");

        _reloadedStatus.Should().NotBeNull();
        _reloadedStatus.Version.Should().Be(5);

        _syncResult.Should().NotBeNull();
        _syncResult.Updated.Should().BeTrue();
        _syncResult.Package.Should().Be(YaraForgePackage.Extended);
        _syncResult.ReleaseTag.Should().Be("20261207");

        _bytesScanResult.Should().NotBeNull();
        _bytesScanResult.IsMatch.Should().BeTrue();
        _bytesScanResult.Matches.Should().ContainSingle(m => m.Identifier == "http_marker_rule");

        _streamScanResult.Should().NotBeNull();
        _streamScanResult.IsMatch.Should().BeTrue();
        _streamScanResult.ScannedBytes.Should().BePositive();

        _referenceScanResult.Should().NotBeNull();
        _referenceScanResult.StoreName.Should().Be("local-store");
        _referenceScanResult.ObjectKey.Should().Be("uploads/file.bin");
        _referenceScanResult.ScannedVersion.Should().Be("v1");
        _referenceScanResult.ScanResult.IsMatch.Should().BeFalse();
    }

    [Then(
        "GetRulesStatusAsync succeeds after retry and ScanReferenceAsync throws HttpRequestException containing the ProblemDetails without retrying")]
    public void ThenRetryAndProblemDetailsBehaveAsExpected()
    {
        Volatile.Read(ref _statusAttempts).Should().Be(2);
        _rulesStatus.Should().NotBeNull();
        _rulesStatus.Version.Should().Be(4);

        Volatile.Read(ref _referenceAttempts).Should().Be(1);
        _problemException.Should().NotBeNull();
        _problemException.StatusCode.Should().Be(HttpStatusCode.UnprocessableEntity);
        _problemException.Message.Should().Contain("Version Mismatch");
        _problemException.Message.Should().Contain("Expected ETag does not match current object");
    }

    public async ValueTask DisposeAsync()
    {
        if (_kestrelApp is not null)
        {
            await _kestrelApp.StopAsync(CancellationToken.None);
            await _kestrelApp.DisposeAsync();
            _kestrelApp = null;
        }
    }

    private static bool IsAuthorized(
        HttpContext ctx,
        bool requireBearerAuth)
    {
        if (!requireBearerAuth)
        {
            return true;
        }

        return string.Equals(
            ctx.Request.Headers.Authorization.ToString(),
            $"Bearer {ValidToken}",
            StringComparison.Ordinal);
    }

    private static YaraXScanResult BuildScanResult(byte[] bytes)
    {
        var text = Encoding.UTF8.GetString(bytes);
        var isMatch = text.Contains(InfectedMarker, StringComparison.Ordinal);
        YaraXRuleMatch[] matches = [];
        if (isMatch)
        {
            matches =
            [
                new YaraXRuleMatch
                {
                    Identifier = "http_marker_rule",
                    Namespace = "default",
                    Tags = ["http"],
                },
            ];
        }

        return new YaraXScanResult
        {
            ScannedBytes = bytes.LongLength,
            DurationMilliseconds = 1.25,
            Matches = matches,
        };
    }

    private async Task StartKestrelServerAsync(
        bool requireBearerAuth,
        bool transientStatus503,
        bool failReferenceWith422)
    {
        var ct = TestContext.Current.CancellationToken;
        var builder = WebApplication.CreateBuilder();
        builder.Logging.ClearProviders();
        builder.WebHost.UseUrls("http://127.0.0.1:0");

        _kestrelApp = builder.Build();

        MapRulesEndpoints(_kestrelApp, requireBearerAuth, transientStatus503);
        MapScanEndpoints(_kestrelApp, requireBearerAuth, failReferenceWith422);

        await _kestrelApp.StartAsync(ct);

        var addresses = _kestrelApp.Services.GetRequiredService<IServer>()
            .Features.Get<IServerAddressesFeature>()!
            .Addresses;
        _baseUrl = addresses.First().TrimEnd('/');
    }

    private void MapRulesEndpoints(
        WebApplication app,
        bool requireBearerAuth,
        bool transientStatus503)
    {
        app.MapGet(
            "/api/v1/yarax/rules",
            (HttpContext ctx) => !IsAuthorized(ctx, requireBearerAuth)
                ? Results.Unauthorized()
                : Results.Json(
                    new YaraXRulesInfo
                    {
                        Version = 4,
                        RuleCount = 1,
                        LoadedAtUtc = DateTimeOffset.UtcNow,
                        Imports = ["pe"],
                        Rules =
                        [
                            new YaraXRuleInfo
                            {
                                Identifier = "http_marker_rule",
                                Namespace = "default",
                            },
                        ],
                    },
                    JsonOptions));

        app.MapGet(
            "/api/v1/yarax/rules/status",
            (HttpContext ctx) =>
            {
                if (!IsAuthorized(ctx, requireBearerAuth))
                {
                    return Results.Unauthorized();
                }

                var attempt = Interlocked.Increment(ref _statusAttempts);
                if (transientStatus503 && attempt == 1)
                {
                    return Results.StatusCode(StatusCodes.Status503ServiceUnavailable);
                }

                return Results.Json(
                    new YaraXRulesStatus
                    {
                        Version = 4,
                        RuleCount = 1,
                        LoadedAtUtc = DateTimeOffset.UtcNow,
                        SourceDescription = "kestrel-test-rules",
                    },
                    JsonOptions);
            });

        app.MapPost(
            "/api/v1/yarax/rules/reload",
            (HttpContext ctx) => !IsAuthorized(ctx, requireBearerAuth)
                ? Results.Unauthorized()
                : Results.Json(
                    new YaraXRulesStatus
                    {
                        Version = 5,
                        RuleCount = 1,
                        LoadedAtUtc = DateTimeOffset.UtcNow,
                        SourceDescription = "kestrel-reloaded",
                    },
                    JsonOptions));

        app.MapPost(
            "/api/v1/yarax/rules/sync",
            (
                HttpContext ctx,
                string? package,
                bool? force,
                string? releaseTag) =>
            {
                if (!IsAuthorized(ctx, requireBearerAuth))
                {
                    return Results.Unauthorized();
                }

                var parsedPackage = Enum.TryParse<YaraForgePackage>(package, ignoreCase: true, out var pkg)
                    ? pkg
                    : YaraForgePackage.Core;

                return Results.Json(
                    new YaraForgeSyncResult
                    {
                        Updated = force ?? false,
                        Reloaded = force ?? false,
                        Package = parsedPackage,
                        ReleaseTag = releaseTag ?? "latest",
                        CompiledFilePath = "yara-forge-extended.yrxc",
                        AssetSha256 = "abc123",
                        CompiledFileSha256 = "def456",
                        RuleCount = 100,
                        SyncedAtUtc = DateTimeOffset.UtcNow,
                    },
                    JsonOptions);
            });
    }

    private void MapScanEndpoints(
        WebApplication app,
        bool requireBearerAuth,
        bool failReferenceWith422)
    {
        app.MapPost(
            "/api/v1/yarax/scan/bytes",
            async (HttpContext ctx) =>
            {
                if (!IsAuthorized(ctx, requireBearerAuth))
                {
                    return Results.Unauthorized();
                }

                var body = await JsonSerializer.DeserializeAsync<YaraXScanBytesRequest>(
                    ctx.Request.Body,
                    JsonOptions,
                    ctx.RequestAborted);
                return Results.Json(BuildScanResult(body?.Data ?? []), JsonOptions);
            });

        app.MapPost(
            "/api/v1/yarax/scan",
            async (HttpContext ctx) =>
            {
                if (!IsAuthorized(ctx, requireBearerAuth))
                {
                    return Results.Unauthorized();
                }

                await using var ms = new MemoryStream();
                await ctx.Request.Body.CopyToAsync(ms, ctx.RequestAborted);
                return Results.Json(BuildScanResult(ms.ToArray()), JsonOptions);
            });

        app.MapPost(
            "/api/v1/yarax/scan/reference",
            async (HttpContext ctx) =>
            {
                if (!IsAuthorized(ctx, requireBearerAuth))
                {
                    return Results.Unauthorized();
                }

                Interlocked.Increment(ref _referenceAttempts);
                if (failReferenceWith422)
                {
                    return Results.Problem(
                        detail: "Expected ETag does not match current object",
                        statusCode: StatusCodes.Status422UnprocessableEntity,
                        title: "Version Mismatch");
                }

                var req = await JsonSerializer.DeserializeAsync<YaraXScanReferenceRequest>(
                    ctx.Request.Body,
                    JsonOptions,
                    ctx.RequestAborted);
                return Results.Json(
                    new YaraXReferenceScanResult
                    {
                        StoreName = req!.StoreName,
                        ObjectKey = req.ObjectKey,
                        ScannedVersion = req.ExpectedVersion ?? "v1",
                        RulesVersion = 5,
                        ScanResult = BuildScanResult("clean reference payload"u8.ToArray()),
                    },
                    JsonOptions);
            });
    }

    private sealed class RotatingTokenProvider(
        string initialToken,
        string refreshedToken,
        Action onForceRefresh) : IYaraXAccessTokenProvider
    {
        private volatile string _currentToken = initialToken;

        public ValueTask<string> GetAccessTokenAsync(
            bool forceRefresh = false,
            CancellationToken cancellationToken = default)
        {
            if (forceRefresh)
            {
                onForceRefresh?.Invoke();
                _currentToken = refreshedToken;
            }

            return ValueTask.FromResult(_currentToken);
        }
    }
}
