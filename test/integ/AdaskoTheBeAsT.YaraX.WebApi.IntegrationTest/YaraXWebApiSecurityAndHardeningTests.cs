using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;
using AdaskoTheBeAsT.Interop.Execution;
using AdaskoTheBeAsT.YaraX.Contracts;
using AdaskoTheBeAsT.YaraX.Interop;
using AdaskoTheBeAsT.YaraX.WebApi.IntegrationTest.Support;
using AdaskoTheBeAsT.YaraX.WebApi.Middleware;
using Alba;
using AwesomeAssertions;
using Microsoft.AspNetCore.Hosting;
using Microsoft.Extensions.Caching.Distributed;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using OpenTelemetry.Metrics;
using OpenTelemetry.Trace;
using Xunit;

#pragma warning disable IDISP003, SCS0018, SEC0116 // Tests manage AlbaHost and isolated temp directories.

namespace AdaskoTheBeAsT.YaraX.WebApi.IntegrationTest;

public sealed class YaraXWebApiSecurityAndHardeningTests
{
    [Fact]
    public Task Production_AuthenticationDisabled_ThrowsInvalidOperationExceptionOnStartupAsync()
    {
        Func<Task> act = async () =>
        {
            await using var host = await AlbaHost.For<Program>(builder =>
            {
                builder.UseEnvironment("Production");
                builder.UseSetting("AllowedHosts", "*");
                builder.UseSetting("Authentication:Enabled", "false");
                builder.UseSetting("Https:EnableHsts", "false");
                builder.UseSetting("Https:EnableHttpsRedirection", "false");
            });
        };

        return act.Should()
            .ThrowAsync<InvalidOperationException>()
            .WithMessage("*Authentication:Enabled=false*Development*");
    }

    [Fact]
    public Task Production_AuthenticationEnabledWithoutAzureAdConfig_FailsStartupValidationAsync()
    {
        Func<Task> act = async () =>
        {
            await using var host = await AlbaHost.For<Program>(builder =>
            {
                builder.UseEnvironment("Production");
                builder.UseSetting("AllowedHosts", "*");
                builder.UseSetting("Authentication:Enabled", "true");
                builder.UseSetting("AzureAd:TenantId", string.Empty);
                builder.UseSetting("AzureAd:ClientId", string.Empty);
                builder.UseSetting("Https:EnableHsts", "false");
                builder.UseSetting("Https:EnableHttpsRedirection", "false");
            });
        };

        return act.Should().ThrowAsync<OptionsValidationException>();
    }

    [Fact]
    public Task Cors_WildcardOriginWithCredentials_FailsStartupValidationAsync()
    {
        Func<Task> act = async () =>
        {
            await using var host = await AlbaHost.For<Program>(builder =>
            {
                builder.UseSetting("Cors:Enabled", "true");
                builder.UseSetting("Cors:AllowedOrigins:0", "*");
                builder.UseSetting("Cors:AllowCredentials", "true");
            });
        };

        return act.Should().ThrowAsync<InvalidOperationException>().WithMessage("*CORS*");
    }

    [Fact]
    public async Task Production_MicrosoftIdentityWebJwtAuth_EnforcesTokensRolesScopesTenantAndClientAllowlistAsync()
    {
        using var tokenFactory = new TestJwtTokenFactory();
        await using var host = await CreateProductionAuthHostAsync(
            tokenFactory,
            extraConfig: new Dictionary<string, string?>(StringComparer.Ordinal)
            {
                ["AzureAd:AllowedClientIds:0"] = "approved-client-app",
                ["OpenApi:Enabled"] = "true",
                ["OpenApi:RequireAuthorization"] = "true",
                ["Authentication:EnableTokenBlacklist"] = "true",
            });

        // 1. Health probes remain anonymous with minimal plain-text response
        var live = await host.Scenario(s =>
        {
            s.Get.Url("/health/live");
            s.StatusCodeShouldBeOk();
        });
        (await live.ReadAsTextAsync()).Should().Be("Healthy");

        var ready = await host.Scenario(s =>
        {
            s.Get.Url("/health/ready");
            s.StatusCodeShouldBeOk();
        });
        (await ready.ReadAsTextAsync()).Should().Be("Healthy");

        // 2. Missing bearer token -> 401 RFC 9457 ProblemDetails with traceId & correlationId
        var unauth = await host.Scenario(s =>
        {
            s.Get.Url("/api/v1/yarax/rules");
            s.StatusCodeShouldBe(401);
        });
        await AssertProblemDetailsHasCorrelationAndTraceAsync(unauth);

        // 3. Unmapped root '/' is fail-closed -> 401 when unauthenticated
        await host.Scenario(s =>
        {
            s.Get.Url("/");
            s.StatusCodeShouldBe(401);
        });

        // 4. Expired token -> 401
        var expiredToken = tokenFactory.CreateToken(
            azp: "approved-client-app",
            roles: ["YaraX.Scan"],
            lifetime: TimeSpan.FromMinutes(-10));
        await host.Scenario(s =>
        {
            s.Get.Url("/api/v1/yarax/rules");
            s.WithRequestHeader("Authorization", $"Bearer {expiredToken}");
            s.StatusCodeShouldBe(401);
        });

        // 5. Wrong audience -> 401
        var wrongAudienceToken = tokenFactory.CreateToken(
            audience: "api://some-other-api",
            azp: "approved-client-app",
            roles: ["YaraX.Scan"]);
        await host.Scenario(s =>
        {
            s.Get.Url("/api/v1/yarax/rules");
            s.WithRequestHeader("Authorization", $"Bearer {wrongAudienceToken}");
            s.StatusCodeShouldBe(401);
        });

        // 6. Wrong tenant (tid) -> 401
        var wrongTenantToken = tokenFactory.CreateToken(
            tenantId: "99999999-9999-9999-9999-999999999999",
            azp: "approved-client-app",
            roles: ["YaraX.Scan"]);
        await host.Scenario(s =>
        {
            s.Get.Url("/api/v1/yarax/rules");
            s.WithRequestHeader("Authorization", $"Bearer {wrongTenantToken}");
            s.StatusCodeShouldBe(401);
        });

        // 7. Disallowed caller app (azp not in AllowedClientIds) -> 401
        var disallowedClientToken = tokenFactory.CreateToken(
            azp: "rogue-client-app",
            roles: ["YaraX.Scan"]);
        await host.Scenario(s =>
        {
            s.Get.Url("/api/v1/yarax/rules");
            s.WithRequestHeader("Authorization", $"Bearer {disallowedClientToken}");
            s.StatusCodeShouldBe(401);
        });

        // 8. Valid YaraX.Scan role token succeeds on scan/rules/OpenAPI, gets 403 on admin routes
        var scanToken = tokenFactory.CreateToken(
            azp: "approved-client-app",
            roles: ["YaraX.Scan"]);
        await host.Scenario(s =>
        {
            s.Get.Url("/api/v1/yarax/rules");
            s.WithRequestHeader("Authorization", $"Bearer {scanToken}");
            s.StatusCodeShouldBeOk();
        });

        var scanResult = await host.Scenario(s =>
        {
            s.Post.Url("/api/v1/yarax/scan");
            s.ByteArray(Encoding.UTF8.GetBytes(YaraXWebApiTestSupport.SmokeMarker));
            s.WithRequestHeader("Content-Type", "application/octet-stream");
            s.WithRequestHeader("Authorization", $"Bearer {scanToken}");
            s.StatusCodeShouldBeOk();
        });
        var parsedScan = JsonSerializer.Deserialize(
            await scanResult.ReadAsBytesAsync(),
            YaraXJsonSerializerContext.Default.YaraXScanResult);
        parsedScan!.IsMatch.Should().BeTrue();

        // OpenAPI protected behind auth: anonymous -> 401, YaraX.Scan -> 200 with Bearer security scheme
        await host.Scenario(s =>
        {
            s.Get.Url("/openapi/v1.json");
            s.StatusCodeShouldBe(401);
        });
        var openApiDoc = await host.Scenario(s =>
        {
            s.Get.Url("/openapi/v1.json");
            s.WithRequestHeader("Authorization", $"Bearer {scanToken}");
            s.StatusCodeShouldBeOk();
        });
        (await openApiDoc.ReadAsTextAsync()).Should().Contain("Bearer");

        // YaraX.Scan calling admin endpoints -> 403 ProblemDetails
        foreach (var (method, url) in new[]
                 {
                     ("POST", "/api/v1/yarax/rules/reload"),
                     ("POST", "/api/v1/yarax/rules/sync?package=Core"),
                     ("GET", "/api/v1/diagnostics"),
                 })
        {
            var forbidden = await host.Scenario(s =>
            {
                if (string.Equals(method, "POST", StringComparison.Ordinal))
                {
                    s.Post.Url(url);
                }
                else
                {
                    s.Get.Url(url);
                }

                s.WithRequestHeader("Authorization", $"Bearer {scanToken}");
                s.StatusCodeShouldBe(403);
            });
            await AssertProblemDetailsHasCorrelationAndTraceAsync(forbidden);
        }

        // 9. Delegated scope (scp: YaraX.Scan) also satisfies YaraXScan policy
        var delegatedScopeToken = tokenFactory.CreateToken(
            azp: "approved-client-app",
            idtyp: "user",
            scope: "YaraX.Scan");
        await host.Scenario(s =>
        {
            s.Get.Url("/api/v1/yarax/rules/status");
            s.WithRequestHeader("Authorization", $"Bearer {delegatedScopeToken}");
            s.StatusCodeShouldBeOk();
        });

        // 10. Valid YaraX.Admin token succeeds on admin endpoints
        var adminToken = tokenFactory.CreateToken(
            azp: "approved-client-app",
            roles: ["YaraX.Admin"]);
        await host.Scenario(s =>
        {
            s.Get.Url("/api/v1/diagnostics");
            s.WithRequestHeader("Authorization", $"Bearer {adminToken}");
            s.StatusCodeShouldBeOk();
        });
        await host.Scenario(s =>
        {
            s.Post.Url("/api/v1/yarax/rules/reload");
            s.WithRequestHeader("Authorization", $"Bearer {adminToken}");
            s.StatusCodeShouldBeOk();
        });

        // 11. Token revocation blacklist rejects revoked jti with 401
        const string revokedJti = "revoked-jti-42";
        var cache = host.Services.GetRequiredService<IDistributedCache>();
        await cache.SetStringAsync(
            TokenBlacklistMiddleware.ComputeRevocationCacheKey(revokedJti),
            "1",
            TestContext.Current.CancellationToken);

        var revokedToken = tokenFactory.CreateToken(
            azp: "approved-client-app",
            roles: ["YaraX.Scan"],
            jti: revokedJti);
        await host.Scenario(s =>
        {
            s.Get.Url("/api/v1/yarax/rules");
            s.WithRequestHeader("Authorization", $"Bearer {revokedToken}");
            s.StatusCodeShouldBe(401);
        });
    }

    [Fact]
    public async Task
        DevelopmentNoAuthMode_EnforcesSecurityHeadersValidationContentTypeJsonCapCorrelationAndRateLimitsAsync()
    {
        await using var host = await AlbaHost.For<Program>(builder =>
        {
            builder.UseSetting("YaraXConfiguration:ScanTimeoutSeconds", "15");
            builder.UseSetting("YaraXConfiguration:MaxMatchesPerPattern", "50");
            builder.UseSetting("YaraXConfiguration:MaxInMemoryScanBytes", "4096");
            builder.UseSetting("YaraXConfiguration:MaxJsonScanBytes", "256");
            builder.UseSetting("YaraXConfiguration:YaraForge:AllowOnDemandSync", "true");
            builder.UseSetting("RateLimiter:Admin:PermitLimit", "3");
            builder.UseSetting("RateLimiter:Admin:WindowSeconds", "60");
            builder.UseSetting("RateLimiter:Admin:QueueLimit", "0");
        });

        // 1. Security headers + no-cache + valid X-Correlation-ID echoed back (no HSTS in plain HTTP Dev mode, no Server header)
        var rulesResponse = await host.Scenario(s =>
        {
            s.Get.Url("/api/v1/yarax/rules");
            s.WithRequestHeader("X-Correlation-ID", "corr-123.abc_9");
            s.StatusCodeShouldBeOk();
        });
        var headers = rulesResponse.Context.Response.Headers;
        headers.XContentTypeOptions.ToString().Should().Be("nosniff");
        headers.XFrameOptions.ToString().Should().Be("DENY");
        headers["Referrer-Policy"].ToString().Should().Be("no-referrer");
        headers.ContentSecurityPolicy.ToString().Should().Contain("default-src 'none'");
        headers["Cross-Origin-Resource-Policy"].ToString().Should().Be("same-origin");
        headers.CacheControl.ToString().Should().Be("no-store");
        headers.Pragma.ToString().Should().Be("no-cache");
        headers["X-Correlation-ID"].ToString().Should().Be("corr-123.abc_9");
        headers.Should().NotContainKey("Server");
        headers.Should().NotContainKey("Strict-Transport-Security");

        // 2. Invalid X-Correlation-ID (spaces / injection attempt) replaced with a safe GUID
        var badCorrResponse = await host.Scenario(s =>
        {
            s.Get.Url("/api/v1/yarax/rules");
            s.WithRequestHeader("X-Correlation-ID", "bad value; injected=1");
            s.StatusCodeShouldBeOk();
        });
        var replacedCorr = badCorrResponse.Context.Response.Headers["X-Correlation-ID"].ToString();
        replacedCorr.Should().NotBe("bad value; injected=1");
        Guid.TryParse(replacedCorr, out _).Should().BeTrue();

        // 3. Oversized timeoutSeconds & maxMatchesPerPattern rejected with 400
        await host.Scenario(s =>
        {
            s.Post.Url("/api/v1/yarax/scan?timeoutSeconds=999999");
            s.ByteArray("abc"u8.ToArray());
            s.WithRequestHeader("Content-Type", "application/octet-stream");
            s.StatusCodeShouldBe(400);
        });
        await host.Scenario(s =>
        {
            s.Post.Url("/api/v1/yarax/scan?maxMatchesPerPattern=999999");
            s.ByteArray("abc"u8.ToArray());
            s.WithRequestHeader("Content-Type", "application/octet-stream");
            s.StatusCodeShouldBe(400);
        });

        // 4. Wrong Content-Type -> 415 ProblemDetails
        await host.Scenario(s =>
        {
            s.Post.Text("hello").ToUrl("/api/v1/yarax/scan");
            s.WithRequestHeader("Content-Type", "text/plain");
            s.StatusCodeShouldBe(415);
        });
        await host.Scenario(s =>
        {
            s.Post.Text("{}").ToUrl("/api/v1/yarax/scan/bytes");
            s.WithRequestHeader("Content-Type", "text/plain");
            s.StatusCodeShouldBe(415);
        });

        // 5. Unknown JSON property -> 400 ProblemDetails (JsonUnmappedMemberHandling.Disallow)
        await host.Scenario(s =>
        {
            s.Post.Text("""{"data":"YWJj","unexpectedField":true}""").ToUrl("/api/v1/yarax/scan/bytes");
            s.WithRequestHeader("Content-Type", "application/json");
            s.StatusCodeShouldBe(400);
        });

        // 6. JSON /scan/bytes payload exceeding MaxJsonScanBytes (256) -> 413 ProblemDetails
        var oversizedJsonPayload = JsonSerializer.Serialize(
            new YaraXScanBytesRequest
            {
                Data = new byte[512],
            },
            YaraXJsonSerializerContext.Default.YaraXScanBytesRequest);
        await host.Scenario(s =>
        {
            s.Post.Text(oversizedJsonPayload).ToUrl("/api/v1/yarax/scan/bytes");
            s.WithRequestHeader("Content-Type", "application/json");
            s.StatusCodeShouldBe(413);
        });

        // 7. Invalid releaseTag (../foo) and invalid package (<script>) -> 400 without echoing untrusted input
        var badTag = await host.Scenario(s =>
        {
            s.Post.Url("/api/v1/yarax/rules/sync?releaseTag=../foo");
            s.StatusCodeShouldBe(400);
        });
        (await badTag.ReadAsTextAsync()).Should().NotContain("../foo");

        var badPkg = await host.Scenario(s =>
        {
            s.Post.Url("/api/v1/yarax/rules/sync?package=EvilPayload123");
            s.StatusCodeShouldBe(400);
        });
        var badPkgText = await badPkg.ReadAsTextAsync();
        badPkgText.Should().NotContain("EvilPayload123");
        badPkgText.Should().Contain("Core, Extended, or Full");

        // 8. Admin rate limit (PermitLimit = 3; calls 1 & 2 above + 1 more = 3, 4th -> 429 with Retry-After)
        await host.Scenario(s =>
        {
            s.Get.Url("/api/v1/diagnostics");
            s.StatusCodeShouldBeOk();
        });
        var throttled = await host.Scenario(s =>
        {
            s.Get.Url("/api/v1/diagnostics");
            s.StatusCodeShouldBe(429);
        });
        throttled.Context.Response.Headers.Should().ContainKey("Retry-After");
        await AssertProblemDetailsHasCorrelationAndTraceAsync(throttled);
    }

    [Fact]
    public async Task StagingBudgetExhausted_Returns503ProblemDetailsWithRetryAfterHeaderAsync()
    {
        await using var host = await AlbaHost.For<Program>(builder =>
        {
            builder.UseSetting("YaraXConfiguration:MaxFileBytes", "4096");
            builder.UseSetting("YaraXConfiguration:MaxInMemoryScanBytes", "2048");
            builder.UseSetting("YaraXConfiguration:MaxJsonScanBytes", "1024");
            builder.UseSetting("YaraXConfiguration:SpoolBudgetBytes", "1024");
            builder.UseSetting("YaraXConfiguration:MaxConcurrentSpools", "1");
        });

        // Reserve the entire staging budget to simulate concurrent saturation
        var gate = host.Services.GetRequiredService<YaraXSpoolAdmissionGate>();
        using (gate.Acquire(1024))
        {
            var busy = await host.Scenario(s =>
            {
                s.Post.Url("/api/v1/yarax/scan");
                s.ByteArray("payload"u8.ToArray());
                s.WithRequestHeader("Content-Type", "application/octet-stream");
                s.StatusCodeShouldBe(503);
            });
            busy.Context.Response.Headers.Should().ContainKey("Retry-After");
            await AssertProblemDetailsHasCorrelationAndTraceAsync(busy);
        }

        // After lease release, scanning succeeds again
        await host.Scenario(s =>
        {
            s.Post.Url("/api/v1/yarax/scan");
            s.ByteArray("payload"u8.ToArray());
            s.WithRequestHeader("Content-Type", "application/octet-stream");
            s.StatusCodeShouldBeOk();
        });
    }

    [Fact]
    public async Task OpenTelemetry_DisabledVsEnabledWithInMemoryExporter_EmitsSafeSpansAndMetricsAsync()
    {
        // 1. Disabled by default: TracerProvider & MeterProvider are not registered
        await using (var disabledHost = await AlbaHost.For<Program>())
        {
            disabledHost.Services.GetService<TracerProvider>().Should().BeNull();
            disabledHost.Services.GetService<MeterProvider>().Should().BeNull();
        }

        // 2. Enabled with InMemory exporters: emits yarax.scan.stream span & yarax.scans.total metric, excludes /health/live
        var exportedActivities = new List<Activity>();
        var exportedMetrics = new List<Metric>();

        await using var enabledHost = await AlbaHost.For<Program>(builder =>
        {
            builder.UseSetting("OpenTelemetry:Enabled", "true");
            builder.UseSetting("OpenTelemetry:SamplingRatio", "1.0");
            builder.ConfigureServices(services =>
            {
                services.ConfigureOpenTelemetryTracerProvider((
                    _,
                    tracing) => tracing.AddInMemoryExporter(exportedActivities));
                services.ConfigureOpenTelemetryMeterProvider((
                    _,
                    metrics) => metrics.AddInMemoryExporter(exportedMetrics));
            });
        });

        await enabledHost.Scenario(s =>
        {
            s.Get.Url("/health/live");
            s.StatusCodeShouldBeOk();
        });

        await enabledHost.Scenario(s =>
        {
            s.Post.Url("/api/v1/yarax/scan");
            s.ByteArray(Encoding.UTF8.GetBytes(YaraXWebApiTestSupport.SmokeMarker));
            s.WithRequestHeader("Content-Type", "application/octet-stream");
            s.StatusCodeShouldBeOk();
        });

        enabledHost.Services.GetRequiredService<TracerProvider>().ForceFlush();
        enabledHost.Services.GetRequiredService<MeterProvider>().ForceFlush();

        exportedActivities.Should().Contain(a => a.OperationName == "yarax.scan.stream");
        exportedActivities.Should().Contain(a => a.Source.Name == ExecutionDiagnosticNames.SourceName);
        exportedActivities.Where(HasHealthLiveTag).Should().BeEmpty();
        exportedActivities.Where(HasSmokeMarkerTag).Should().BeEmpty();

        exportedMetrics.Should().Contain(m => m.Name == "yarax.scans.total");
        exportedMetrics.Should().Contain(m => m.Name == "yarax.scan.duration");
        exportedMetrics.Should().Contain(m => m.Name == "yarax.scan.bytes");
        exportedMetrics.Should().Contain(m => m.Name == ExecutionDiagnosticNames.MetricOperations);
    }

    private static bool HasHealthLiveTag(Activity activity) =>
        activity.TagObjects.Any(t =>
            t.Value is string s && string.Equals(s, "/health/live", StringComparison.OrdinalIgnoreCase));

    private static bool HasSmokeMarkerTag(Activity activity) =>
        activity.TagObjects.Any(t =>
            t.Value is string s && s.Contains(YaraXWebApiTestSupport.SmokeMarker, StringComparison.Ordinal));

    private static async Task<IAlbaHost> CreateProductionAuthHostAsync(
        TestJwtTokenFactory tokenFactory,
        IDictionary<string, string?>? extraConfig = null)
    {
        var configValues = new Dictionary<string, string?>(StringComparer.Ordinal)
        {
            ["AllowedHosts"] = "*",
            ["Authentication:Enabled"] = "true",
            ["Https:EnableHsts"] = "false",
            ["Https:EnableHttpsRedirection"] = "false",
            ["AzureAd:Instance"] = "https://login.microsoftonline.com/",
            ["AzureAd:TenantId"] = TestJwtTokenFactory.DefaultTenantId,
            ["AzureAd:ClientId"] = TestJwtTokenFactory.DefaultApiClientId,
            ["AzureAd:Audience"] = TestJwtTokenFactory.DefaultApiAudience,
            ["AzureAd:RequireHttpsMetadata"] = "false",
            ["OpenApi:Enabled"] = "false",
        };
        if (extraConfig is not null)
        {
            foreach (var kvp in extraConfig)
            {
                configValues[kvp.Key] = kvp.Value;
            }
        }

        return await AlbaHost.For<Program>(builder =>
        {
            builder.UseEnvironment("Production");
            foreach (var kvp in configValues)
            {
                builder.UseSetting(kvp.Key, kvp.Value);
            }

            builder.ConfigureServices(services => tokenFactory.ConfigureJwtBearerForOfflineValidation(services));
        });
    }

    private static async Task AssertProblemDetailsHasCorrelationAndTraceAsync(IScenarioResult result)
    {
        var body = await result.ReadAsTextAsync();
        body.Should().NotBeNullOrWhiteSpace();
        using var doc = JsonDocument.Parse(body);
        doc.RootElement.TryGetProperty("status", out _).Should().BeTrue();
        doc.RootElement.TryGetProperty("traceId", out _).Should().BeTrue();
        doc.RootElement.TryGetProperty("correlationId", out _).Should().BeTrue();
    }
}
