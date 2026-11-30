using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Security.Claims;
using System.Text;
using System.Threading.RateLimiting;
using System.Threading.Tasks;
using AdaskoTheBeAsT.YaraX.Contracts;
using AdaskoTheBeAsT.YaraX.Interop;
using AdaskoTheBeAsT.YaraX.WebApi.Extensions;
using AdaskoTheBeAsT.YaraX.WebApi.Middleware;
using AdaskoTheBeAsT.YaraX.WebApi.Options;
using AdaskoTheBeAsT.YaraX.WebApi.Security;
using Alba;
using AwesomeAssertions;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Caching.Distributed;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Xunit;

#pragma warning disable IDISP003, SCS0018, SEC0116 // Tests manage AlbaHost and isolated temp directories.

namespace AdaskoTheBeAsT.YaraX.WebApi.IntegrationTest;

public sealed class YaraXWebApiCoverageTests
{
    [Fact]
    public void LogEntrySanitizer_SanitizesRedactsAndIdentifiesSensitiveHeaders()
    {
        LogEntrySanitizer.Sanitize(input: null).Should().BeEmpty();
        LogEntrySanitizer.Sanitize(string.Empty).Should().BeEmpty();

        // Strips control chars, zero-width, bidi overrides, and enforces maxLength
        const string dirty = "ab\r\n\u200B\u200C\u202A\u2066cdEF";
        LogEntrySanitizer.Sanitize(dirty, maxLength: 4).Should().Be("abcd");
        LogEntrySanitizer.Sanitize("ok", maxLength: 0).Should().Be("ok");

        LogEntrySanitizer.IsSensitiveHeader(null).Should().BeFalse();
        LogEntrySanitizer.IsSensitiveHeader("  ").Should().BeFalse();
        LogEntrySanitizer.IsSensitiveHeader("Authorization").Should().BeTrue();
        LogEntrySanitizer.IsSensitiveHeader("  x-api-key  ").Should().BeTrue();
        LogEntrySanitizer.IsSensitiveHeader("X-Correlation-ID").Should().BeFalse();

        LogEntrySanitizer.RedactHeaderValue("Authorization", "Bearer secret").Should().Be("[REDACTED]");
        LogEntrySanitizer.RedactHeaderValue("X-Correlation-ID", "abc\r\ndef").Should().Be("abcdef");
    }

    [Fact]
    public async Task TokenBlacklistMiddleware_CoversBearerFallbackAndMissingTokenPathsAsync()
    {
        var cache = new MemoryDistributedCache(
            Microsoft.Extensions.Options.Options.Create(new MemoryDistributedCacheOptions()));
        var nextCalled = 0;
        var middleware = new TokenBlacklistMiddleware(
            _ =>
            {
                nextCalled++;
                return Task.CompletedTask;
            },
            NullLogger<TokenBlacklistMiddleware>.Instance,
            cache);

        // Authenticated principal without jti and without Authorization header -> passes through (line 116)
        var noAuthCtx = new DefaultHttpContext
        {
            User = new ClaimsPrincipal(new ClaimsIdentity([new Claim("oid", "user-1")], "Bearer")),
        };
        await middleware.InvokeAsync(noAuthCtx);
        nextCalled.Should().Be(1);

        // Authenticated principal without jti, with blank Bearer token -> passes through
        var blankBearerCtx = new DefaultHttpContext
        {
            User = new ClaimsPrincipal(new ClaimsIdentity([new Claim("oid", "user-1")], "Bearer")),
        };
        blankBearerCtx.Request.Headers.Authorization = "Bearer    ";
        await middleware.InvokeAsync(blankBearerCtx);
        nextCalled.Should().Be(2);

        // Authenticated principal without jti, with Bearer token that is NOT blacklisted -> passes through
        var bearerCtx = new DefaultHttpContext
        {
            User = new ClaimsPrincipal(new ClaimsIdentity([new Claim("oid", "user-1")], "Bearer")),
        };
        bearerCtx.Request.Headers.Authorization = "Bearer raw-token-abc";
        await middleware.InvokeAsync(bearerCtx);
        nextCalled.Should().Be(3);

        // Blacklist the raw bearer token hash -> rejected with 401
        var key = TokenBlacklistMiddleware.ComputeRevocationCacheKey("raw-token-abc");
        await cache.SetStringAsync(key, "revoked", TestContext.Current.CancellationToken);

        var revokedCtx = new DefaultHttpContext
        {
            User = new ClaimsPrincipal(new ClaimsIdentity([new Claim("oid", "user-1")], "Bearer")),
        };
        revokedCtx.Response.Body = new MemoryStream();
        revokedCtx.Request.Headers.Authorization = "Bearer raw-token-abc";
        revokedCtx.RequestServices = new ServiceCollection().AddLogging().BuildServiceProvider();
        await middleware.InvokeAsync(revokedCtx);
        revokedCtx.Response.StatusCode.Should().Be(StatusCodes.Status401Unauthorized);
        nextCalled.Should().Be(3);
    }

    [Fact]
    public async Task CallerIdentityMiddleware_CoversNoActivityAndFallbackIdentityTypesAsync()
    {
        var prevActivity = Activity.Current;
        Activity.Current = null;
        try
        {
            var nextCalled = 0;
            var middleware = new CallerIdentityMiddleware(
                _ =>
                {
                    nextCalled++;
                    return Task.CompletedTask;
                },
                NullLogger<CallerIdentityMiddleware>.Instance);

            // Authenticated user with scp claim, no idtyp, no Activity.Current -> identity type "user"
            var userCtx = new DefaultHttpContext
            {
                User = new ClaimsPrincipal(
                    new ClaimsIdentity(
                        [
                            new Claim("oid", "u1"),
                            new Claim("scp", "YaraX.Scan"),
                        ],
                        "Bearer")),
            };
            await middleware.InvokeAsync(userCtx);

            // Authenticated app without idtyp and without scp/appId/tenantId -> identity type "app"
            var appCtx = new DefaultHttpContext
            {
                User = new ClaimsPrincipal(
                    new ClaimsIdentity(
                        [
                            new Claim("sub", "svc-1"),
                        ],
                        "Bearer")),
            };
            await middleware.InvokeAsync(appCtx);
            nextCalled.Should().Be(2);
        }
        finally
        {
            Activity.Current = prevActivity;
        }
    }

    [Fact]
    public async Task EndpointSecurityLimitsMiddleware_RejectsMissingAndMalformedContentTypesAsync()
    {
        var middleware = new EndpointSecurityLimitsMiddleware(
            _ => Task.CompletedTask,
            Microsoft.Extensions.Options.Options.Create(new YaraXConfiguration()));

        await using var sp = new ServiceCollection().AddLogging().BuildServiceProvider();

        var octetEndpoint = new Endpoint(
            _ => Task.CompletedTask,
            new EndpointMetadataCollection(new RequiredContentTypeMetadata("application/octet-stream")),
            "scan-stream");
        var jsonEndpoint = new Endpoint(
            _ => Task.CompletedTask,
            new EndpointMetadataCollection(new RequiredContentTypeMetadata("application/json")),
            "scan-bytes");

        // Missing Content-Type on POST /api/v1/yarax/scan -> 415
        var missingCtCtx = new DefaultHttpContext
        {
            RequestServices = sp,
        };
        missingCtCtx.SetEndpoint(octetEndpoint);
        missingCtCtx.Request.Method = HttpMethods.Post;
        missingCtCtx.Request.Path = "/api/v1/yarax/scan";
        missingCtCtx.Response.Body = new MemoryStream();
        await middleware.InvokeAsync(missingCtCtx);
        missingCtCtx.Response.StatusCode.Should().Be(StatusCodes.Status415UnsupportedMediaType);

        // Malformed Content-Type on POST /api/v1/yarax/scan/bytes -> 415
        var badCtCtx = new DefaultHttpContext
        {
            RequestServices = sp,
        };
        badCtCtx.SetEndpoint(jsonEndpoint);
        badCtCtx.Request.Method = HttpMethods.Post;
        badCtCtx.Request.Path = "/api/v1/yarax/scan/bytes";
        badCtCtx.Request.ContentType = "not/a/valid;content;type";
        badCtCtx.Response.Body = new MemoryStream();
        await middleware.InvokeAsync(badCtCtx);
        badCtCtx.Response.StatusCode.Should().Be(StatusCodes.Status415UnsupportedMediaType);
    }

    [Fact]
    public void CorrelationIdMiddleware_CoversBaggageAndGuidFallback()
    {
        var prev = Activity.Current;
        try
        {
            Activity.Current = null;
            var ctxWithoutActivity = new DefaultHttpContext();
            var generated = CorrelationIdMiddleware.ResolveSafeCorrelationId(ctxWithoutActivity);
            Guid.TryParse(generated, out _).Should().BeTrue();

            using var activity = new Activity("test-corr");
            activity.Start();
            activity.SetBaggage("correlation.id", "baggage-corr-123");
            var ctxWithBaggage = new DefaultHttpContext();
            CorrelationIdMiddleware.ResolveSafeCorrelationId(ctxWithBaggage).Should().Be("baggage-corr-123");
        }
        finally
        {
            Activity.Current = prev;
        }
    }

    [Fact]
    public async Task YaraXExceptionHandler_MapsBadRequestYaraXResultCodesTo400Async()
    {
        var handler = new YaraXExceptionHandler(NullLogger<YaraXExceptionHandler>.Instance);
        await using var sp = new ServiceCollection().AddLogging().BuildServiceProvider();

        foreach (var code in new[]
                 {
                     YaraXResultCode.InvalidArgument,
                     YaraXResultCode.InvalidUtf8,
                     YaraXResultCode.SyntaxError,
                     YaraXResultCode.VariableError,
                 })
        {
            var ctx = new DefaultHttpContext
            {
                RequestServices = sp,
            };
            ctx.Response.Body = new MemoryStream();

            var handled = await handler.TryHandleAsync(
                ctx,
                new YaraXException(code, "bad request"),
                TestContext.Current.CancellationToken);

            handled.Should().BeTrue();
            ctx.Response.StatusCode.Should().Be(StatusCodes.Status400BadRequest);
        }
    }

    [Fact]
    public void RateLimitingExtensions_CoversPartitionKeysAndCompositeScanRateLimiter()
    {
        // Authenticated with azp (no oid) -> app:<azp>
        var azpCtx = new DefaultHttpContext
        {
            User = new ClaimsPrincipal(new ClaimsIdentity([new Claim("azp", "client-a")], "Bearer")),
        };
        RateLimitingExtensions.ResolvePartitionKey(azpCtx).Should().Be("app:client-a");

        // Authenticated with appid (no oid, no azp) -> app:<appid>
        var appIdCtx = new DefaultHttpContext
        {
            User = new ClaimsPrincipal(new ClaimsIdentity([new Claim("appid", "client-b")], "Bearer")),
        };
        RateLimitingExtensions.ResolvePartitionKey(appIdCtx).Should().Be("app:client-b");

        // Authenticated without oid/azp/appid -> falls back to ip:unknown
        var noIdCtx = new DefaultHttpContext
        {
            User = new ClaimsPrincipal(new ClaimsIdentity([new Claim("sub", "x")], "Bearer")),
        };
        RateLimitingExtensions.ResolvePartitionKey(noIdCtx).Should().Be("ip:unknown");

        // Disabled scan & admin partition limiters return NoLimiter
        var disabledSettings = new RateLimiterSettings
        {
            Enabled = false,
        };
        RateLimitingExtensions.CreateScanPartitionLimiter(azpCtx, disabledSettings)
            .PartitionKey.Should()
            .Be("disabled");
        RateLimitingExtensions.CreateAdminPartitionLimiter(azpCtx, disabledSettings)
            .PartitionKey.Should()
            .Be("disabled");

        // Direct CompositeScanRateLimiter coverage (sync AttemptAcquire, GetStatistics, Metadata, Dispose)
        using var limiter = new RateLimitingExtensions.CompositeScanRateLimiter(
            new ScanRateLimitRule
            {
                PermitLimit = 3,
                WindowSeconds = 60,
                ConcurrencyLimit = 1,
                QueueLimit = 0,
            });
        limiter.GetStatistics().Should().NotBeNull();

        using (var first = limiter.AttemptAcquire(1))
        {
            first.IsAcquired.Should().BeTrue();
            first.MetadataNames.Should().NotBeNull();
            _ = first.TryGetMetadata(MetadataName.RetryAfter.Name, out _);

            // Concurrency exhausted on 2nd simultaneous acquire (consumes 2nd window permit before rejecting)
            using var concurrencyDenied = limiter.AttemptAcquire(1);
            concurrencyDenied.IsAcquired.Should().BeFalse();
        }

        // 3rd permit succeeds, then 4th exhausts window limiter
        using (var second = limiter.AttemptAcquire(1))
        {
            second.IsAcquired.Should().BeTrue();
        }

        using var windowDenied = limiter.AttemptAcquire(1);
        windowDenied.IsAcquired.Should().BeFalse();
    }

    [Fact]
    public void AuthenticationExtensions_CoversValidationHelpersAndTenantClientValidation()
    {
        AuthenticationExtensions.IsValidAzureAdSettings(
                new AzureAdSettings
                {
                    TenantId = "t",
                    ClientId = "c",
                    ClockSkew = TimeSpan.FromMinutes(15),
                })
            .Should()
            .BeFalse();

        AuthenticationExtensions.IsValidAzureAdSettings(
                new AzureAdSettings
                {
                    TenantId = "t",
                    ClientId = "c",
                    ClockSkew = TimeSpan.FromSeconds(-1),
                })
            .Should()
            .BeFalse();

        var v1Issuers = AuthenticationExtensions.BuildValidIssuers(
            new AzureAdSettings
            {
                TenantId = "tenant-1",
                AllowV1Tokens = true,
            });
        v1Issuers.Should().Contain("https://sts.windows.net/tenant-1/");

        var audiences = AuthenticationExtensions.BuildValidAudiences(
            new AzureAdSettings
            {
                ClientId = "client-1",
                Audience = "api://primary",
                ValidAudiences =
                {
                    "api://extra-1",
                    " ",
                },
            });
        audiences.Should().Contain("api://extra-1");

        var user = new ClaimsPrincipal(new ClaimsIdentity([new Claim("oid", "u1")], "Bearer"));
        AuthenticationExtensions.HasAnyRoleOrScope(user, [], []).Should().BeFalse();

        // ValidateTenantAndAllowedClient: null principal -> Fail
        var scheme = new AuthenticationScheme("Bearer", "Bearer", typeof(JwtBearerHandler));
        var jwtOptions = new JwtBearerOptions();
        var ctxNullPrincipal = new TokenValidatedContext(new DefaultHttpContext(), scheme, jwtOptions)
        {
            Principal = null,
        };
        AuthenticationExtensions.ValidateTenantAndAllowedClient(
            ctxNullPrincipal,
            new AzureAdSettings
            {
                TenantId = "tenant-1",
            });
        ctxNullPrincipal.Result.Should().NotBeNull();
        ctxNullPrincipal.Result.Failure.Should().NotBeNull();

        // ValidateTenantAndAllowedClient: matching tenant with empty AllowedClientIds -> passes
        var httpCtx = new DefaultHttpContext
        {
            RequestServices = new ServiceCollection().BuildServiceProvider(),
        };
        var ctxNoAllowlist = new TokenValidatedContext(httpCtx, scheme, jwtOptions)
        {
            Principal = new ClaimsPrincipal(new ClaimsIdentity([new Claim("tid", "tenant-1")], "Bearer")),
        };
        AuthenticationExtensions.ValidateTenantAndAllowedClient(
            ctxNoAllowlist,
            new AzureAdSettings
            {
                TenantId = "tenant-1",
            });
        ctxNoAllowlist.Result.Should().BeNull();
    }

    [Fact]
    public void KestrelCorsForwardedHeadersAndProgramHelpers_CoverValidationAndProtectedConstructor()
    {
        var testableProgram = new TestableProgram();
        testableProgram.Should().NotBeNull();

        KestrelAndHostingExtensions.IsValidCorsSettings(
                new CorsSettings
                {
                    Enabled = true,
                })
            .Should()
            .BeFalse();

        KestrelAndHostingExtensions.IsValidForwardedHeadersSettings(
                new ForwardedHeadersSettings
                {
                    Enabled = true,
                    ForwardLimit = 0,
                })
            .Should()
            .BeFalse();

        KestrelAndHostingExtensions.IsValidForwardedHeadersSettings(
                new ForwardedHeadersSettings
                {
                    Enabled = true,
                    ForwardLimit = 1,
                    KnownProxies =
                    {
                        "not-an-ip",
                    },
                })
            .Should()
            .BeFalse();

        KestrelAndHostingExtensions.IsValidForwardedHeadersSettings(
                new ForwardedHeadersSettings
                {
                    Enabled = true,
                    ForwardLimit = 1,
                    KnownProxies =
                    {
                        "127.0.0.1",
                    },
                    KnownNetworks =
                    {
                        "10.0.0.0/8",
                        " ",
                    },
                })
            .Should()
            .BeTrue();

        KestrelAndHostingExtensions.IsValidForwardedHeadersSettings(
                new ForwardedHeadersSettings
                {
                    Enabled = true,
                    ForwardLimit = 1,
                    KnownNetworks =
                    {
                        "invalid-cidr",
                    },
                })
            .Should()
            .BeFalse();

        KestrelAndHostingExtensions.TryParseIpNetwork(string.Empty, out _).Should().BeFalse();

        // CreateYaraForgePrimaryHandler with EnforceOutboundUrlValidation=true returns YaraForgeOutboundValidationHandler
        var strictConfig = new YaraXConfiguration();
        strictConfig.YaraForge.EnforceOutboundUrlValidation = true;
        using var strictSp = new ServiceCollection()
            .AddSingleton<IOptions<YaraXConfiguration>>(Microsoft.Extensions.Options.Options.Create(strictConfig))
            .BuildServiceProvider();
        using var strictHandler = KestrelAndHostingExtensions.CreateYaraForgePrimaryHandler(strictSp);
        strictHandler.Should().BeOfType<YaraForgeOutboundValidationHandler>();

        var hstsPolicy = SecurityHeadersExtensions.BuildApiSecurityHeaderPolicy(
            new HttpsSettings
            {
                EnableHsts = true,
            });
        hstsPolicy.Should().NotBeNull();
    }

    [Fact]
    public void OpenTelemetryExtensions_CoversOtlpLoggingAzureMonitorAndProtocolParsing()
    {
        // Development host with OTLP gRPC, logging, Azure Monitor, and default sampling ratio (clear default appsettings)
        var devBuilder = WebApplication.CreateBuilder(
            new WebApplicationOptions
            {
                EnvironmentName = "Development",
            });
        devBuilder.Configuration.Sources.Clear();
        devBuilder.Configuration.AddInMemoryCollection(
            new Dictionary<string, string?>(StringComparer.Ordinal)
            {
                ["OpenTelemetry:Enabled"] = "true",
                ["OpenTelemetry:ServiceName"] = "yarax-test",
                ["OpenTelemetry:EnableTracing"] = "true",
                ["OpenTelemetry:EnableMetrics"] = "true",
                ["OpenTelemetry:EnableLogging"] = "true",
                ["OpenTelemetry:OtlpEndpoint"] = "http://127.0.0.1:4317",
                ["OpenTelemetry:OtlpProtocol"] = "grpc",
                ["OpenTelemetry:AzureMonitorConnectionString"] =
                    "InstrumentationKey=00000000-0000-0000-0000-000000000000;IngestionEndpoint=https://westus2-0.in.applicationinsights.azure.com/",
            });

        var firstInfo = devBuilder.AddOptionalYaraXOpenTelemetry();
        firstInfo.Enabled.Should().BeTrue();
        firstInfo.OtlpEnabled.Should().BeTrue();
        firstInfo.AzureMonitorEnabled.Should().BeTrue();

        // Calling a second time exercises the AzureMonitorRegisteredMarker guard
        var secondInfo = devBuilder.AddOptionalYaraXOpenTelemetry();
        secondInfo.AzureMonitorEnabled.Should().BeTrue();

        // Build service provider so OTLP / AzureMonitor configure callbacks run
        using var devApp = devBuilder.Build();
        _ = devApp.Services.GetService<OpenTelemetry.Trace.TracerProvider>();
        _ = devApp.Services.GetService<OpenTelemetry.Metrics.MeterProvider>();
        devApp.Services.GetRequiredService<OpenTelemetryExtensions.AzureMonitorRegisteredMarker>()
            .IsRegistered.Should()
            .BeTrue();

        // Production host with http/protobuf and unknown protocol fallback
        var prodBuilder = WebApplication.CreateBuilder(
            new WebApplicationOptions
            {
                EnvironmentName = "Production",
            });
        prodBuilder.Configuration.Sources.Clear();
        prodBuilder.Configuration.AddInMemoryCollection(
            new Dictionary<string, string?>(StringComparer.Ordinal)
            {
                ["OpenTelemetry:Enabled"] = "true",
                ["OpenTelemetry:OtlpEndpoint"] = "http://127.0.0.1:4318",
                ["OpenTelemetry:OtlpProtocol"] = "http/protobuf",
                ["OpenTelemetry:EnableLogging"] = "false",
            });
        var prodInfo = prodBuilder.AddOptionalYaraXOpenTelemetry();
        prodInfo.Enabled.Should().BeTrue();
        prodInfo.OtlpEnabled.Should().BeTrue();

        var unknownProtoBuilder = WebApplication.CreateBuilder(
            new WebApplicationOptions
            {
                EnvironmentName = "Production",
            });
        unknownProtoBuilder.Configuration.AddInMemoryCollection(
            new Dictionary<string, string?>(StringComparer.Ordinal)
            {
                ["OpenTelemetry:Enabled"] = "true",
                ["OpenTelemetry:OtlpEndpoint"] = "http://127.0.0.1:4318",
                ["OpenTelemetry:OtlpProtocol"] = "unsupported-protocol",
            });
        unknownProtoBuilder.AddOptionalYaraXOpenTelemetry().Enabled.Should().BeTrue();
    }

    [Fact]
    public async Task WebApi_FullEdgeMiddlewareDisabledRateLimiterAndValidScanOptions_WorkEndToEndAsync()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), $"yarax-webapi-cov-{Guid.NewGuid():N}");
        var rulesDir = Path.Combine(tempDir, "rules");
        var tempScanDir = Path.Combine(tempDir, "temp");
        Directory.CreateDirectory(rulesDir);
        Directory.CreateDirectory(tempScanDir);

        try
        {
            await File.WriteAllTextAsync(
                Path.Combine(rulesDir, "smoke.yar"),
                """
                rule smoke_cov
                {
                    strings:
                        $a = "COV-MARKER"
                    condition:
                        $a
                }
                """,
                Encoding.UTF8,
                TestContext.Current.CancellationToken);

            await using var host = await AlbaHost.For<Program>(builder =>
            {
                builder.UseEnvironment("Development");
                builder.UseSetting("AllowedHosts", "*");
                builder.UseSetting("Authentication:Enabled", "false");
                builder.UseSetting("RateLimiter:Enabled", "false");
                builder.UseSetting("ForwardedHeaders:Enabled", "true");
                builder.UseSetting("ForwardedHeaders:ForwardLimit", "2");
                builder.UseSetting("ForwardedHeaders:KnownProxies:0", "127.0.0.1");
                builder.UseSetting("ForwardedHeaders:KnownNetworks:0", "10.0.0.0/8");
                builder.UseSetting("Cors:Enabled", "true");
                builder.UseSetting("Cors:AllowedOrigins:0", "https://portal.example");
                builder.UseSetting("Cors:AllowCredentials", "true");
                builder.UseSetting("Cors:AllowedMethods:0", "GET");
                builder.UseSetting("Cors:AllowedMethods:1", "POST");
                builder.UseSetting("Cors:AllowedHeaders:0", "Authorization");
                builder.UseSetting("Https:EnableHsts", "true");
                builder.UseSetting("Https:EnableHttpsRedirection", "false");
                builder.UseSetting("YaraXConfiguration:RulesDirectory", rulesDir);
                builder.UseSetting("YaraXConfiguration:TempDirectory", tempScanDir);
                builder.UseSetting("YaraXConfiguration:YaraForge:EnforceOutboundUrlValidation", "false");
            });

            // Resolve IYaraForgeRuleSyncService with EnforceOutboundUrlValidation=false
            var syncService = host.Services.GetRequiredService<IYaraForgeRuleSyncService>();
            syncService.Should().NotBeNull();

            // Scan with valid timeoutSeconds and maxMatchesPerPattern (covers YaraXEndpoints closing lines + disabled scan rate limiter)
            var scanResp = await host.Scenario(s =>
            {
                s.Post.Url("/api/v1/yarax/scan?timeoutSeconds=5&maxMatchesPerPattern=10");
                s.WithRequestHeader("Content-Type", "application/octet-stream");
                s.ByteArray("hello COV-MARKER world"u8.ToArray());
                s.StatusCodeShouldBeOk();
            });
            var scanResult = await scanResp.ReadAsJsonAsync<YaraXScanResult>();
            scanResult.IsMatch.Should().BeTrue();

            // Admin endpoint with RateLimiter:Enabled=false (covers CreateAdminPartitionLimiter disabled branch)
            await host.Scenario(s =>
            {
                s.Get.Url("/api/v1/yarax/rules/status");
                s.StatusCodeShouldBeOk();
            });

            // Also cover EnableHttpsRedirection = true in Program.ConfigureEdgeMiddleware
            await using var httpsHost = await AlbaHost.For<Program>(builder =>
            {
                builder.UseEnvironment("Development");
                builder.UseSetting("AllowedHosts", "*");
                builder.UseSetting("Authentication:Enabled", "false");
                builder.UseSetting("HTTPS_PORT", "443");
                builder.UseSetting("Https:EnableHsts", "true");
                builder.UseSetting("Https:EnableHttpsRedirection", "true");
                builder.UseSetting("YaraXConfiguration:RulesDirectory", rulesDir);
                builder.UseSetting("YaraXConfiguration:TempDirectory", tempScanDir);
            });
            await httpsHost.Scenario(s =>
            {
                s.Get.Url("/health/live");
                s.StatusCodeShouldBe(StatusCodes.Status307TemporaryRedirect);
            });
        }
        finally
        {
            if (Directory.Exists(tempDir))
            {
                Directory.Delete(tempDir, recursive: true);
            }
        }
    }

#pragma warning disable S2094 // Minimal subclass solely to exercise Program's protected constructor.
    private sealed class TestableProgram : Program;
#pragma warning restore S2094
}
