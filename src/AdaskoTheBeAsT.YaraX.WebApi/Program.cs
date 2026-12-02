using System;
using System.Diagnostics;
using System.Text.Json;
using System.Text.Json.Serialization;
using AdaskoTheBeAsT.Interop.Execution.AspNetCore;
using AdaskoTheBeAsT.Interop.Execution.Hosting;
using AdaskoTheBeAsT.YaraX.Contracts;
using AdaskoTheBeAsT.YaraX.Interop;
using AdaskoTheBeAsT.YaraX.Storage.Abstractions;
using AdaskoTheBeAsT.YaraX.Storage.FileSystem;
using AdaskoTheBeAsT.YaraX.WebApi.Endpoints;
using AdaskoTheBeAsT.YaraX.WebApi.Extensions;
using AdaskoTheBeAsT.YaraX.WebApi.Middleware;
using AdaskoTheBeAsT.YaraX.WebApi.Options;
using AdaskoTheBeAsT.YaraX.WebApi.Security;
using Asp.Versioning;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Timeouts;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

namespace AdaskoTheBeAsT.YaraX.WebApi;

public class Program
{
    protected Program()
    {
    }

    public static void Main(string[] args)
    {
        var builder = WebApplication.CreateBuilder(args);

        builder.ConfigureYaraXKestrel();
        var forwardedHeadersSettings = builder.AddYaraXForwardedHeaders();
        var corsSettings = builder.AddYaraXCors();
        var authSettings = builder.AddYaraXAuthenticationAndAuthorization();

        // Register an in-memory IDistributedCache by default (used by optional TokenBlacklistMiddleware).
        // Replace this with a shared distributed cache provider (for example Redis or SQL Server)
        // when running multiple WebApi instances.
        builder.Services.AddDistributedMemoryCache();

        var openApiSettings = builder.AddYaraXOpenApi();
        var rateLimiterSettings = builder.AddYaraXRateLimiting();
        var otelInfo = builder.AddOptionalYaraXOpenTelemetry();

        var httpsSettings = new HttpsSettings();
        builder.Configuration.GetSection(HttpsSettings.SectionName).Bind(httpsSettings);

        ConfigureJsonAndProblemDetails(builder);
        ConfigureTimeoutsAndVersioning(builder);

        builder.Services.AddExceptionHandler<YaraXExceptionHandler>();
        builder.Services.AddExecutionExceptionHandler();
        builder.Services.AddExceptionHandler<GlobalFallbackExceptionHandler>();

        builder.Services.AddHealthChecks()
            .AddExecutionWorkerPoolHealthCheck<YaraXScannerSession>("yarax_workers", tags: ["ready"]);

        builder.Services.AddOptions<YaraXConfiguration>().BindConfiguration(nameof(YaraXConfiguration));
        builder.AddResilientYaraForgeHttpClient();
        builder.Services.AddYaraXInterop();
        builder.Services.AddYaraXReferenceScanning();
        builder.Services.AddYaraXFileSystemPayloadStores(builder.Configuration);
        var grpcSettings = builder.AddYaraXGrpc();

        var app = builder.Build();

        ConfigureMiddlewarePipeline(
            app,
            forwardedHeadersSettings,
            corsSettings,
            authSettings,
            httpsSettings,
            rateLimiterSettings,
            openApiSettings,
            grpcSettings,
            otelInfo);

        app.Run();
    }

    private static void ConfigureJsonAndProblemDetails(WebApplicationBuilder builder)
    {
        builder.Services.ConfigureHttpJsonOptions(options =>
        {
            options.SerializerOptions.PropertyNamingPolicy = JsonNamingPolicy.CamelCase;
            options.SerializerOptions.PropertyNameCaseInsensitive = true;
            options.SerializerOptions.UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow;
            options.SerializerOptions.MaxDepth = 16;

            var strictContext = new YaraXJsonSerializerContext(
                new JsonSerializerOptions
                {
                    PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
                    PropertyNameCaseInsensitive = true,
                    UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
                    MaxDepth = 16,
                });
            options.SerializerOptions.TypeInfoResolverChain.Insert(0, strictContext);
        });

        builder.Services.AddProblemDetails(options =>
        {
            options.CustomizeProblemDetails = context =>
            {
                var currentTraceId = Activity.Current?.Id ?? context.HttpContext.TraceIdentifier;
                if (!string.IsNullOrWhiteSpace(currentTraceId))
                {
                    context.ProblemDetails.Extensions["traceId"] = currentTraceId;
                }

                if (context.HttpContext.Items.TryGetValue(YaraXAuthConstants.CorrelationIdItemKey, out var corr)
                    && corr is string currentCorrelationId
                    && !string.IsNullOrWhiteSpace(currentCorrelationId))
                {
                    context.ProblemDetails.Extensions["correlationId"] = currentCorrelationId;
                }
            };
        });
    }

    private static void ConfigureTimeoutsAndVersioning(WebApplicationBuilder builder)
    {
        var executionTimeoutSeconds = builder.Configuration.GetValue<int?>(
                                          $"{nameof(YaraXConfiguration)}:{nameof(YaraXConfiguration.DefaultExecutionTimeoutSeconds)}")
                                      ?? 30;
        var requestTimeoutSeconds = Math.Clamp(executionTimeoutSeconds + 5, 5, 600);

        builder.Services.AddRequestTimeouts(options =>
        {
            options.DefaultPolicy = new RequestTimeoutPolicy
            {
                Timeout = TimeSpan.FromSeconds(requestTimeoutSeconds),
                TimeoutStatusCode = StatusCodes.Status504GatewayTimeout,
            };
        });

        builder.Services.AddApiVersioning(options =>
        {
            options.ReportApiVersions = true;
            options.ApiVersionReader = new UrlSegmentApiVersionReader();
        });
    }

#pragma warning disable S107 // Startup composition helper forwards all strongly-typed settings sections to middleware registration.
    private static void ConfigureMiddlewarePipeline(
        WebApplication app,
        ForwardedHeadersSettings forwardedHeadersSettings,
        CorsSettings corsSettings,
        AuthenticationSettings authSettings,
        HttpsSettings httpsSettings,
        RateLimiterSettings rateLimiterSettings,
        OpenApiSettings openApiSettings,
        GrpcSettings grpcSettings,
        OpenTelemetryExtensions.OpenTelemetryActivationInfo otelInfo)
    {
        var startupLogger = app.Services.GetRequiredService<ILoggerFactory>().CreateLogger<Program>();
        if (!authSettings.Enabled)
        {
            WebApiLogMessages.LogDevelopmentAuthenticationDisabled(startupLogger);
        }

        otelInfo.LogIfEnabled(startupLogger);

        ConfigureEdgeMiddleware(app, forwardedHeadersSettings, httpsSettings, corsSettings);
        ConfigureSecurityAndEndpointMiddleware(app, authSettings, rateLimiterSettings, openApiSettings, grpcSettings);
    }
#pragma warning restore S107

    private static void ConfigureEdgeMiddleware(
        WebApplication app,
        ForwardedHeadersSettings forwardedHeadersSettings,
        HttpsSettings httpsSettings,
        CorsSettings corsSettings)
    {
        if (forwardedHeadersSettings.Enabled)
        {
            app.UseForwardedHeaders();
        }

        app.UseMiddleware<CorrelationIdMiddleware>();
        app.UseExceptionHandler();
        app.UseStatusCodePages();

        if (httpsSettings.EnableHsts)
        {
            app.UseHsts();
        }

        if (httpsSettings.EnableHttpsRedirection)
        {
            app.UseHttpsRedirection();
        }

        app.UseSecurityHeaders(SecurityHeadersExtensions.BuildApiSecurityHeaderPolicy(httpsSettings));
        app.UseMiddleware<ApiNoCacheMiddleware>();
        app.UseRequestTimeouts();
        app.UseRouting();

        if (corsSettings.Enabled)
        {
            app.UseCors(YaraXAuthConstants.CorsPolicyName);
        }
    }

    private static void ConfigureSecurityAndEndpointMiddleware(
        WebApplication app,
        AuthenticationSettings authSettings,
        RateLimiterSettings rateLimiterSettings,
        OpenApiSettings openApiSettings,
        GrpcSettings grpcSettings)
    {
        if (authSettings.Enabled)
        {
            app.UseAuthentication();
            if (authSettings.EnableTokenBlacklist)
            {
                app.UseMiddleware<TokenBlacklistMiddleware>();
            }
        }

        app.UseMiddleware<CallerIdentityMiddleware>();

        if (rateLimiterSettings.Enabled)
        {
            app.UseRateLimiter();
        }

        app.UseAuthorization();
        app.UseMiddleware<EndpointSecurityLimitsMiddleware>();

        app.MapYaraXOpenApi(openApiSettings, authSettings);
        app.MapYaraXHealthProbes();
        app.MapYaraXEndpoints();
        if (grpcSettings.Enabled)
        {
            app.MapYaraXGrpcEndpoints();
        }
    }
}
