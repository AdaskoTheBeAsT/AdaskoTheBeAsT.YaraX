using System;
using System.Diagnostics.CodeAnalysis;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Threading;
using AdaskoTheBeAsT.YaraX.Interop;
using AdaskoTheBeAsT.YaraX.WebApi.Options;
using AdaskoTheBeAsT.YaraX.WebApi.Security;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.HttpOverrides;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Http.Resilience;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace AdaskoTheBeAsT.YaraX.WebApi.Extensions;

internal static class KestrelAndHostingExtensions
{
    public const string YaraForgeHttpClientName = "YaraForge";

    public static void ConfigureYaraXKestrel(this WebApplicationBuilder builder)
    {
        ArgumentNullException.ThrowIfNull(builder);

        builder.Services
            .AddOptions<KestrelLimitsSettings>()
            .BindConfiguration(KestrelLimitsSettings.SectionName)
            .Validate(
                IsValidKestrelLimits,
                "KestrelLimits timeouts, header limits, connection limits, and DefaultMaxRequestBodySize must be valid positive values.")
            .ValidateOnStart();

        var limits = new KestrelLimitsSettings();
        builder.Configuration.GetSection(KestrelLimitsSettings.SectionName).Bind(limits);

        var grpcSettings = new GrpcSettings();
        builder.Configuration.GetSection(GrpcSettings.SectionName).Bind(grpcSettings);

        builder.WebHost.ConfigureKestrel(options =>
        {
            options.AddServerHeader = limits.AddServerHeader;
            options.Limits.KeepAliveTimeout = TimeSpan.FromSeconds(Math.Max(1, limits.KeepAliveTimeoutSeconds));
            options.Limits.RequestHeadersTimeout =
                TimeSpan.FromSeconds(Math.Max(1, limits.RequestHeadersTimeoutSeconds));
            options.Limits.MaxConcurrentConnections = Math.Max(1, limits.MaxConcurrentConnections);
            options.Limits.MaxConcurrentUpgradedConnections = Math.Max(0, limits.MaxConcurrentUpgradedConnections);
            options.Limits.MaxRequestBodySize = Math.Max(1024, limits.DefaultMaxRequestBodySize);
            options.Limits.MaxRequestHeadersTotalSize = Math.Max(1024, limits.MaxRequestHeadersTotalSize);
            options.Limits.MaxRequestHeaderCount = Math.Max(10, limits.MaxRequestHeaderCount);

            if (grpcSettings.Enabled
                && grpcSettings.Port.HasValue
                && GrpcExtensions.IsValidGrpcSettings(grpcSettings))
            {
                // Dedicated plain-HTTP dual-port mode: HTTP/1.1 for REST + health probes and HTTP/2 (h2c) for gRPC.
                options.ListenAnyIP(
                    grpcSettings.HttpPort,
                    static listenOptions => listenOptions.Protocols = HttpProtocols.Http1);
                options.ListenAnyIP(
                    grpcSettings.Port.Value,
                    static listenOptions => listenOptions.Protocols = HttpProtocols.Http2);
            }
        });
    }

    public static ForwardedHeadersSettings AddYaraXForwardedHeaders(this WebApplicationBuilder builder)
    {
        ArgumentNullException.ThrowIfNull(builder);

        builder.Services
            .AddOptions<ForwardedHeadersSettings>()
            .BindConfiguration(ForwardedHeadersSettings.SectionName)
            .Validate(
                IsValidForwardedHeadersSettings,
                "ForwardedHeaders settings must have positive ForwardLimit and valid IP/CIDR entries when enabled.")
            .ValidateOnStart();

        var settings = new ForwardedHeadersSettings();
        builder.Configuration.GetSection(ForwardedHeadersSettings.SectionName).Bind(settings);
        if (!settings.Enabled)
        {
            return settings;
        }

        builder.Services.Configure<ForwardedHeadersOptions>(options =>
        {
            options.ForwardedHeaders = ForwardedHeaders.XForwardedFor | ForwardedHeaders.XForwardedProto;
            options.ForwardLimit = Math.Max(1, settings.ForwardLimit);
            options.RequireHeaderSymmetry = false;

            // Never clear KnownProxies/KnownIPNetworks to trust all callers; only add explicitly configured proxies/CIDRs.
            foreach (var proxy in settings.KnownProxies)
            {
                if (!string.IsNullOrWhiteSpace(proxy)
                    && IPAddress.TryParse(proxy.Trim(), out var ip))
                {
                    options.KnownProxies.Add(ip);
                }
            }

            foreach (var network in settings.KnownNetworks)
            {
                if (TryParseIpNetwork(network, out var parsedNetwork))
                {
                    options.KnownIPNetworks.Add(parsedNetwork);
                }
            }
        });

        return settings;
    }

    public static CorsSettings AddYaraXCors(this WebApplicationBuilder builder)
    {
        ArgumentNullException.ThrowIfNull(builder);

        builder.Services
            .AddOptions<CorsSettings>()
            .BindConfiguration(CorsSettings.SectionName)
            .Validate(
                IsValidCorsSettings,
                "When Cors:Enabled is true, explicit AllowedOrigins must be configured without wildcard '*'.")
            .ValidateOnStart();

        var settings = new CorsSettings();
        builder.Configuration.GetSection(CorsSettings.SectionName).Bind(settings);
        if (!settings.Enabled)
        {
            return settings;
        }

        if (!IsValidCorsSettings(settings))
        {
            throw new InvalidOperationException(
                "Invalid CORS configuration: explicit AllowedOrigins must be configured without wildcard '*'.");
        }

        RegisterCorsPolicy(builder.Services, settings);
        return settings;
    }

    public static void AddResilientYaraForgeHttpClient(this WebApplicationBuilder builder)
    {
        ArgumentNullException.ThrowIfNull(builder);

        var httpBuilder = builder.Services
            .AddHttpClient(
                YaraForgeHttpClientName,
                static (
                    sp,
                    client) =>
                {
                    var forge = sp.GetRequiredService<IOptions<YaraXConfiguration>>().Value.YaraForge;
                    var timeout = forge.HttpTimeout > TimeSpan.Zero ? forge.HttpTimeout : TimeSpan.FromMinutes(2);
                    client.Timeout = timeout + TimeSpan.FromSeconds(10);
                })
            .ConfigurePrimaryHttpMessageHandler(CreateYaraForgePrimaryHandler)
            .SetHandlerLifetime(Timeout.InfiniteTimeSpan);

        httpBuilder
            .AddStandardResilienceHandler()
            .Configure(static (
                resilienceOptions,
                sp) =>
            {
                var forge = sp.GetRequiredService<IOptions<YaraXConfiguration>>().Value.YaraForge;
                var attemptTimeout = forge.HttpTimeout > TimeSpan.Zero
                    ? forge.HttpTimeout
                    : TimeSpan.FromMinutes(2);
                resilienceOptions.AttemptTimeout.Timeout = attemptTimeout;
                resilienceOptions.TotalRequestTimeout.Timeout = TimeSpan.FromTicks(attemptTimeout.Ticks * 2);
                resilienceOptions.CircuitBreaker.SamplingDuration = TimeSpan.FromTicks(attemptTimeout.Ticks * 2);
            });

        builder.Services.AddSingleton<IYaraForgeRuleSyncService>(CreateYaraForgeRuleSyncService);
    }

    internal static bool IsValidKestrelLimits(KestrelLimitsSettings limits) =>
        limits.KeepAliveTimeoutSeconds > 0
        && limits.RequestHeadersTimeoutSeconds > 0
        && limits.MaxConcurrentConnections > 0
        && limits.MaxConcurrentUpgradedConnections >= 0
        && limits.DefaultMaxRequestBodySize >= 1024
        && limits.MaxRequestHeadersTotalSize >= 1024
        && limits.MaxRequestHeaderCount >= 10;

    internal static bool IsValidCorsSettings(CorsSettings settings)
    {
        if (!settings.Enabled)
        {
            return true;
        }

        var origins = settings.AllowedOrigins
            .Where(static o => !string.IsNullOrWhiteSpace(o))
            .Select(static o => o.Trim())
            .ToArray();
        if (origins.Length == 0)
        {
            return false;
        }

        return !origins.Any(static o => string.Equals(o, "*", StringComparison.Ordinal));
    }

    internal static bool IsValidForwardedHeadersSettings(ForwardedHeadersSettings settings)
    {
        if (!settings.Enabled)
        {
            return true;
        }

        if (settings.ForwardLimit <= 0)
        {
            return false;
        }

        if (settings.KnownProxies.Any(static p =>
                !string.IsNullOrWhiteSpace(p) && !IPAddress.TryParse(p.Trim(), out _)))
        {
            return false;
        }

        return settings.KnownNetworks.All(static n =>
            string.IsNullOrWhiteSpace(n) || TryParseIpNetwork(n, out _));
    }

    [SuppressMessage(
        "Reliability",
        "CA2000:Dispose objects before losing scope",
        Justification = "Ownership transfers to IHttpClientFactory primary handler pipeline.")]
    internal static HttpMessageHandler CreateYaraForgePrimaryHandler(IServiceProvider sp)
    {
        var forge = sp.GetRequiredService<IOptions<YaraXConfiguration>>().Value.YaraForge;
#pragma warning disable IDISP001 // Ownership transfers to YaraForgeOutboundValidationHandler or HttpClientFactory.
        var sockets = new SocketsHttpHandler
        {
            PooledConnectionLifetime = TimeSpan.FromMinutes(2),
            AllowAutoRedirect = !forge.EnforceOutboundUrlValidation,
        };
#pragma warning restore IDISP001

        if (!forge.EnforceOutboundUrlValidation)
        {
            return sockets;
        }

        try
        {
            var allowedHosts = YaraForgeRuleSyncService.BuildEffectiveAllowedHosts(forge);
            return new YaraForgeOutboundValidationHandler(allowedHosts, sockets);
        }
        catch
        {
            sockets.Dispose();
            throw;
        }
    }

    internal static bool TryParseIpNetwork(
        string? cidr,
        out System.Net.IPNetwork network)
    {
        if (string.IsNullOrWhiteSpace(cidr))
        {
            network = default;
            return false;
        }

        return System.Net.IPNetwork.TryParse(cidr.Trim(), out network);
    }

    private static void RegisterCorsPolicy(
        IServiceCollection services,
        CorsSettings settings)
    {
        var origins = settings.AllowedOrigins
            .Where(static o => !string.IsNullOrWhiteSpace(o))
            .Select(static o => o.Trim())
            .ToArray();
        var methods = settings.AllowedMethods
            .Where(static m => !string.IsNullOrWhiteSpace(m))
            .Select(static m => m.Trim())
            .ToArray();
        var headers = settings.AllowedHeaders
            .Where(static h => !string.IsNullOrWhiteSpace(h))
            .Select(static h => h.Trim())
            .ToArray();

        services.AddCors(options =>
        {
            options.AddPolicy(
                YaraXAuthConstants.CorsPolicyName,
                policy =>
                {
                    policy.WithOrigins(origins);
                    if (settings.AllowCredentials)
                    {
                        policy.AllowCredentials();
                    }

                    policy.WithMethods(methods.Length > 0 ? methods : ["GET", "POST"]);
                    policy.WithHeaders(
                        headers.Length > 0 ? headers : ["Authorization", "Content-Type", "X-Correlation-ID"]);
                });
        });
    }

    private static YaraForgeRuleSyncService CreateYaraForgeRuleSyncService(IServiceProvider sp)
    {
        var config = sp.GetRequiredService<IOptions<YaraXConfiguration>>().Value;
        var factory = sp.GetRequiredService<IHttpClientFactory>();
        var httpClient = factory.CreateClient(YaraForgeHttpClientName);
        var rulesProvider = sp.GetService<IYaraXRulesProvider>();
        var logger = sp.GetService<ILogger<YaraForgeRuleSyncService>>();
        return new YaraForgeRuleSyncService(config, httpClient, rulesProvider, logger);
    }
}
