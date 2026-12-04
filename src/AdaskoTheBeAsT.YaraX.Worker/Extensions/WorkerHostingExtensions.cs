using System;
using System.Collections.Generic;
using System.Diagnostics.CodeAnalysis;
using System.Linq;
using System.Net.Http;
using System.Reflection;
using System.Text.Json;
using System.Threading;
using AdaskoTheBeAsT.YaraX.Interop;
using AdaskoTheBeAsT.YaraX.Worker.Options;
#if YARAX_INCLUDE_AWS
using AdaskoTheBeAsT.YaraX.Storage.Aws;
#endif
#if YARAX_INCLUDE_AZURE
using AdaskoTheBeAsT.YaraX.Storage.Azure;
using Azure.Monitor.OpenTelemetry.AspNetCore;
#endif
#if YARAX_INCLUDE_GCP
using AdaskoTheBeAsT.YaraX.Storage.GoogleCloud;
#endif
#if YARAX_INCLUDE_WEBHOOK
using AdaskoTheBeAsT.YaraX.Verdict.Webhook;
#endif
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Diagnostics.HealthChecks;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Diagnostics.HealthChecks;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Http.Resilience;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using OpenTelemetry;
using OpenTelemetry.Exporter;
using OpenTelemetry.Logs;
using OpenTelemetry.Metrics;
using OpenTelemetry.Resources;
using OpenTelemetry.Trace;

namespace AdaskoTheBeAsT.YaraX.Worker.Extensions;

internal static class WorkerHostingExtensions
{
    public const string YaraForgeHttpClientName = "YaraForge";

    public static void AddConfiguredCloudProviders(
        this IServiceCollection services,
        IConfiguration configuration)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(configuration);

#if YARAX_INCLUDE_AZURE
        services.AddYaraXAzureProviders(configuration);
#endif
#if YARAX_INCLUDE_AWS
        services.AddYaraXAwsProviders(configuration);
#endif
#if YARAX_INCLUDE_GCP
        services.AddYaraXGoogleCloudProviders(configuration);
#endif
#if YARAX_INCLUDE_WEBHOOK
        services.AddYaraXWebhookVerdictSinks(configuration);
#endif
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

    public static void MapWorkerHealthProbes(this WebApplication app)
    {
        ArgumentNullException.ThrowIfNull(app);

        app.MapHealthChecks(
            "/health/live",
            new HealthCheckOptions
            {
                Predicate = static _ => false,
                ResponseWriter = WriteHealthProbeJsonAsync,
            });

        app.MapHealthChecks(
            "/health/ready",
            new HealthCheckOptions
            {
                Predicate = static check => check.Tags.Contains("ready"),
                ResponseWriter = WriteHealthProbeJsonAsync,
            });
    }

    public static OpenTelemetryActivationInfo AddOptionalYaraXOpenTelemetry(this WebApplicationBuilder builder)
    {
        ArgumentNullException.ThrowIfNull(builder);

        builder.Services
            .AddOptions<OpenTelemetrySettings>()
            .BindConfiguration(OpenTelemetrySettings.SectionName)
            .Validate(
                static s => s.SamplingRatio is >= 0.0 and <= 1.0,
                "OpenTelemetry:SamplingRatio must be between 0.0 and 1.0.")
            .ValidateOnStart();

        var settings = new OpenTelemetrySettings();
        builder.Configuration.GetSection(OpenTelemetrySettings.SectionName).Bind(settings);

        var otlpEndpoint = FirstNonEmpty(
            settings.OtlpEndpoint,
            builder.Configuration["OTEL_EXPORTER_OTLP_ENDPOINT"]);
        var azureMonitorConnectionString = FirstNonEmpty(
            settings.AzureMonitorConnectionString,
            builder.Configuration["APPLICATIONINSIGHTS_CONNECTION_STRING"]);

        var isActivated = settings.Enabled
                          || !string.IsNullOrWhiteSpace(otlpEndpoint)
                          || !string.IsNullOrWhiteSpace(azureMonitorConnectionString);
        if (!isActivated)
        {
            return OpenTelemetryActivationInfo.Disabled(settings.ServiceName);
        }

        return RegisterOpenTelemetryPipeline(builder, settings, otlpEndpoint, azureMonitorConnectionString);
    }

    [SuppressMessage(
        "Reliability",
        "CA2000:Dispose objects before losing scope",
        Justification = "Ownership transfers to IHttpClientFactory primary handler pipeline.")]
    private static HttpMessageHandler CreateYaraForgePrimaryHandler(IServiceProvider sp)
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

    private static YaraForgeRuleSyncService CreateYaraForgeRuleSyncService(IServiceProvider sp)
    {
        var config = sp.GetRequiredService<IOptions<YaraXConfiguration>>().Value;
        var factory = sp.GetRequiredService<IHttpClientFactory>();
        var httpClient = factory.CreateClient(YaraForgeHttpClientName);
        var rulesProvider = sp.GetService<IYaraXRulesProvider>();
        var logger = sp.GetService<ILogger<YaraForgeRuleSyncService>>();
        return new YaraForgeRuleSyncService(config, httpClient, rulesProvider, logger);
    }

    private static System.Threading.Tasks.Task WriteHealthProbeJsonAsync(
        HttpContext httpContext,
        HealthReport report)
    {
        httpContext.Response.ContentType = "application/json; charset=utf-8";
        httpContext.Response.Headers.CacheControl = "no-store";

        var payload = new Dictionary<string, object>(StringComparer.Ordinal)
        {
            ["status"] = report.Status.ToString(),
            ["totalDurationMs"] = Math.Round(report.TotalDuration.TotalMilliseconds, 2),
        };

        if (report.Entries.Count > 0)
        {
            var checks = new Dictionary<string, object>(StringComparer.Ordinal);
            foreach (var entry in report.Entries)
            {
                checks[entry.Key] = new Dictionary<string, object?>(StringComparer.Ordinal)
                {
                    ["status"] = entry.Value.Status.ToString(),
                    ["description"] = entry.Value.Description,
                };
            }

            payload[nameof(checks)] = checks;
        }

        return httpContext.Response.WriteAsync(JsonSerializer.Serialize(payload), httpContext.RequestAborted);
    }

    private static OpenTelemetryActivationInfo RegisterOpenTelemetryPipeline(
        WebApplicationBuilder builder,
        OpenTelemetrySettings settings,
        string? otlpEndpoint,
        string? azureMonitorConnectionString)
    {
        var otlpProtocol = ParseOtlpProtocol(
            FirstNonEmpty(settings.OtlpProtocol, builder.Configuration["OTEL_EXPORTER_OTLP_PROTOCOL"]));
        var serviceVersion = ResolveServiceVersion();
        var samplingRatio = ResolveSamplingRatio(builder, settings);

        var otelBuilder = builder.Services
            .AddOpenTelemetry()
            .ConfigureResource(resource => ConfigureYaraXResource(
                resource,
                settings,
                serviceVersion,
                builder.Environment.EnvironmentName));

        if (settings.EnableTracing)
        {
            ConfigureTracing(otelBuilder, settings, samplingRatio, otlpEndpoint, otlpProtocol);
        }

        if (settings.EnableMetrics)
        {
            ConfigureMetrics(otelBuilder, settings, otlpEndpoint, otlpProtocol);
        }

        if (settings.EnableLogging
            && !string.IsNullOrWhiteSpace(otlpEndpoint))
        {
            ConfigureLogging(builder, settings, serviceVersion, otlpEndpoint, otlpProtocol);
        }

        var azureMonitorRegistered = TryConfigureAzureMonitor(
            builder.Services,
            otelBuilder,
            azureMonitorConnectionString,
            settings.EnableLiveMetrics);

        return new OpenTelemetryActivationInfo(
            Enabled: true,
            ServiceName: settings.ServiceName,
            OtlpEnabled: !string.IsNullOrWhiteSpace(otlpEndpoint),
            AzureMonitorEnabled: azureMonitorRegistered,
            TracingEnabled: settings.EnableTracing,
            MetricsEnabled: settings.EnableMetrics,
            LoggingEnabled: settings.EnableLogging);
    }

    private static void ConfigureYaraXResource(
        ResourceBuilder resource,
        OpenTelemetrySettings settings,
        string serviceVersion,
        string environmentName)
    {
        var serviceName = string.IsNullOrWhiteSpace(settings.ServiceName)
            ? "AdaskoTheBeAsT.YaraX.Worker"
            : settings.ServiceName.Trim();
        var serviceNamespace = string.IsNullOrWhiteSpace(settings.ServiceNamespace)
            ? "security"
            : settings.ServiceNamespace.Trim();

        resource
            .AddService(
                serviceName: serviceName,
                serviceNamespace: serviceNamespace,
                serviceVersion: serviceVersion,
                serviceInstanceId: Environment.MachineName)
            .AddAttributes(
                new KeyValuePair<string, object>[]
                {
                    new("deployment.environment", environmentName),
                });
    }

    private static void ConfigureTracing(
        OpenTelemetryBuilder otelBuilder,
        OpenTelemetrySettings settings,
        double samplingRatio,
        string? otlpEndpoint,
        OtlpExportProtocol? otlpProtocol)
    {
        otelBuilder.WithTracing(tracing =>
        {
            tracing
                .SetSampler(new ParentBasedSampler(new TraceIdRatioBasedSampler(samplingRatio)))
                .AddSource(YaraXTelemetry.ActivitySourceName);

            if (settings.EnableHttpClientInstrumentation)
            {
                tracing.AddHttpClientInstrumentation(static options => options.RecordException = true);
            }

            if (!string.IsNullOrWhiteSpace(otlpEndpoint))
            {
                tracing.AddOtlpExporter(otlp => ApplyOtlpOptions(otlp, otlpEndpoint, otlpProtocol));
            }
        });
    }

    private static void ConfigureMetrics(
        OpenTelemetryBuilder otelBuilder,
        OpenTelemetrySettings settings,
        string? otlpEndpoint,
        OtlpExportProtocol? otlpProtocol)
    {
        otelBuilder.WithMetrics(metrics =>
        {
            metrics.AddMeter(YaraXTelemetry.MeterName);

            if (settings.EnableHttpClientInstrumentation)
            {
                metrics.AddHttpClientInstrumentation();
            }

            if (settings.EnableRuntimeInstrumentation)
            {
                metrics.AddRuntimeInstrumentation();
            }

            if (settings.EnableProcessInstrumentation)
            {
                metrics.AddProcessInstrumentation();
            }

            if (!string.IsNullOrWhiteSpace(otlpEndpoint))
            {
                metrics.AddOtlpExporter(otlp => ApplyOtlpOptions(otlp, otlpEndpoint, otlpProtocol));
            }
        });
    }

    private static void ConfigureLogging(
        WebApplicationBuilder builder,
        OpenTelemetrySettings settings,
        string serviceVersion,
        string otlpEndpoint,
        OtlpExportProtocol? otlpProtocol)
    {
        builder.Logging.AddOpenTelemetry(logging =>
        {
            logging.IncludeScopes = true;
            logging.IncludeFormattedMessage = true;
            logging.ParseStateValues = true;

            var resource = ResourceBuilder.CreateDefault();
            ConfigureYaraXResource(resource, settings, serviceVersion, builder.Environment.EnvironmentName);
            logging.SetResourceBuilder(resource);
            logging.AddOtlpExporter(otlp => ApplyOtlpOptions(otlp, otlpEndpoint, otlpProtocol));
        });
    }

    private static bool TryConfigureAzureMonitor(
        IServiceCollection services,
        OpenTelemetryBuilder otelBuilder,
        string? connectionString,
        bool enableLiveMetrics)
    {
#if YARAX_INCLUDE_AZURE
        if (string.IsNullOrWhiteSpace(connectionString))
        {
            return false;
        }

        if (services.Any(static d => d.ServiceType == typeof(AzureMonitorRegisteredMarker)))
        {
            return true;
        }

        services.AddSingleton<AzureMonitorRegisteredMarker>();
        otelBuilder.UseAzureMonitor(options =>
        {
            options.ConnectionString = connectionString.Trim();
            options.EnableLiveMetrics = enableLiveMetrics;
        });
        return true;
#else
        _ = services;
        _ = otelBuilder;
        _ = connectionString;
        _ = enableLiveMetrics;
        return false;
#endif
    }

    private static void ApplyOtlpOptions(
        OtlpExporterOptions options,
        string endpoint,
        OtlpExportProtocol? protocol)
    {
        if (Uri.TryCreate(endpoint.Trim(), UriKind.Absolute, out var uri))
        {
            options.Endpoint = uri;
        }

        if (protocol.HasValue)
        {
            options.Protocol = protocol.Value;
        }
    }

    private static double ResolveSamplingRatio(
        WebApplicationBuilder builder,
        OpenTelemetrySettings settings)
    {
        var configuredSection = builder.Configuration.GetSection(
            $"{OpenTelemetrySettings.SectionName}:{nameof(OpenTelemetrySettings.SamplingRatio)}");
        if (configuredSection.Exists())
        {
            return Math.Clamp(settings.SamplingRatio, 0.0, 1.0);
        }

        return builder.Environment.IsDevelopment()
            ? 1.0
            : Math.Clamp(settings.SamplingRatio, 0.0, 1.0);
    }

    private static OtlpExportProtocol? ParseOtlpProtocol(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return null;
        }

        return value.Trim().ToLowerInvariant() switch
        {
            "grpc" => OtlpExportProtocol.Grpc,
            "http/protobuf" or "httpprotobuf" => OtlpExportProtocol.HttpProtobuf,
            _ => null,
        };
    }

    private static string ResolveServiceVersion() =>
        typeof(Program).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion
        ?? typeof(Program).Assembly.GetName().Version?.ToString()
        ?? "1.0.0";

    private static string? FirstNonEmpty(
        string? primary,
        string? fallback)
    {
        if (!string.IsNullOrWhiteSpace(primary))
        {
            return primary.Trim();
        }

        return !string.IsNullOrWhiteSpace(fallback) ? fallback.Trim() : null;
    }

    internal sealed record OpenTelemetryActivationInfo(
        bool Enabled,
        string ServiceName,
        bool OtlpEnabled,
        bool AzureMonitorEnabled,
        bool TracingEnabled,
        bool MetricsEnabled,
        bool LoggingEnabled)
    {
        public static OpenTelemetryActivationInfo Disabled(string serviceName) =>
            new(
                Enabled: false,
                ServiceName: serviceName,
                OtlpEnabled: false,
                AzureMonitorEnabled: false,
                TracingEnabled: false,
                MetricsEnabled: false,
                LoggingEnabled: false);

        public void LogIfEnabled(ILogger logger)
        {
            if (Enabled)
            {
                WorkerLogMessages.LogOpenTelemetryEnabled(
                    logger,
                    ServiceName,
                    OtlpEnabled,
                    AzureMonitorEnabled,
                    TracingEnabled,
                    MetricsEnabled,
                    LoggingEnabled);
            }
        }
    }

#if YARAX_INCLUDE_AZURE
    internal sealed class AzureMonitorRegisteredMarker
    {
        public bool IsRegistered { get; } = true;
    }
#endif
}
