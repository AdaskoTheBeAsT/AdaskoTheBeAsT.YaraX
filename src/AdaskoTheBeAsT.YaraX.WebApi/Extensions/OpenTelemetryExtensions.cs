using System;
using System.Collections.Generic;
using System.Linq;
using System.Reflection;
using AdaskoTheBeAsT.Interop.Execution;
using AdaskoTheBeAsT.YaraX.Interop;
using AdaskoTheBeAsT.YaraX.WebApi.Options;
using AdaskoTheBeAsT.YaraX.WebApi.Security;
using Azure.Monitor.OpenTelemetry.AspNetCore;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using OpenTelemetry;
using OpenTelemetry.Exporter;
using OpenTelemetry.Logs;
using OpenTelemetry.Metrics;
using OpenTelemetry.Resources;
using OpenTelemetry.Trace;

namespace AdaskoTheBeAsT.YaraX.WebApi.Extensions;

internal static class OpenTelemetryExtensions
{
    private static readonly string[] ExcludedPaths =
    [
        "/health",
        "/openapi",
        "/swagger",
        "/scalar",
    ];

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

    internal static bool ShouldInstrumentRequest(HttpContext httpContext)
    {
        var path = httpContext.Request.Path;
        return ExcludedPaths.All(prefix => !path.StartsWithSegments(prefix, StringComparison.OrdinalIgnoreCase));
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
            ? "AdaskoTheBeAsT.YaraX.WebApi"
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
                .AddSource(YaraXTelemetry.ActivitySourceName)
                .AddSource(ExecutionDiagnosticNames.SourceName)
                .AddAspNetCoreInstrumentation(options =>
                {
                    options.RecordException = true;
                    options.Filter = ShouldInstrumentRequest;
                });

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
            metrics
                .AddMeter(YaraXTelemetry.MeterName)
                .AddMeter(ExecutionDiagnosticNames.SourceName)
                .AddAspNetCoreInstrumentation();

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
        if (string.IsNullOrWhiteSpace(connectionString))
        {
            return false;
        }

        // Guard against duplicate Azure Monitor registration (ADR-006 pattern).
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
                WebApiLogMessages.LogOpenTelemetryEnabled(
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

    internal sealed class AzureMonitorRegisteredMarker
    {
        public bool IsRegistered { get; } = true;
    }
}
