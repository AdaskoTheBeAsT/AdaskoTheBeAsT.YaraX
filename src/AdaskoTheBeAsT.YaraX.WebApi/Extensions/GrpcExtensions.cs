using System;
using AdaskoTheBeAsT.YaraX.Interop;
using AdaskoTheBeAsT.YaraX.WebApi.Grpc;
using AdaskoTheBeAsT.YaraX.WebApi.Options;
using AdaskoTheBeAsT.YaraX.WebApi.Security;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;

namespace AdaskoTheBeAsT.YaraX.WebApi.Extensions;

internal static class GrpcExtensions
{
    public static GrpcSettings AddYaraXGrpc(this WebApplicationBuilder builder)
    {
        ArgumentNullException.ThrowIfNull(builder);

        builder.Services
            .AddOptions<GrpcSettings>()
            .BindConfiguration(GrpcSettings.SectionName)
            .Validate(
                IsValidGrpcSettings,
                "Grpc settings must have valid Port (1-65535, distinct from HttpPort), positive HttpPort, and positive message size limits.")
            .ValidateOnStart();

        var grpcSettings = new GrpcSettings();
        builder.Configuration.GetSection(GrpcSettings.SectionName).Bind(grpcSettings);

        if (!IsValidGrpcSettings(grpcSettings))
        {
            throw new InvalidOperationException(
                "Invalid Grpc configuration: Port must be between 1 and 65535 and distinct from HttpPort.");
        }

        if (!grpcSettings.Enabled)
        {
            return grpcSettings;
        }

        var yaraConfig = new YaraXConfiguration();
        builder.Configuration.GetSection(nameof(YaraXConfiguration)).Bind(yaraConfig);
        const int maxPayloadCap = int.MaxValue - GrpcSettings.MessageFramingHeadroomBytes;
        var boundedFileBytes = (int)Math.Min(yaraConfig.MaxFileBytes, maxPayloadCap);
        var defaultMaxReceive = checked(Math.Min(yaraConfig.MaxInMemoryScanBytes, boundedFileBytes)
                                        + GrpcSettings.MessageFramingHeadroomBytes);
        var maxReceiveBytes = grpcSettings.MaxReceiveMessageSizeBytes ?? defaultMaxReceive;

        builder.Services.AddSingleton<YaraXGrpcExceptionInterceptor>();
        builder.Services.AddGrpc(options =>
        {
            options.EnableDetailedErrors = grpcSettings.EnableDetailedErrors;
            options.MaxReceiveMessageSize = maxReceiveBytes;
            options.MaxSendMessageSize = grpcSettings.MaxSendMessageSizeBytes;
            options.Interceptors.Add<YaraXGrpcExceptionInterceptor>();
        });

        return grpcSettings;
    }

    public static IEndpointRouteBuilder MapYaraXGrpcEndpoints(this IEndpointRouteBuilder endpoints)
    {
        ArgumentNullException.ThrowIfNull(endpoints);

        endpoints.MapGrpcService<YaraXGrpcScannerService>()
            .RequireAuthorization(YaraXAuthConstants.ScanPolicy)
            .RequireRateLimiting(YaraXAuthConstants.ScanRateLimitPolicy);

        return endpoints;
    }

    internal static bool IsValidGrpcSettings(GrpcSettings settings)
    {
        if (settings.HttpPort is <= 0 or > 65535)
        {
            return false;
        }

        if (settings.Port.HasValue
            && (settings.Port.Value is <= 0 or > 65535
                || settings.Port.Value == settings.HttpPort))
        {
            return false;
        }

        if (settings.MaxReceiveMessageSizeBytes is <= 0)
        {
            return false;
        }

        return settings.MaxSendMessageSizeBytes > 0;
    }
}
