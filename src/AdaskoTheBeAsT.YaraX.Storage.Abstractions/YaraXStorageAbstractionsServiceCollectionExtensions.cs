using System;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;

namespace AdaskoTheBeAsT.YaraX.Storage.Abstractions;

public static class YaraXStorageAbstractionsServiceCollectionExtensions
{
    public static IServiceCollection AddYaraXReferenceScanning(this IServiceCollection services)
    {
        ArgumentNullException.ThrowIfNull(services);

        services.TryAddSingleton<IYaraXPayloadStoreResolver, YaraXPayloadStoreResolver>();
        services.TryAddSingleton<IYaraXReferenceScannerService, YaraXReferenceScannerService>();
        return services;
    }

    public static IServiceCollection AddYaraXWorkerPipeline(
        this IServiceCollection services,
        Action<YaraXWorkerPipelineOptions>? configure = null)
    {
        ArgumentNullException.ThrowIfNull(services);

        services.AddYaraXReferenceScanning();

        var optionsBuilder = services.AddOptions<YaraXWorkerPipelineOptions>()
            .Validate(
                static o => o.MaxDeliveryCount > 0
                            && o.BaseAbandonDelay >= TimeSpan.Zero
                            && o.MaxAbandonDelay >= o.BaseAbandonDelay
                            && o.MaxProcessingDuration > TimeSpan.Zero
                            && o.DefaultLockRenewInterval >= TimeSpan.Zero
                            && (!o.MaxConcurrency.HasValue || o.MaxConcurrency.Value > 0)
                            && o.ReceiveBatchSize > 0
                            && o.ReceiveWaitTime > TimeSpan.Zero
                            && o.IdleBackoffDelay >= TimeSpan.Zero
                            && o.CapacityBackoffDelay >= TimeSpan.Zero,
                "YaraXWorkerPipelineOptions contains invalid concurrency, delivery count, or timing values.")
            .ValidateOnStart();

        if (configure is not null)
        {
            optionsBuilder.Configure(configure);
        }

        services.TryAddSingleton<IYaraXVerdictSinkResolver, YaraXVerdictSinkResolver>();
        services.TryAddSingleton<IYaraXScanJobProcessor, YaraXScanJobProcessor>();
        return services;
    }
}
