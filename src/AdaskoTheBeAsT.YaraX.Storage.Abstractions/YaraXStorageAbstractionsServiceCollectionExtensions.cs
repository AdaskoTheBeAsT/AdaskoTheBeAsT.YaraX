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
}
