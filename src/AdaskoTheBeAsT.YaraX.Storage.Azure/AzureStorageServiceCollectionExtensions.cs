using System;
using AdaskoTheBeAsT.YaraX.Storage.Abstractions;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;

namespace AdaskoTheBeAsT.YaraX.Storage.Azure;

public static class AzureStorageServiceCollectionExtensions
{
    public static IServiceCollection AddYaraXAzureBlobPayloadStore(
        this IServiceCollection services,
        AzureBlobPayloadStoreOptions options)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(options);

        services.AddYaraXReferenceScanning();
        services.AddSingleton<IYaraXPayloadStore>(_ => new AzureBlobPayloadStore(options));
        return services;
    }

    public static IServiceCollection AddYaraXAzureBlobPayloadStore(
        this IServiceCollection services,
        Action<AzureBlobPayloadStoreOptions> configure)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(configure);

        var options = new AzureBlobPayloadStoreOptions();
        configure(options);
        return services.AddYaraXAzureBlobPayloadStore(options);
    }

    public static IServiceCollection AddYaraXAzureServiceBusJobSource(
        this IServiceCollection services,
        AzureServiceBusJobSourceOptions options)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(options);

        services.AddYaraXWorkerPipeline();
        services.AddSingleton<IYaraXScanJobSource>(_ => new AzureServiceBusScanJobSource(options));
        return services;
    }

    public static IServiceCollection AddYaraXAzureStorageQueueJobSource(
        this IServiceCollection services,
        AzureStorageQueueJobSourceOptions options)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(options);

        services.AddYaraXWorkerPipeline();
        services.AddSingleton<IYaraXScanJobSource>(_ => new AzureStorageQueueScanJobSource(options));
        return services;
    }

    public static IServiceCollection AddYaraXAzureServiceBusVerdictSink(
        this IServiceCollection services,
        AzureServiceBusVerdictSinkOptions options)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(options);

        services.AddYaraXWorkerPipeline();
        services.AddSingleton<IYaraXVerdictSink>(_ => new AzureServiceBusVerdictSink(options));
        return services;
    }

    public static IServiceCollection AddYaraXAzureBlobTagPostScanAction(
        this IServiceCollection services,
        AzureBlobTagPostScanActionOptions options)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(options);

        services.AddYaraXWorkerPipeline();
        if (options.Enabled)
        {
            services.AddSingleton<IYaraXPostScanAction>(_ => new AzureBlobTagPostScanAction(options));
        }

        return services;
    }

    public static IServiceCollection AddYaraXAzureProviders(
        this IServiceCollection services,
        IConfiguration configuration,
        string sectionName = AzureProvidersOptions.DefaultSectionName)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(configuration);
        ArgumentException.ThrowIfNullOrWhiteSpace(sectionName);

        var providers = new AzureProvidersOptions();
        configuration.GetSection(sectionName).Bind(providers);

        foreach (var store in providers.BlobStores)
        {
            services.AddYaraXAzureBlobPayloadStore(store);
        }

        foreach (var source in providers.ServiceBusJobSources)
        {
            services.AddYaraXAzureServiceBusJobSource(source);
        }

        foreach (var source in providers.StorageQueueJobSources)
        {
            services.AddYaraXAzureStorageQueueJobSource(source);
        }

        foreach (var sink in providers.ServiceBusVerdictSinks)
        {
            services.AddYaraXAzureServiceBusVerdictSink(sink);
        }

        foreach (var tagAction in providers.BlobTagPostScanActions)
        {
            services.AddYaraXAzureBlobTagPostScanAction(tagAction);
        }

        return services;
    }
}
