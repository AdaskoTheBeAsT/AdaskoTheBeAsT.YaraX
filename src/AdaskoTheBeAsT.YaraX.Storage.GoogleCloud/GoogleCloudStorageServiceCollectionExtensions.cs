using System;
using AdaskoTheBeAsT.YaraX.Storage.Abstractions;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;

namespace AdaskoTheBeAsT.YaraX.Storage.GoogleCloud;

public static class GoogleCloudStorageServiceCollectionExtensions
{
    public static IServiceCollection AddGoogleCloudStoragePayloadStore(
        this IServiceCollection services,
        Action<GoogleCloudStoragePayloadStoreOptions> configure)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(configure);

        var options = new GoogleCloudStoragePayloadStoreOptions();
        configure(options);
        services.AddSingleton<IYaraXPayloadStore>(_ => new GoogleCloudStoragePayloadStore(options));
        return services;
    }

    public static IServiceCollection AddGoogleCloudPubSubScanJobSource(
        this IServiceCollection services,
        Action<GoogleCloudPubSubJobSourceOptions> configure)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(configure);

        var options = new GoogleCloudPubSubJobSourceOptions();
        configure(options);
        services.AddSingleton<IYaraXScanJobSource>(_ => new GoogleCloudPubSubScanJobSource(options));
        return services;
    }

    public static IServiceCollection AddGoogleCloudPubSubVerdictSink(
        this IServiceCollection services,
        Action<GoogleCloudPubSubVerdictSinkOptions> configure)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(configure);

        var options = new GoogleCloudPubSubVerdictSinkOptions();
        configure(options);
        services.AddSingleton<IYaraXVerdictSink>(_ => new GoogleCloudPubSubVerdictSink(options));
        return services;
    }

    public static IServiceCollection AddGoogleCloudStorageMetadataPostScanAction(
        this IServiceCollection services,
        Action<GoogleCloudStorageMetadataPostScanActionOptions> configure)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(configure);

        var options = new GoogleCloudStorageMetadataPostScanActionOptions();
        configure(options);
        if (options.Enabled)
        {
            services.AddSingleton<IYaraXPostScanAction>(_ => new GoogleCloudStorageMetadataPostScanAction(options));
        }

        return services;
    }

    public static IServiceCollection AddYaraXGoogleCloudProviders(
        this IServiceCollection services,
        IConfiguration configuration)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(configuration);

        var options = new GoogleCloudProvidersOptions();
        configuration.GetSection(GoogleCloudProvidersOptions.SectionName).Bind(options);

        foreach (var store in options.GcsStores)
        {
            services.AddSingleton<IYaraXPayloadStore>(_ => new GoogleCloudStoragePayloadStore(store));
        }

        foreach (var source in options.PubSubSources)
        {
            services.AddSingleton<IYaraXScanJobSource>(_ => new GoogleCloudPubSubScanJobSource(source));
        }

        foreach (var sink in options.PubSubVerdictSinks)
        {
            services.AddSingleton<IYaraXVerdictSink>(_ => new GoogleCloudPubSubVerdictSink(sink));
        }

        foreach (var action in options.GcsMetadataPostScanActions)
        {
            if (action.Enabled)
            {
                services.AddSingleton<IYaraXPostScanAction>(_ => new GoogleCloudStorageMetadataPostScanAction(action));
            }
        }

        return services;
    }
}
