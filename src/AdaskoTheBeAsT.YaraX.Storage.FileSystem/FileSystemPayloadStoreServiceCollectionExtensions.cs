using System;
using System.Collections.Generic;
using AdaskoTheBeAsT.YaraX.Storage.Abstractions;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;

namespace AdaskoTheBeAsT.YaraX.Storage.FileSystem;

public static class FileSystemPayloadStoreServiceCollectionExtensions
{
    public const string DefaultSectionName = "YaraXPayloadStores:FileSystem";

    public static IServiceCollection AddYaraXFileSystemPayloadStore(
        this IServiceCollection services,
        FileSystemPayloadStoreOptions options)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(options);

        services.AddYaraXReferenceScanning();
        var store = new FileSystemPayloadStore(options);
        services.AddSingleton<IYaraXPayloadStore>(store);
        return services;
    }

    public static IServiceCollection AddYaraXFileSystemPayloadStore(
        this IServiceCollection services,
        Action<FileSystemPayloadStoreOptions> configure)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(configure);

        var options = new FileSystemPayloadStoreOptions();
        configure(options);
        return services.AddYaraXFileSystemPayloadStore(options);
    }

    public static IServiceCollection AddYaraXFileSystemPayloadStores(
        this IServiceCollection services,
        IConfiguration configuration,
        string sectionName = DefaultSectionName)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(configuration);
        ArgumentException.ThrowIfNullOrWhiteSpace(sectionName);

        services.AddYaraXReferenceScanning();

        var section = configuration.GetSection(sectionName);
        var stores = section.Get<List<FileSystemPayloadStoreOptions>>();
        if (stores is null or { Count: 0 })
        {
            return services;
        }

        foreach (var storeOptions in stores)
        {
            services.AddYaraXFileSystemPayloadStore(storeOptions);
        }

        return services;
    }
}
