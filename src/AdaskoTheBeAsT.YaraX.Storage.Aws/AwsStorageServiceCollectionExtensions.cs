using System;
using AdaskoTheBeAsT.YaraX.Storage.Abstractions;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;

namespace AdaskoTheBeAsT.YaraX.Storage.Aws;

public static class AwsStorageServiceCollectionExtensions
{
    public static IServiceCollection AddAwsS3PayloadStore(
        this IServiceCollection services,
        Action<AwsS3PayloadStoreOptions> configure)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(configure);

        var options = new AwsS3PayloadStoreOptions();
        configure(options);
        services.AddSingleton<IYaraXPayloadStore>(_ => new AwsS3PayloadStore(options));
        return services;
    }

    public static IServiceCollection AddAwsSqsScanJobSource(
        this IServiceCollection services,
        Action<AwsSqsJobSourceOptions> configure)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(configure);

        var options = new AwsSqsJobSourceOptions();
        configure(options);
        services.AddSingleton<IYaraXScanJobSource>(_ => new AwsSqsScanJobSource(options));
        return services;
    }

    public static IServiceCollection AddAwsSqsVerdictSink(
        this IServiceCollection services,
        Action<AwsSqsVerdictSinkOptions> configure)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(configure);

        var options = new AwsSqsVerdictSinkOptions();
        configure(options);
        services.AddSingleton<IYaraXVerdictSink>(_ => new AwsSqsVerdictSink(options));
        return services;
    }

    public static IServiceCollection AddAwsSnsVerdictSink(
        this IServiceCollection services,
        Action<AwsSnsVerdictSinkOptions> configure)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(configure);

        var options = new AwsSnsVerdictSinkOptions();
        configure(options);
        services.AddSingleton<IYaraXVerdictSink>(_ => new AwsSnsVerdictSink(options));
        return services;
    }

    public static IServiceCollection AddAwsEventBridgeVerdictSink(
        this IServiceCollection services,
        Action<AwsEventBridgeVerdictSinkOptions> configure)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(configure);

        var options = new AwsEventBridgeVerdictSinkOptions();
        configure(options);
        services.AddSingleton<IYaraXVerdictSink>(_ => new AwsEventBridgeVerdictSink(options));
        return services;
    }

    public static IServiceCollection AddAwsS3TagPostScanAction(
        this IServiceCollection services,
        Action<AwsS3TagPostScanActionOptions> configure)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(configure);

        var options = new AwsS3TagPostScanActionOptions();
        configure(options);
        if (options.Enabled)
        {
            services.AddSingleton<IYaraXPostScanAction>(_ => new AwsS3TagPostScanAction(options));
        }

        return services;
    }

    public static IServiceCollection AddYaraXAwsProviders(
        this IServiceCollection services,
        IConfiguration configuration)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(configuration);

        var options = new AwsProvidersOptions();
        configuration.GetSection(AwsProvidersOptions.SectionName).Bind(options);

        foreach (var store in options.S3Stores)
        {
            services.AddSingleton<IYaraXPayloadStore>(_ => new AwsS3PayloadStore(store));
        }

        foreach (var source in options.SqsSources)
        {
            services.AddSingleton<IYaraXScanJobSource>(_ => new AwsSqsScanJobSource(source));
        }

        foreach (var sink in options.SqsVerdictSinks)
        {
            services.AddSingleton<IYaraXVerdictSink>(_ => new AwsSqsVerdictSink(sink));
        }

        foreach (var sink in options.SnsVerdictSinks)
        {
            services.AddSingleton<IYaraXVerdictSink>(_ => new AwsSnsVerdictSink(sink));
        }

        foreach (var sink in options.EventBridgeVerdictSinks)
        {
            services.AddSingleton<IYaraXVerdictSink>(_ => new AwsEventBridgeVerdictSink(sink));
        }

        foreach (var action in options.S3TagPostScanActions)
        {
            if (action.Enabled)
            {
                services.AddSingleton<IYaraXPostScanAction>(_ => new AwsS3TagPostScanAction(action));
            }
        }

        return services;
    }
}
