using System;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;

namespace AdaskoTheBeAsT.YaraX.Client.Grpc;

/// <summary>
/// Dependency injection registration extensions for <see cref="IYaraXGrpcScannerClient"/>.
/// </summary>
public static class YaraXGrpcClientServiceCollectionExtensions
{
    /// <summary>
    /// Registers <see cref="IYaraXGrpcScannerClient"/> bound to the default <c>YaraXGrpcClient</c> configuration section.
    /// </summary>
    /// <param name="services">Target service collection.</param>
    /// <param name="configuration">Application configuration root.</param>
    /// <returns>The updated service collection.</returns>
    public static IServiceCollection AddYaraXGrpcClient(
        this IServiceCollection services,
        IConfiguration configuration) =>
        services.AddYaraXGrpcClient(YaraXGrpcClientOptions.SectionName, configuration);

    /// <summary>
    /// Registers <see cref="IYaraXGrpcScannerClient"/> bound to the specified configuration section.
    /// </summary>
    /// <param name="services">Target service collection.</param>
    /// <param name="sectionName">Configuration section name.</param>
    /// <param name="configuration">Application configuration root.</param>
    /// <returns>The updated service collection.</returns>
    public static IServiceCollection AddYaraXGrpcClient(
        this IServiceCollection services,
        string sectionName,
        IConfiguration configuration)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentException.ThrowIfNullOrWhiteSpace(sectionName);
        ArgumentNullException.ThrowIfNull(configuration);

        services.AddOptions<YaraXGrpcClientOptions>()
            .Bind(configuration.GetSection(sectionName));

        RegisterCoreServices(services);
        return services;
    }

    /// <summary>
    /// Registers <see cref="IYaraXGrpcScannerClient"/> configured via delegate.
    /// </summary>
    /// <param name="services">Target service collection.</param>
    /// <param name="configureOptions">Delegate to configure <see cref="YaraXGrpcClientOptions"/>.</param>
    /// <returns>The updated service collection.</returns>
    public static IServiceCollection AddYaraXGrpcClient(
        this IServiceCollection services,
        Action<YaraXGrpcClientOptions> configureOptions)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(configureOptions);

        services.AddOptions<YaraXGrpcClientOptions>()
            .Configure(configureOptions);

        RegisterCoreServices(services);
        return services;
    }

    private static void RegisterCoreServices(IServiceCollection services)
    {
        services.TryAddSingleton<IYaraXGrpcAccessTokenProvider, YaraXGrpcEntraTokenProvider>();
        services.TryAddSingleton<IYaraXGrpcScannerClient, YaraXGrpcScannerClient>();
    }
}
