using System;
using System.Linq;
using System.Net.Http;
using System.Threading;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Http.Resilience;
using Microsoft.Extensions.Options;
using Polly;

namespace AdaskoTheBeAsT.YaraX.Client.Http;

public static class YaraXClientServiceCollectionExtensions
{
    public static IServiceCollection AddYaraXHttpClient(
        this IServiceCollection services,
        IConfiguration configuration,
        Action<HttpStandardResilienceOptions>? configureResilience = null)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(configuration);

        var targetSection = ResolveConfigurationSection(configuration, YaraXClientOptions.SectionName);
        services.Configure<YaraXClientOptions>(targetSection);

        AddYaraXHttpClientCore(services, configureResilience);
        return services;
    }

    public static IServiceCollection AddYaraXHttpClient(
        this IServiceCollection services,
        string sectionName,
        IConfiguration configuration,
        Action<HttpStandardResilienceOptions>? configureResilience = null)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentException.ThrowIfNullOrWhiteSpace(sectionName);
        ArgumentNullException.ThrowIfNull(configuration);

        services.Configure<YaraXClientOptions>(configuration.GetSection(sectionName));

        AddYaraXHttpClientCore(services, configureResilience);
        return services;
    }

    public static IServiceCollection AddYaraXHttpClient(
        this IServiceCollection services,
        Action<YaraXClientOptions> configureOptions,
        Action<HttpStandardResilienceOptions>? configureResilience = null)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(configureOptions);

        services.Configure(configureOptions);

        AddYaraXHttpClientCore(services, configureResilience);
        return services;
    }

    internal static void ConfigureHttpClient(
        IServiceProvider serviceProvider,
        HttpClient httpClient)
    {
        var optionsMonitor = serviceProvider.GetRequiredService<IOptionsMonitor<YaraXClientOptions>>();
        var options = optionsMonitor.CurrentValue;
        if (!string.IsNullOrWhiteSpace(options.Url))
        {
            var normalizedUrl = $"{options.Url.TrimEnd('/')}/";
            if (!Uri.TryCreate(normalizedUrl, UriKind.Absolute, out var baseUri)
                || (!string.Equals(baseUri.Scheme, Uri.UriSchemeHttp, StringComparison.OrdinalIgnoreCase)
                    && !string.Equals(baseUri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase)))
            {
                throw new InvalidOperationException(
                    $"Configured YaraXClient Url '{options.Url}' is not a valid HTTP/HTTPS absolute URI.");
            }

            httpClient.BaseAddress = baseUri;
        }

        // Standard resilience handler governs per-attempt and total request timeouts.
        // Keep HttpClient.Timeout >= TotalRequestTimeout so it never races or aborts large scans early.
        var attemptTimeout = ResolveAttemptTimeout(options);
        var totalTimeout = ResolveTotalRequestTimeout(attemptTimeout);
        httpClient.Timeout = totalTimeout + TimeSpan.FromSeconds(5);
    }

    internal static SocketsHttpHandler CreatePrimaryHttpMessageHandler(IServiceProvider serviceProvider)
    {
        var optionsMonitor = serviceProvider.GetRequiredService<IOptionsMonitor<YaraXClientOptions>>();
        var options = optionsMonitor.CurrentValue;
        return new SocketsHttpHandler
        {
            PooledConnectionLifetime = options.PooledConnectionLifetime,
            PooledConnectionIdleTimeout = options.PooledConnectionIdleTimeout,
            ConnectTimeout = options.ConnectTimeout,
        };
    }

    internal static void ConfigureStandardResilienceOptions(
        HttpStandardResilienceOptions resilienceOptions,
        YaraXClientOptions clientOptions)
    {
        ArgumentNullException.ThrowIfNull(resilienceOptions);
        ArgumentNullException.ThrowIfNull(clientOptions);

        var attemptTimeout = ResolveAttemptTimeout(clientOptions);
        var totalRequestTimeout = ResolveTotalRequestTimeout(attemptTimeout);
        var samplingDuration = TimeSpan.FromTicks(
            Math.Max(attemptTimeout.Ticks * 2, TimeSpan.FromSeconds(30).Ticks));

        resilienceOptions.AttemptTimeout.Timeout = attemptTimeout;
        resilienceOptions.TotalRequestTimeout.Timeout = totalRequestTimeout;
        resilienceOptions.CircuitBreaker.SamplingDuration = samplingDuration;

        var defaultShouldHandle = resilienceOptions.Retry.ShouldHandle;
        var maxRetryableBytes = clientOptions.MaxRetryableContentBytes;
        resilienceOptions.Retry.ShouldHandle = async args =>
        {
            if (!YaraXHttpRequestOptions.CanSafelyRetry(
                    args.Outcome.Result?.RequestMessage ?? args.Context.GetRequestMessage(),
                    maxRetryableBytes))
            {
                return false;
            }

            return await defaultShouldHandle(args).ConfigureAwait(false);
        };
    }

    private static TimeSpan ResolveAttemptTimeout(YaraXClientOptions options) =>
        options.Timeout > TimeSpan.Zero ? options.Timeout : TimeSpan.FromSeconds(60);

    private static TimeSpan ResolveTotalRequestTimeout(TimeSpan attemptTimeout) =>
        TimeSpan.FromTicks(Math.Max(attemptTimeout.Ticks * 2, attemptTimeout.Ticks + TimeSpan.FromSeconds(30).Ticks));

    private static void AddYaraXHttpClientCore(
        IServiceCollection services,
        Action<HttpStandardResilienceOptions>? configureResilience)
    {
        services.AddOptions<YaraXClientOptions>();
        services.TryAddSingleton<IYaraXAccessTokenProvider, YaraXEntraTokenProvider>();
        services.TryAddTransient<YaraXBearerTokenHandler>();

        var builder = services
            .AddHttpClient<IYaraXScannerClient, YaraXScannerClient>(ConfigureHttpClient)
            .ConfigurePrimaryHttpMessageHandler(CreatePrimaryHttpMessageHandler)
            .AddHttpMessageHandler<YaraXBearerTokenHandler>()
            .SetHandlerLifetime(Timeout.InfiniteTimeSpan);

        var resilienceBuilder = builder.AddStandardResilienceHandler();
        resilienceBuilder.Configure((
            resilienceOptions,
            serviceProvider) =>
        {
            var clientOptions = serviceProvider
                .GetRequiredService<IOptionsMonitor<YaraXClientOptions>>()
                .CurrentValue;
            ConfigureStandardResilienceOptions(resilienceOptions, clientOptions);
            configureResilience?.Invoke(resilienceOptions);
        });
    }

    private static IConfiguration ResolveConfigurationSection(
        IConfiguration configuration,
        string defaultSectionName)
    {
        var namedSection = configuration.GetSection(defaultSectionName);
        if (namedSection.GetChildren().Any())
        {
            return namedSection;
        }

        return configuration is IConfigurationSection section
            ? section
            : namedSection;
    }
}
