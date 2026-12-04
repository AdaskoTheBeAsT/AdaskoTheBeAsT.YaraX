using System;
using System.Net.Http;
using AdaskoTheBeAsT.YaraX.Storage.Abstractions;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;

namespace AdaskoTheBeAsT.YaraX.Verdict.Webhook;

public static class WebhookVerdictServiceCollectionExtensions
{
    public static IServiceCollection AddWebhookVerdictSink(
        this IServiceCollection services,
        Action<WebhookVerdictSinkOptions> configure)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(configure);

        var options = new WebhookVerdictSinkOptions();
        configure(options);
        return RegisterWebhookSink(services, options);
    }

    public static IServiceCollection AddYaraXWebhookVerdictSinks(
        this IServiceCollection services,
        IConfiguration configuration)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(configuration);

        var providers = new WebhookProvidersOptions();
        configuration.GetSection(WebhookProvidersOptions.SectionName).Bind(providers);

        foreach (var sink in providers.VerdictSinks)
        {
            RegisterWebhookSink(services, sink);
        }

        return services;
    }

    private static IServiceCollection RegisterWebhookSink(
        IServiceCollection services,
        WebhookVerdictSinkOptions options)
    {
        options.ValidateAndGetEndpointUri();
        var clientName = $"YaraX.Webhook.{options.SinkName.Trim()}";
        var timeoutSeconds = Math.Clamp(options.TimeoutSeconds, 1, 120);

        services
            .AddHttpClient(
                clientName,
                client =>
                {
                    client.Timeout = TimeSpan.FromSeconds(timeoutSeconds);
                })
            .ConfigurePrimaryHttpMessageHandler(() => new SocketsHttpHandler
            {
                AllowAutoRedirect = false,
                PooledConnectionLifetime = TimeSpan.FromMinutes(2),
            })
            .AddHttpMessageHandler(() => new WebhookOutboundValidationHandler(
                options.AllowPrivateNetworkTargets,
                options.AllowInsecureHttpForTesting))
            .AddStandardResilienceHandler();

        services.AddSingleton<IYaraXVerdictSink>(sp => new WebhookVerdictSink(
            options,
            sp.GetRequiredService<IHttpClientFactory>(),
            clientName,
            sp.GetService<TimeProvider>()));

        return services;
    }
}
