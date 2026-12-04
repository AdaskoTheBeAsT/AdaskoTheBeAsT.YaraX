using System;
using System.Globalization;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using AdaskoTheBeAsT.YaraX.Contracts;
using AdaskoTheBeAsT.YaraX.Storage.Abstractions;
using Microsoft.Identity.Client;

namespace AdaskoTheBeAsT.YaraX.Verdict.Webhook;

public sealed class WebhookVerdictSink : IYaraXVerdictSink
{
    private readonly IHttpClientFactory _httpClientFactory;
    private readonly string _httpClientName;
    private readonly Uri _endpointUri;
    private readonly WebhookAuthMode _authMode;
    private readonly string? _hmacSecret;
    private readonly IConfidentialClientApplication? _entraClient;
    private readonly string[]? _entraScopes;
    private readonly TimeProvider _timeProvider;

    public WebhookVerdictSink(
        WebhookVerdictSinkOptions options,
        IHttpClientFactory httpClientFactory,
        string httpClientName,
        TimeProvider? timeProvider = null)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(httpClientFactory);
        ArgumentException.ThrowIfNullOrWhiteSpace(httpClientName);

        _endpointUri = options.ValidateAndGetEndpointUri();
        SinkName = options.SinkName.Trim();
        _httpClientFactory = httpClientFactory;
        _httpClientName = httpClientName;
        _authMode = options.AuthMode;
        _hmacSecret = options.HmacSecret;
        _timeProvider = timeProvider ?? TimeProvider.System;

        if (_authMode == WebhookAuthMode.EntraClientCredentials)
        {
            _entraClient = ConfidentialClientApplicationBuilder
                .Create(options.EntraClientId!.Trim())
                .WithClientSecret(options.EntraClientSecret!.Trim())
                .WithTenantId(options.EntraTenantId!.Trim())
                .Build();
            _entraScopes = [options.EntraScope!.Trim()];
        }
    }

    public string SinkName { get; }

    public async Task PublishAsync(
        YaraXScanJobResult result,
        YaraXVerdictPublishContext? context = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(result);

        var body = YaraXScanJobSerializer.SerializeResult(result);
        using var request = new HttpRequestMessage(HttpMethod.Post, _endpointUri)
        {
            Content = new StringContent(body, Encoding.UTF8, "application/json"),
        };
        ApplyStandardHeaders(request, result, context);
        await ApplyAuthenticationAsync(request, body, cancellationToken).ConfigureAwait(false);

        var client = _httpClientFactory.CreateClient(_httpClientName);
        HttpResponseMessage response;
        try
        {
            response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancellationToken)
                .ConfigureAwait(false);
        }
        catch (HttpRequestException ex)
        {
            throw new YaraXTransientBrokerException(
                SinkName,
                $"Webhook HTTP error while publishing verdict for job '{result.JobId}': {ex.Message}",
                ex);
        }
        catch (TaskCanceledException ex) when (!cancellationToken.IsCancellationRequested)
        {
            throw new YaraXTransientBrokerException(
                SinkName,
                $"Webhook request timed out while publishing verdict for job '{result.JobId}'.",
                ex);
        }

        using (response)
        {
            if (response.IsSuccessStatusCode)
            {
                return;
            }

            if (IsTransientStatusCode(response.StatusCode))
            {
                throw new YaraXTransientBrokerException(
                    SinkName,
                    string.Create(
                        CultureInfo.InvariantCulture,
                        $"Webhook endpoint returned transient HTTP {(int)response.StatusCode} for job '{result.JobId}'."));
            }

            throw new InvalidOperationException(
                string.Create(
                    CultureInfo.InvariantCulture,
                    $"Webhook endpoint rejected verdict for job '{result.JobId}' with HTTP {(int)response.StatusCode}."));
        }
    }

    private static bool IsTransientStatusCode(HttpStatusCode statusCode) =>
        statusCode is HttpStatusCode.RequestTimeout
            or HttpStatusCode.TooManyRequests
            or >= HttpStatusCode.InternalServerError;

    private static void ApplyStandardHeaders(
        HttpRequestMessage request,
        YaraXScanJobResult result,
        YaraXVerdictPublishContext? context)
    {
        request.Headers.TryAddWithoutValidation("X-YaraX-Job-Id", result.JobId);
        request.Headers.TryAddWithoutValidation("X-YaraX-Verdict", result.Verdict.ToString());
        request.Headers.TryAddWithoutValidation("X-YaraX-Store", result.StoreName);

        if (!string.IsNullOrWhiteSpace(result.CorrelationId))
        {
            request.Headers.TryAddWithoutValidation("X-YaraX-Correlation-Id", result.CorrelationId);
        }

        if (!string.IsNullOrWhiteSpace(context?.TraceParent))
        {
            request.Headers.TryAddWithoutValidation(YaraXBrokerHeaderNames.TraceParent, context.TraceParent);
        }

        if (!string.IsNullOrWhiteSpace(context?.TraceState))
        {
            request.Headers.TryAddWithoutValidation(YaraXBrokerHeaderNames.TraceState, context.TraceState);
        }
    }

    private async Task ApplyAuthenticationAsync(
        HttpRequestMessage request,
        string payload,
        CancellationToken cancellationToken)
    {
        if (_authMode == WebhookAuthMode.HmacSha256
            && !string.IsNullOrEmpty(_hmacSecret))
        {
            var (timestamp, signature) = WebhookHmacSigner.Sign(
                _hmacSecret,
                payload,
                _timeProvider.GetUtcNow());
            request.Headers.TryAddWithoutValidation(WebhookHmacSigner.TimestampHeaderName, timestamp);
            request.Headers.TryAddWithoutValidation(WebhookHmacSigner.SignatureHeaderName, signature);
            return;
        }

        if (_authMode == WebhookAuthMode.EntraClientCredentials
            && _entraClient is not null
            && _entraScopes is not null)
        {
            try
            {
                var tokenResult = await _entraClient
                    .AcquireTokenForClient(_entraScopes)
                    .ExecuteAsync(cancellationToken)
                    .ConfigureAwait(false);
                request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", tokenResult.AccessToken);
            }
            catch (MsalServiceException ex) when (ex.StatusCode is 408 or 429 or >= 500)
            {
                throw new YaraXTransientBrokerException(
                    SinkName,
                    string.Create(
                        CultureInfo.InvariantCulture,
                        $"Microsoft Entra ID token endpoint transient error (HTTP {ex.StatusCode}): {ex.Message}"),
                    ex);
            }
        }
    }
}
