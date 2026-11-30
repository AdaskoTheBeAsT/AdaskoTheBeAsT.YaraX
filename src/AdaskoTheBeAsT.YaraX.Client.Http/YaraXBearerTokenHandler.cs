using System;
using System.Diagnostics.CodeAnalysis;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Options;

namespace AdaskoTheBeAsT.YaraX.Client.Http;

/// <summary>
/// Attaches Microsoft Entra ID bearer tokens when <see cref="YaraXClientAuthenticationOptions.Enabled"/> is true.
/// Avoids buffering large or non-seekable scan streams on 401 retries.
/// </summary>
internal sealed class YaraXBearerTokenHandler(
    IYaraXAccessTokenProvider tokenProvider,
    IOptionsMonitor<YaraXClientOptions> optionsMonitor)
    : DelegatingHandler
{
    private readonly IYaraXAccessTokenProvider _tokenProvider =
        tokenProvider ?? throw new ArgumentNullException(nameof(tokenProvider));

    private readonly IOptionsMonitor<YaraXClientOptions> _optionsMonitor =
        optionsMonitor ?? throw new ArgumentNullException(nameof(optionsMonitor));

    [SuppressMessage(
        "Reliability",
        "CA2000:Dispose objects before losing scope",
        Justification =
            "Non-retried HttpResponseMessage ownership transfers to caller; retried 401 response is disposed.")]
    protected override async Task<HttpResponseMessage> SendAsync(
        HttpRequestMessage request,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);

        var options = _optionsMonitor.CurrentValue;
        if (!options.Authentication.Enabled
            || request.Headers.Authorization is not null)
        {
            return await base.SendAsync(request, cancellationToken).ConfigureAwait(false);
        }

        var token = await _tokenProvider
            .GetAccessTokenAsync(forceRefresh: false, cancellationToken)
            .ConfigureAwait(false);
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);

        var response = await base.SendAsync(request, cancellationToken).ConfigureAwait(false);
        if (response.StatusCode != HttpStatusCode.Unauthorized
            || !YaraXHttpRequestOptions.CanSafelyReplayContent(request, options.MaxRetryableContentBytes))
        {
#pragma warning disable IDISP011 // Only retried 401 responses are disposed below; otherwise caller owns response.
            return response;
#pragma warning restore IDISP011
        }

#pragma warning disable IDISP017 // First 401 response is explicitly disposed before retrying once with a refreshed token.
        response.Dispose();
#pragma warning restore IDISP017

        var refreshedToken = await _tokenProvider
            .GetAccessTokenAsync(forceRefresh: true, cancellationToken)
            .ConfigureAwait(false);
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", refreshedToken);

        return await base.SendAsync(request, cancellationToken).ConfigureAwait(false);
    }
}
