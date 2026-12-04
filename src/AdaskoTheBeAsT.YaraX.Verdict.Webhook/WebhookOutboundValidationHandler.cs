using System;
using System.Globalization;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;
using AdaskoTheBeAsT.YaraX.Interop;

namespace AdaskoTheBeAsT.YaraX.Verdict.Webhook;

/// <summary>
/// Outbound SSRF-protection handler for webhook verdict delivery.
/// Validates scheme, blocks embedded userinfo, and rejects DNS resolutions that point to
/// loopback, RFC1918 private, link-local, or cloud instance metadata IP ranges unless explicitly allowed.
/// </summary>
public sealed class WebhookOutboundValidationHandler(
    bool allowPrivateNetworkTargets = false,
    bool allowInsecureHttpForTesting = false)
    : DelegatingHandler
{
    private readonly bool _allowPrivateNetworkTargets = allowPrivateNetworkTargets;
    private readonly bool _allowInsecureHttpForTesting = allowInsecureHttpForTesting;

    protected override async Task<HttpResponseMessage> SendAsync(
        HttpRequestMessage request,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        if (request.RequestUri is null
            || !request.RequestUri.IsAbsoluteUri)
        {
            throw new InvalidOperationException("Webhook outbound request URI must be an absolute URI.");
        }

        var uri = request.RequestUri;
        if (!string.IsNullOrEmpty(uri.UserInfo))
        {
            throw new InvalidOperationException("Webhook outbound request URI must not contain credentials.");
        }

        var isHttps = string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase);
        var isHttpAllowed = _allowInsecureHttpForTesting
                            && string.Equals(uri.Scheme, Uri.UriSchemeHttp, StringComparison.OrdinalIgnoreCase);
        if (!isHttps
            && !isHttpAllowed)
        {
            throw new InvalidOperationException($"Webhook outbound URI '{uri}' must use the https scheme.");
        }

        if (!_allowPrivateNetworkTargets)
        {
            await ValidateHostAddressesAsync(uri.DnsSafeHost, cancellationToken).ConfigureAwait(false);
        }

        return await base.SendAsync(request, cancellationToken).ConfigureAwait(false);
    }

    private static async Task ValidateHostAddressesAsync(
        string host,
        CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(host))
        {
            throw new InvalidOperationException("Webhook outbound URI host is empty.");
        }

        if (IPAddress.TryParse(host, out var directIp))
        {
            if (YaraForgeOutboundValidationHandler.IsBlockedIpAddress(directIp))
            {
                throw new InvalidOperationException(
                    string.Create(
                        CultureInfo.InvariantCulture,
                        $"Webhook target IP address '{directIp}' is blocked by SSRF policy."));
            }

            return;
        }

        var addresses = await Dns.GetHostAddressesAsync(host, cancellationToken).ConfigureAwait(false);
        if (addresses.Length == 0)
        {
            throw new InvalidOperationException($"Webhook host '{host}' did not resolve to any IP address.");
        }

        var blocked = addresses.FirstOrDefault(YaraForgeOutboundValidationHandler.IsBlockedIpAddress);
        if (blocked is not null)
        {
            throw new InvalidOperationException(
                string.Create(
                    CultureInfo.InvariantCulture,
                    $"Webhook host '{host}' resolved to blocked IP address '{blocked}'."));
        }
    }
}
