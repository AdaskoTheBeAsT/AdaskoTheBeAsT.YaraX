using System;
using System.Collections.Generic;
using System.Diagnostics.CodeAnalysis;
using System.Globalization;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;

namespace AdaskoTheBeAsT.YaraX.Interop;

/// <summary>
/// Outbound SSRF/egress guard for YARA Forge HTTP requests: enforces HTTPS-only scheme,
/// host allowlist, DNS private/loopback/link-local IP blocking, and safe manual redirects
/// that strip <c>Authorization</c> headers on cross-origin hops.
/// </summary>
public sealed class YaraForgeOutboundValidationHandler : DelegatingHandler
{
    public const int DefaultMaxRedirects = 5;

    private readonly HashSet<string> _allowedHosts;
    private readonly Func<string, CancellationToken, Task<IPAddress[]>> _dnsResolver;
    private readonly int _maxRedirects;

    public YaraForgeOutboundValidationHandler(
        IEnumerable<string> allowedHosts,
        HttpMessageHandler innerHandler,
        Func<string, CancellationToken, Task<IPAddress[]>>? dnsResolver = null,
        int maxRedirects = DefaultMaxRedirects)
        : base(innerHandler)
    {
        ArgumentNullException.ThrowIfNull(allowedHosts);
        ArgumentNullException.ThrowIfNull(innerHandler);
        ArgumentOutOfRangeException.ThrowIfNegative(maxRedirects);

        _allowedHosts = new HashSet<string>(
            allowedHosts
                .Where(static h => !string.IsNullOrWhiteSpace(h))
                .Select(static h => h.Trim()),
            StringComparer.OrdinalIgnoreCase);
        _dnsResolver = dnsResolver ?? Dns.GetHostAddressesAsync;
        _maxRedirects = maxRedirects;
    }

#pragma warning disable S3776 // Comprehensive IPv4/IPv6 SSRF range checks are kept flat for clarity.
    internal static bool IsBlockedIpAddress(IPAddress address)
    {
        ArgumentNullException.ThrowIfNull(address);

        if (address.IsIPv4MappedToIPv6)
        {
            address = address.MapToIPv4();
        }

        if (IPAddress.IsLoopback(address)
            || address.Equals(IPAddress.Any)
            || address.Equals(IPAddress.IPv6Any)
            || address.Equals(IPAddress.None)
            || address.Equals(IPAddress.Broadcast)
            || address.Equals(IPAddress.IPv6None))
        {
            return true;
        }

        if (address.AddressFamily == AddressFamily.InterNetwork)
        {
            Span<byte> bytes = stackalloc byte[4];
            if (!address.TryWriteBytes(bytes, out _))
            {
                return true;
            }

            // 0.0.0.0/8 (this host), 10.0.0.0/8 (RFC 1918), 100.64.0.0/10 (CGNAT),
            // 127.0.0.0/8 (loopback), 169.254.0.0/16 (link-local / cloud IMDS),
            // 172.16.0.0/12 (RFC 1918), 192.168.0.0/16 (RFC 1918), 224.0.0.0/4+ (multicast/reserved)
            return bytes[0] == 0
                   || bytes[0] == 10
                   || (bytes[0] == 100 && bytes[1] is >= 64 and <= 127)
                   || bytes[0] == 127
                   || (bytes[0] == 169 && bytes[1] == 254)
                   || (bytes[0] == 172 && bytes[1] is >= 16 and <= 31)
                   || (bytes[0] == 192 && bytes[1] == 168)
                   || bytes[0] >= 224;
        }

        if (address.AddressFamily == AddressFamily.InterNetworkV6)
        {
            if (address.IsIPv6LinkLocal
                || address.IsIPv6SiteLocal
                || address.IsIPv6Multicast
                || address.IsIPv6Teredo)
            {
                return true;
            }

            Span<byte> bytes = stackalloc byte[16];
            if (!address.TryWriteBytes(bytes, out _))
            {
                return true;
            }

            // fc00::/7 (Unique Local Addresses)
            return (bytes[0] & 0xFE) == 0xFC;
        }

        return true;
    }
#pragma warning restore S3776

    internal async Task ValidateUriAsync(
        Uri? uri,
        CancellationToken cancellationToken)
    {
        if (uri?.IsAbsoluteUri != true)
        {
            throw new InvalidOperationException("Outbound YARA Forge request URI must be an absolute HTTPS URI.");
        }

        if (!string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidOperationException(
                $"Outbound YARA Forge request to scheme '{uri.Scheme}' is blocked; only HTTPS is permitted.");
        }

        var host = uri.IdnHost;
        if (string.IsNullOrWhiteSpace(host)
            || !_allowedHosts.Contains(host))
        {
            throw new InvalidOperationException(
                $"Outbound YARA Forge host '{host}' is not in the configured allowlist.");
        }

        if (IPAddress.TryParse(host, out var literalIp))
        {
            if (IsBlockedIpAddress(literalIp))
            {
                throw new InvalidOperationException(
                    string.Create(
                        CultureInfo.InvariantCulture,
                        $"Outbound YARA Forge target IP '{literalIp}' is in a blocked private or link-local range."));
            }

            return;
        }

        IPAddress[] addresses;
        try
        {
            addresses = await _dnsResolver(host, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is SocketException or OperationCanceledException)
        {
            if (ex is OperationCanceledException)
            {
                throw;
            }

            throw new HttpRequestException($"DNS resolution failed for YARA Forge host '{host}'.", ex);
        }

        if (addresses.Length == 0)
        {
            throw new HttpRequestException($"DNS resolution returned no IP addresses for YARA Forge host '{host}'.");
        }

        if (addresses.Any(IsBlockedIpAddress))
        {
            throw new InvalidOperationException(
                $"Outbound YARA Forge host '{host}' resolved to a blocked private, loopback, or link-local IP address.");
        }
    }

    [SuppressMessage(
        "Reliability",
        "CA2000:Dispose objects before losing scope",
        Justification =
            "Returned HttpResponseMessage ownership transfers to caller; intermediate redirect responses are disposed.")]
    protected override async Task<HttpResponseMessage> SendAsync(
        HttpRequestMessage request,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        await ValidateUriAsync(request.RequestUri, cancellationToken).ConfigureAwait(false);

        return await SendHopAsync(request, redirectCount: 0, cancellationToken).ConfigureAwait(false);
    }

    private static bool IsRedirectStatus(HttpStatusCode statusCode) =>
        statusCode is HttpStatusCode.MovedPermanently
            or HttpStatusCode.Found
            or HttpStatusCode.SeeOther
            or HttpStatusCode.TemporaryRedirect
            or HttpStatusCode.PermanentRedirect;

    private static HttpRequestMessage CreateRedirectRequest(
        HttpRequestMessage previous,
        Uri nextUri)
    {
        var sameOrigin = previous.RequestUri is not null
                         && string.Equals(
                             previous.RequestUri.Scheme,
                             nextUri.Scheme,
                             StringComparison.OrdinalIgnoreCase)
                         && string.Equals(previous.RequestUri.Host, nextUri.Host, StringComparison.OrdinalIgnoreCase)
                         && previous.RequestUri.Port == nextUri.Port;

        var next = new HttpRequestMessage(HttpMethod.Get, nextUri);
        foreach (var header in previous.Headers)
        {
            if (!sameOrigin
                && string.Equals(header.Key, "Authorization", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            next.Headers.TryAddWithoutValidation(header.Key, header.Value);
        }

        return next;
    }

    [SuppressMessage(
        "Reliability",
        "CA2000:Dispose objects before losing scope",
        Justification =
            "Non-redirect HttpResponseMessage ownership transfers to caller; redirect responses are disposed.")]
    private async Task<HttpResponseMessage> SendHopAsync(
        HttpRequestMessage currentRequest,
        int redirectCount,
        CancellationToken cancellationToken)
    {
        var response = await base.SendAsync(currentRequest, cancellationToken).ConfigureAwait(false);
        if (!IsRedirectStatus(response.StatusCode)
            || response.Headers.Location is null)
        {
#pragma warning disable IDISP011 // Only redirect responses are disposed below; non-redirect response returns alive to caller.
            return response;
#pragma warning restore IDISP011
        }

        var location = response.Headers.Location;
#pragma warning disable IDISP017 // Redirect response is explicitly disposed before following redirect hop.
        response.Dispose();
#pragma warning restore IDISP017

        if (redirectCount >= _maxRedirects)
        {
            throw new HttpRequestException(
                string.Create(
                    CultureInfo.InvariantCulture,
                    $"Outbound YARA Forge request exceeded maximum redirect count ({_maxRedirects})."));
        }

        var nextUri = location.IsAbsoluteUri
            ? location
            : new Uri(currentRequest.RequestUri!, location);
        await ValidateUriAsync(nextUri, cancellationToken).ConfigureAwait(false);

        using var nextRequest = CreateRedirectRequest(currentRequest, nextUri);
        return await SendHopAsync(nextRequest, redirectCount + 1, cancellationToken).ConfigureAwait(false);
    }
}
