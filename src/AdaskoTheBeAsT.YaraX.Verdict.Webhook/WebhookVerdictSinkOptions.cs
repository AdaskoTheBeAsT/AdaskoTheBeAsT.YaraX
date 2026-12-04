using System;

namespace AdaskoTheBeAsT.YaraX.Verdict.Webhook;

public sealed class WebhookVerdictSinkOptions
{
    public string SinkName { get; set; } = string.Empty;

    public string EndpointUri { get; set; } = string.Empty;

    public WebhookAuthMode AuthMode { get; set; } = WebhookAuthMode.HmacSha256;

    public string? HmacSecret { get; set; }

    public string? EntraTenantId { get; set; }

    public string? EntraClientId { get; set; }

    public string? EntraClientSecret { get; set; }

    public string? EntraScope { get; set; }

    public int TimeoutSeconds { get; set; } = 15;

    /// <summary>
    /// When <c>false</c> (default), DNS resolution blocks loopback, RFC1918 private networks, link-local,
    /// and cloud metadata endpoints (<c>169.254.169.254</c>) to prevent SSRF.
    /// </summary>
    public bool AllowPrivateNetworkTargets { get; set; }

    /// <summary>
    /// Permits plain <c>http://</c> endpoints for local testing only. Leave <c>false</c> in production.
    /// </summary>
    public bool AllowInsecureHttpForTesting { get; set; }

    internal Uri ValidateAndGetEndpointUri(string paramName = "options")
    {
        if (string.IsNullOrWhiteSpace(SinkName))
        {
            throw new ArgumentException("WebhookVerdictSinkOptions.SinkName is required.", paramName);
        }

        if (string.IsNullOrWhiteSpace(EndpointUri)
            || !Uri.TryCreate(EndpointUri.Trim(), UriKind.Absolute, out var uri))
        {
            throw new ArgumentException("WebhookVerdictSinkOptions.EndpointUri must be an absolute URI.", paramName);
        }

        if (!string.IsNullOrEmpty(uri.UserInfo))
        {
            throw new ArgumentException(
                "WebhookVerdictSinkOptions.EndpointUri must not contain credentials.",
                paramName);
        }

        var isHttps = string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase);
        var isHttpAllowed = AllowInsecureHttpForTesting
                            && string.Equals(uri.Scheme, Uri.UriSchemeHttp, StringComparison.OrdinalIgnoreCase);
        if (!isHttps
            && !isHttpAllowed)
        {
            throw new ArgumentException(
                $"WebhookVerdictSinkOptions.EndpointUri '{uri}' must use the https scheme.",
                paramName);
        }

        if (AuthMode == WebhookAuthMode.HmacSha256
            && string.IsNullOrWhiteSpace(HmacSecret))
        {
            throw new ArgumentException(
                "WebhookVerdictSinkOptions.HmacSecret is required when AuthMode is HmacSha256.",
                paramName);
        }

        if (AuthMode == WebhookAuthMode.EntraClientCredentials
            && (string.IsNullOrWhiteSpace(EntraTenantId)
                || string.IsNullOrWhiteSpace(EntraClientId)
                || string.IsNullOrWhiteSpace(EntraClientSecret)
                || string.IsNullOrWhiteSpace(EntraScope)))
        {
            throw new ArgumentException(
                "EntraTenantId, EntraClientId, EntraClientSecret, and EntraScope are required when AuthMode is EntraClientCredentials.",
                paramName);
        }

        return uri;
    }
}
