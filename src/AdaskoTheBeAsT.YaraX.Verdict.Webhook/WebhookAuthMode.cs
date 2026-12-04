namespace AdaskoTheBeAsT.YaraX.Verdict.Webhook;

public enum WebhookAuthMode
{
    /// <summary>
    /// No authentication header (only suitable for private VPC/cluster endpoints with network policy).
    /// </summary>
    None = 0,

    /// <summary>
    /// Signs every payload with <c>X-YaraX-Timestamp</c> and <c>X-YaraX-Signature-256</c> (HMAC-SHA256).
    /// </summary>
    HmacSha256 = 1,

    /// <summary>
    /// Acquires a Microsoft Entra ID client-credentials OAuth2 bearer token and sends <c>Authorization: Bearer ...</c>.
    /// </summary>
    EntraClientCredentials = 2,
}
