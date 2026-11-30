using System;
using System.Diagnostics.CodeAnalysis;
using System.Threading;
using System.Threading.Tasks;
using Azure.Core;

namespace AdaskoTheBeAsT.YaraX.Client.Http;

/// <summary>
/// Optional Microsoft Entra ID M2M authentication settings for <see cref="YaraXScannerClient"/>.
/// Disabled by default so local Development plain-HTTP usage requires no identity configuration.
/// </summary>
public sealed class YaraXClientAuthenticationOptions
{
    public const string DefaultInstance = "https://login.microsoftonline.com/";

    public bool Enabled { get; set; }

    [SuppressMessage(
        "Design",
        "CA1056:URI-like properties should not be strings",
        Justification = "Configuration binding uses string URLs.")]
    [SuppressMessage(
        "Major Code Smell",
        "S3996:URI properties should not be strings",
        Justification = "Configuration binding uses string URLs.")]
    public string Instance { get; set; } = DefaultInstance;

    public string TenantId { get; set; } = string.Empty;

    public string ClientId { get; set; } = string.Empty;

    public string ClientSecret { get; set; } = string.Empty;

    /// <summary>
    /// Target Entra ID scope (for example, <c>api://{ApiClientId}/.default</c>).
    /// </summary>
    public string Scope { get; set; } = string.Empty;

    /// <summary>
    /// Uses Azure Managed Identity / Workload Identity (<see cref="Azure.Identity.DefaultAzureCredential"/>
    /// or <see cref="Azure.Identity.ManagedIdentityCredential"/>) instead of a client secret.
    /// </summary>
    public bool UseManagedIdentity { get; set; }

    /// <summary>
    /// Optional user-assigned Managed Identity client ID when <see cref="UseManagedIdentity"/> is enabled.
    /// </summary>
    public string? ManagedIdentityClientId { get; set; }

    /// <summary>
    /// Proactive early refresh window before token expiration so large streamed uploads do not hit mid-flight 401s.
    /// </summary>
    public TimeSpan ProactiveRefreshMargin { get; set; } = TimeSpan.FromMinutes(2);

    /// <summary>
    /// Optional custom <see cref="TokenCredential"/> (for example, <c>ClientSecretCredential</c>,
    /// <c>WorkloadIdentityCredential</c>, or a test stub).
    /// </summary>
    public TokenCredential? Credential { get; set; }

    /// <summary>
    /// Optional token acquisition delegate (for example, bridging <c>Microsoft.Identity.Web</c>'s
    /// <c>ITokenAcquisition.GetAccessTokenForAppAsync</c>).
    /// </summary>
    public Func<CancellationToken, ValueTask<string>>? AccessTokenProvider { get; set; }
}
