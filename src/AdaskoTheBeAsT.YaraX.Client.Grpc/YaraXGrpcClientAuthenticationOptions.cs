using System;
using System.Threading;
using System.Threading.Tasks;
using Azure.Core;

namespace AdaskoTheBeAsT.YaraX.Client.Grpc;

/// <summary>
/// Optional Microsoft Entra ID (Azure AD) machine-to-machine authentication settings for <see cref="YaraXGrpcScannerClient"/>.
/// </summary>
public sealed class YaraXGrpcClientAuthenticationOptions
{
    /// <summary>
    /// Default Entra ID cloud instance URL.
    /// </summary>
    public const string DefaultInstance = "https://login.microsoftonline.com/";

    /// <summary>
    /// Gets or sets a value indicating whether OAuth 2.0 bearer authentication is enabled.
    /// </summary>
    public bool Enabled { get; set; }

    /// <summary>
    /// Gets or sets the Microsoft Entra ID cloud instance URL.
    /// </summary>
    public string Instance { get; set; } = DefaultInstance;

    /// <summary>
    /// Gets or sets the Entra ID tenant identifier.
    /// </summary>
    public string TenantId { get; set; } = string.Empty;

    /// <summary>
    /// Gets or sets the client application (service principal) identifier.
    /// </summary>
    public string ClientId { get; set; } = string.Empty;

    /// <summary>
    /// Gets or sets the client secret used for OAuth 2.0 client-credentials acquisition.
    /// </summary>
    public string? ClientSecret { get; set; }

    /// <summary>
    /// Gets or sets the target OAuth 2.0 scope (for example <c>api://&lt;app-id&gt;/.default</c>).
    /// </summary>
    public string Scope { get; set; } = string.Empty;

    /// <summary>
    /// Gets or sets a value indicating whether Managed Identity / <see cref="Azure.Identity.DefaultAzureCredential"/>
    /// is used instead of a client secret.
    /// </summary>
    public bool UseManagedIdentity { get; set; }

    /// <summary>
    /// Gets or sets an optional user-assigned Managed Identity client identifier.
    /// </summary>
    public string? ManagedIdentityClientId { get; set; }

    /// <summary>
    /// Gets or sets an optional custom <see cref="TokenCredential"/> instance.
    /// </summary>
    public TokenCredential? Credential { get; set; }

    /// <summary>
    /// Gets or sets an optional custom asynchronous delegate returning a bearer access token.
    /// </summary>
    public Func<CancellationToken, ValueTask<string>>? AccessTokenProvider { get; set; }

    /// <summary>
    /// Gets or sets how early before token expiry a cached token should be proactively refreshed.
    /// </summary>
    public TimeSpan TokenRefreshMargin { get; set; } = TimeSpan.FromMinutes(2);
}
