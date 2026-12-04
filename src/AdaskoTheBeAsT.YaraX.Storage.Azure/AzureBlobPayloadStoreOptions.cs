using Azure.Core;

namespace AdaskoTheBeAsT.YaraX.Storage.Azure;

public sealed class AzureBlobPayloadStoreOptions
{
    public string StoreName { get; set; } = string.Empty;

    public string? ServiceUri { get; set; }

    public string ContainerName { get; set; } = string.Empty;

    /// <summary>
    /// Optional connection string for local development / Azurite testing.
    /// Production deployments should omit this and use Managed Identity / Workload Identity via <see cref="ServiceUri"/>.
    /// </summary>
    public string? ConnectionString { get; set; }

    public string? ManagedIdentityClientId { get; set; }

    public TokenCredential? Credential { get; set; }

    /// <summary>
    /// When <c>true</c> (default), prefers Azure Blob <c>VersionId</c> for TOCTOU pinning and falls back to <c>ETag</c> (<c>If-Match</c>).
    /// </summary>
    public bool UseBlobVersioning { get; set; } = true;
}
