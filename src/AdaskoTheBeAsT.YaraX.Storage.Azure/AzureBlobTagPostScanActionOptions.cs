using AdaskoTheBeAsT.YaraX.Storage.Abstractions;
using Azure.Core;

namespace AdaskoTheBeAsT.YaraX.Storage.Azure;

/// <summary>
/// Configuration for optional opt-in Azure Blob Index Tag post-scan writes.
/// Disabled by default (<see cref="Enabled"/> = <c>false</c>) to keep worker permissions read-only.
/// </summary>
public sealed class AzureBlobTagPostScanActionOptions
{
    public bool Enabled { get; set; }

    public string ActionName { get; set; } = "azure-blob-tags";

    public string StoreName { get; set; } = string.Empty;

    public string? ServiceUri { get; set; }

    public string ContainerName { get; set; } = string.Empty;

    public string? ConnectionString { get; set; }

    public string? ManagedIdentityClientId { get; set; }

    public TokenCredential? Credential { get; set; }

    public string VerdictTagKey { get; set; } = YaraXBrokerHeaderNames.Verdict;

    public string RulesVersionTagKey { get; set; } = YaraXBrokerHeaderNames.RulesVersion;

    public string ScannedAtTagKey { get; set; } = YaraXBrokerHeaderNames.ScannedAtUtc;
}
