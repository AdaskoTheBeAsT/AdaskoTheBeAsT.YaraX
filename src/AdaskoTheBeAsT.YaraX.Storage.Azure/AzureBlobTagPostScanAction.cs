using System;
using System.Collections.Generic;
using System.Globalization;
using System.Threading;
using System.Threading.Tasks;
using AdaskoTheBeAsT.YaraX.Contracts;
using AdaskoTheBeAsT.YaraX.Storage.Abstractions;
using Azure.Storage.Blobs;

namespace AdaskoTheBeAsT.YaraX.Storage.Azure;

/// <summary>
/// Opt-in post-scan action writing YARA-X scan verdict tags as Azure Blob Index Tags for ABAC policies.
/// </summary>
public sealed class AzureBlobTagPostScanAction : IYaraXPostScanAction
{
    private readonly BlobContainerClient _containerClient;
    private readonly string _storeName;
    private readonly string _verdictTagKey;
    private readonly string _rulesVersionTagKey;
    private readonly string _scannedAtTagKey;

    public AzureBlobTagPostScanAction(AzureBlobTagPostScanActionOptions options)
        : this(
            ValidateOptions(options),
            CreateContainerClient(options),
            options)
    {
    }

    public AzureBlobTagPostScanAction(
        string storeName,
        BlobContainerClient containerClient,
        AzureBlobTagPostScanActionOptions? options = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(storeName);
        ArgumentNullException.ThrowIfNull(containerClient);

        _storeName = storeName.Trim();
        _containerClient = containerClient;
        ActionName = string.IsNullOrWhiteSpace(options?.ActionName)
            ? $"azure-blob-tags:{_storeName}"
            : options.ActionName.Trim();
        _verdictTagKey = string.IsNullOrWhiteSpace(options?.VerdictTagKey)
            ? YaraXBrokerHeaderNames.Verdict
            : options.VerdictTagKey.Trim();
        _rulesVersionTagKey = string.IsNullOrWhiteSpace(options?.RulesVersionTagKey)
            ? YaraXBrokerHeaderNames.RulesVersion
            : options.RulesVersionTagKey.Trim();
        _scannedAtTagKey = string.IsNullOrWhiteSpace(options?.ScannedAtTagKey)
            ? YaraXBrokerHeaderNames.ScannedAtUtc
            : options.ScannedAtTagKey.Trim();
    }

    public string ActionName { get; }

    public bool CanHandle(string storeName) =>
        string.Equals(storeName?.Trim(), _storeName, StringComparison.OrdinalIgnoreCase);

    public async Task ExecuteAsync(
        YaraXScanJob job,
        YaraXScanJobResult result,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(job);
        ArgumentNullException.ThrowIfNull(result);

        var normalizedKey = YaraXObjectKeyValidator.ValidateAndNormalize(_storeName, job.ObjectKey);
        var blobClient = _containerClient.GetBlobClient(normalizedKey);
        if (!string.IsNullOrWhiteSpace(result.ScannedVersion)
            && !AzureBlobPayloadStore.LooksLikeETag(result.ScannedVersion))
        {
            blobClient = blobClient.WithVersion(result.ScannedVersion.Trim());
        }

        var tags = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            [_verdictTagKey] = result.Verdict.ToString().ToLowerInvariant(),
            [_rulesVersionTagKey] = result.RulesVersion.ToString(CultureInfo.InvariantCulture),
            [_scannedAtTagKey] = result.CompletedAtUtc.UtcDateTime.ToString(
                "yyyy-MM-ddTHH:mm:ssZ",
                CultureInfo.InvariantCulture),
        };

        using var response = await blobClient
            .SetTagsAsync(tags, cancellationToken: cancellationToken)
            .ConfigureAwait(false);
    }

    private static string ValidateOptions(AzureBlobTagPostScanActionOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        if (string.IsNullOrWhiteSpace(options.StoreName))
        {
            throw new ArgumentException("AzureBlobTagPostScanActionOptions.StoreName is required.", nameof(options));
        }

        return options.StoreName.Trim();
    }

    private static BlobContainerClient CreateContainerClient(AzureBlobTagPostScanActionOptions options)
    {
        if (string.IsNullOrWhiteSpace(options.ContainerName))
        {
            throw new ArgumentException(
                "AzureBlobTagPostScanActionOptions.ContainerName is required.",
                nameof(options));
        }

        var containerName = options.ContainerName.Trim();
        if (!string.IsNullOrWhiteSpace(options.ConnectionString))
        {
            return new BlobContainerClient(options.ConnectionString.Trim(), containerName);
        }

        if (string.IsNullOrWhiteSpace(options.ServiceUri)
            || !Uri.TryCreate(options.ServiceUri.Trim(), UriKind.Absolute, out var uri))
        {
            throw new ArgumentException(
                "AzureBlobTagPostScanActionOptions requires either ServiceUri or ConnectionString.",
                nameof(options));
        }

        var credential = AzureCredentialFactory.Create(options.Credential, options.ManagedIdentityClientId);
        return new BlobServiceClient(uri, credential).GetBlobContainerClient(containerName);
    }
}
