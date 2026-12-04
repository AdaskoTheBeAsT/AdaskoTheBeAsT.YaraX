using System;
using System.Collections.Generic;
using System.Globalization;
using System.Threading;
using System.Threading.Tasks;
using AdaskoTheBeAsT.YaraX.Contracts;
using AdaskoTheBeAsT.YaraX.Storage.Abstractions;
using Google.Cloud.Storage.V1;
using GcsObject = Google.Apis.Storage.v1.Data.Object;

namespace AdaskoTheBeAsT.YaraX.Storage.GoogleCloud;

public sealed class GoogleCloudStorageMetadataPostScanAction
    : IYaraXPostScanAction,
        IDisposable
{
    private readonly StorageClient? _ownedClient;
    private readonly StorageClient _storageClient;
    private readonly string _storeName;
    private readonly string _bucketName;
    private readonly string _verdictKey;
    private readonly string _rulesVersionKey;
    private readonly string _scannedAtKey;
    private int _disposed;

    public GoogleCloudStorageMetadataPostScanAction(GoogleCloudStorageMetadataPostScanActionOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        if (string.IsNullOrWhiteSpace(options.StoreName))
        {
            throw new ArgumentException(
                "GoogleCloudStorageMetadataPostScanActionOptions.StoreName is required.",
                nameof(options));
        }

        if (string.IsNullOrWhiteSpace(options.BucketName))
        {
            throw new ArgumentException(
                "GoogleCloudStorageMetadataPostScanActionOptions.BucketName is required.",
                nameof(options));
        }

        _storeName = options.StoreName.Trim();
        _bucketName = options.BucketName.Trim();
        _verdictKey = string.IsNullOrWhiteSpace(options.VerdictMetadataKey)
            ? "yarax-verdict"
            : options.VerdictMetadataKey.Trim();
        _rulesVersionKey = string.IsNullOrWhiteSpace(options.RulesVersionMetadataKey)
            ? "yarax-rules-version"
            : options.RulesVersionMetadataKey.Trim();
        _scannedAtKey = string.IsNullOrWhiteSpace(options.ScannedAtMetadataKey)
            ? "yarax-scanned-at"
            : options.ScannedAtMetadataKey.Trim();
        _ownedClient = GoogleCloudStoragePayloadStore.CreateStorageClient(
            options.BaseUri,
            options.UseUnauthenticatedEmulator);
        _storageClient = _ownedClient;
    }

    public GoogleCloudStorageMetadataPostScanAction(
        string storeName,
        string bucketName,
        StorageClient storageClient,
        string verdictMetadataKey = "yarax-verdict",
        string rulesVersionMetadataKey = "yarax-rules-version",
        string scannedAtMetadataKey = "yarax-scanned-at")
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(storeName);
        ArgumentException.ThrowIfNullOrWhiteSpace(bucketName);
        ArgumentNullException.ThrowIfNull(storageClient);

        _storeName = storeName.Trim();
        _bucketName = bucketName.Trim();
        _storageClient = storageClient;
        _verdictKey = verdictMetadataKey;
        _rulesVersionKey = rulesVersionMetadataKey;
        _scannedAtKey = scannedAtMetadataKey;
    }

    public string ActionName => $"gcp-gcs-metadata:{_storeName}";

    public bool CanHandle(string storeName) => string.Equals(storeName, _storeName, StringComparison.OrdinalIgnoreCase);

    public async Task ExecuteAsync(
        YaraXScanJob job,
        YaraXScanJobResult result,
        CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        ArgumentNullException.ThrowIfNull(job);
        ArgumentNullException.ThrowIfNull(result);

        if (!CanHandle(job.StoreName))
        {
            return;
        }

        var normalizedKey = YaraXObjectKeyValidator.ValidateAndNormalize(_storeName, job.ObjectKey);
        var metadata = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            [_verdictKey] = result.Verdict.ToString(),
            [_scannedAtKey] = result.CompletedAtUtc.ToString("O", CultureInfo.InvariantCulture),
        };

        if (result.RulesVersion > 0)
        {
            metadata[_rulesVersionKey] = result.RulesVersion.ToString(CultureInfo.InvariantCulture);
        }

        var patch = new GcsObject
        {
            Bucket = _bucketName,
            Name = normalizedKey,
            Metadata = metadata,
        };

        PatchObjectOptions? patchOptions = null;
        if (!string.IsNullOrWhiteSpace(result.ScannedVersion)
            && long.TryParse(result.ScannedVersion, NumberStyles.Integer, CultureInfo.InvariantCulture, out var gen)
            && gen >= 0)
        {
            patchOptions = new PatchObjectOptions
            {
                IfGenerationMatch = gen,
            };
        }

        await _storageClient.PatchObjectAsync(patch, patchOptions, cancellationToken).ConfigureAwait(false);
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) == 0)
        {
            _ownedClient?.Dispose();
        }
    }
}
