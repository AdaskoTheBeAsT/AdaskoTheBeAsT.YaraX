using System;
using System.Diagnostics.CodeAnalysis;
using System.Globalization;
using System.IO;
using System.Net;
using System.Threading;
using System.Threading.Tasks;
using AdaskoTheBeAsT.YaraX.Storage.Abstractions;
using Google;
using Google.Cloud.Storage.V1;

namespace AdaskoTheBeAsT.YaraX.Storage.GoogleCloud;

public sealed class GoogleCloudStoragePayloadStore
    : IYaraXPayloadStore,
        IDisposable
{
    private readonly StorageClient? _ownedClient;
    private readonly StorageClient _storageClient;
    private readonly string _bucketName;
    private int _disposed;

    public GoogleCloudStoragePayloadStore(GoogleCloudStoragePayloadStoreOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        if (string.IsNullOrWhiteSpace(options.StoreName))
        {
            throw new ArgumentException(
                "GoogleCloudStoragePayloadStoreOptions.StoreName is required.",
                nameof(options));
        }

        if (string.IsNullOrWhiteSpace(options.BucketName))
        {
            throw new ArgumentException(
                "GoogleCloudStoragePayloadStoreOptions.BucketName is required.",
                nameof(options));
        }

        StoreName = options.StoreName.Trim();
        _bucketName = options.BucketName.Trim();
        _ownedClient = CreateStorageClient(options);
        _storageClient = _ownedClient;
    }

    public GoogleCloudStoragePayloadStore(
        string storeName,
        string bucketName,
        StorageClient storageClient)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(storeName);
        ArgumentException.ThrowIfNullOrWhiteSpace(bucketName);
        ArgumentNullException.ThrowIfNull(storageClient);

        StoreName = storeName.Trim();
        _bucketName = bucketName.Trim();
        _storageClient = storageClient;
    }

    public string StoreName { get; }

    public YaraXPayloadReadMode ReadMode => YaraXPayloadReadMode.StreamToSpool;

    public bool TryResolveTrustedLocalPath(
        string objectKey,
        out string fullPath)
    {
        fullPath = string.Empty;
        return false;
    }

    public async Task<YaraXPayloadMetadata> GetMetadataAsync(
        string objectKey,
        CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        var normalizedKey = YaraXObjectKeyValidator.ValidateAndNormalize(StoreName, objectKey);

        try
        {
            var obj = await _storageClient
                .GetObjectAsync(_bucketName, normalizedKey, options: null, cancellationToken)
                .ConfigureAwait(false);
            var length = obj.Size.HasValue ? checked((long)obj.Size.Value) : 0L;
            var version = obj.Generation?.ToString(CultureInfo.InvariantCulture);
            return new YaraXPayloadMetadata(length, version);
        }
        catch (GoogleApiException ex)
        {
            throw TranslateGcsException(ex, normalizedKey, expectedVersion: null);
        }
    }

    [SuppressMessage(
        "Reliability",
        "CA2000:Dispose objects before losing scope",
        Justification = "Ownership of BoundedDownloadStream is returned to the caller.")]
    public async Task<(Stream Stream, YaraXPayloadMetadata Metadata)> OpenReadAsync(
        string objectKey,
        string? expectedVersion = null,
        CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        var normalizedKey = YaraXObjectKeyValidator.ValidateAndNormalize(StoreName, objectKey);
        var parsedExpectedGeneration = ParseOptionalGeneration(normalizedKey, expectedVersion);

        try
        {
            var getOptions = parsedExpectedGeneration.HasValue
                ? new GetObjectOptions
                {
                    IfGenerationMatch = parsedExpectedGeneration.Value,
                }
                : null;

            var obj = await _storageClient
                .GetObjectAsync(_bucketName, normalizedKey, getOptions, cancellationToken)
                .ConfigureAwait(false);

            var actualGeneration = obj.Generation;
            if (parsedExpectedGeneration.HasValue
                && actualGeneration != parsedExpectedGeneration.Value)
            {
                throw new YaraXPayloadVersionMismatchException(
                    StoreName,
                    normalizedKey,
                    expectedVersion,
                    actualGeneration?.ToString(CultureInfo.InvariantCulture));
            }

            var stream = CreateDownloadStream(normalizedKey, expectedVersion, actualGeneration, cancellationToken);
            var length = obj.Size.HasValue ? checked((long)obj.Size.Value) : 0L;
            var version = actualGeneration?.ToString(CultureInfo.InvariantCulture);
            return (stream, new YaraXPayloadMetadata(length, version));
        }
        catch (GoogleApiException ex)
        {
            throw TranslateGcsException(ex, normalizedKey, expectedVersion);
        }
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) == 0)
        {
            _ownedClient?.Dispose();
        }
    }

    internal static StorageClient CreateStorageClient(
        string? baseUri,
        bool useUnauthenticatedEmulator)
    {
        if (string.IsNullOrWhiteSpace(baseUri)
            && !useUnauthenticatedEmulator)
        {
            return StorageClient.Create();
        }

        var builder = new StorageClientBuilder
        {
            UnauthenticatedAccess = useUnauthenticatedEmulator,
        };
        if (!string.IsNullOrWhiteSpace(baseUri))
        {
            builder.BaseUri = baseUri.Trim();
        }

        return builder.Build();
    }

    private static StorageClient CreateStorageClient(GoogleCloudStoragePayloadStoreOptions options) =>
        CreateStorageClient(options.BaseUri, options.UseUnauthenticatedEmulator);

    [SuppressMessage(
        "Reliability",
        "CA2000:Dispose objects before losing scope",
        Justification = "Ownership of BoundedDownloadStream is returned to the caller.")]
    private BoundedDownloadStream CreateDownloadStream(
        string normalizedKey,
        string? expectedVersion,
        long? pinnedGeneration,
        CancellationToken cancellationToken)
    {
        var downloadOptions = pinnedGeneration.HasValue
            ? new DownloadObjectOptions
            {
                IfGenerationMatch = pinnedGeneration.Value,
            }
            : null;

        return new BoundedDownloadStream(
            async (
                destination,
                ct) =>
            {
                try
                {
                    await _storageClient
                        .DownloadObjectAsync(_bucketName, normalizedKey, destination, downloadOptions, ct)
                        .ConfigureAwait(false);
                }
                catch (GoogleApiException ex)
                {
                    throw TranslateGcsException(ex, normalizedKey, expectedVersion);
                }
            },
            cancellationToken);
    }

    private long? ParseOptionalGeneration(
        string normalizedKey,
        string? expectedVersion)
    {
        if (string.IsNullOrWhiteSpace(expectedVersion))
        {
            return null;
        }

        if (long.TryParse(expectedVersion.Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out var parsed)
            && parsed >= 0)
        {
            return parsed;
        }

        throw new YaraXPayloadVersionMismatchException(
            StoreName,
            normalizedKey,
            expectedVersion,
            actualVersion: null);
    }

    private Exception TranslateGcsException(
        GoogleApiException ex,
        string objectKey,
        string? expectedVersion)
    {
        if (ex.HttpStatusCode == HttpStatusCode.NotFound)
        {
            return new YaraXPayloadNotFoundException(StoreName, objectKey);
        }

        if (ex.HttpStatusCode == HttpStatusCode.PreconditionFailed)
        {
            return new YaraXPayloadVersionMismatchException(
                StoreName,
                objectKey,
                expectedVersion,
                actualVersion: null);
        }

        if (GoogleCloudErrorHelper.IsTransientHttpError(ex))
        {
            return new YaraXTransientStorageException(
                StoreName,
                objectKey,
                string.Create(
                    CultureInfo.InvariantCulture,
                    $"Google Cloud Storage returned transient HTTP {(int)ex.HttpStatusCode} for '{objectKey}'."),
                ex);
        }

        return ex;
    }
}
