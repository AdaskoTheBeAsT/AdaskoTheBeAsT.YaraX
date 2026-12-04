using System;
using System.Diagnostics.CodeAnalysis;
using System.Globalization;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using AdaskoTheBeAsT.YaraX.Storage.Abstractions;
using Azure;
using Azure.Storage.Blobs;
using Azure.Storage.Blobs.Models;

namespace AdaskoTheBeAsT.YaraX.Storage.Azure;

public sealed class AzureBlobPayloadStore : IYaraXPayloadStore
{
    private readonly BlobContainerClient _containerClient;
    private readonly bool _useBlobVersioning;

    public AzureBlobPayloadStore(AzureBlobPayloadStoreOptions options)
        : this(
            ValidateStoreName(options),
            CreateContainerClient(options),
            options.UseBlobVersioning)
    {
    }

    public AzureBlobPayloadStore(
        string storeName,
        BlobContainerClient containerClient,
        bool useBlobVersioning = true)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(storeName);
        ArgumentNullException.ThrowIfNull(containerClient);

        StoreName = storeName.Trim();
        _containerClient = containerClient;
        _useBlobVersioning = useBlobVersioning;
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
        var normalizedKey = YaraXObjectKeyValidator.ValidateAndNormalize(StoreName, objectKey);
        var blobClient = _containerClient.GetBlobClient(normalizedKey);

        try
        {
            var response = await blobClient
                .GetPropertiesAsync(cancellationToken: cancellationToken)
                .ConfigureAwait(false);
            var properties = response.Value;
            var version = ResolveEffectiveVersion(properties.VersionId, properties.ETag, _useBlobVersioning);
            return new YaraXPayloadMetadata(properties.ContentLength, version);
        }
        catch (RequestFailedException ex)
        {
            throw TranslateStorageException(ex, normalizedKey, expectedVersion: null);
        }
    }

    [SuppressMessage(
        "Reliability",
        "CA2000:Dispose objects before losing scope",
        Justification =
            "Ownership of the downloaded stream transfers to the caller; it is disposed on validation failure.")]
    public async Task<(Stream Stream, YaraXPayloadMetadata Metadata)> OpenReadAsync(
        string objectKey,
        string? expectedVersion = null,
        CancellationToken cancellationToken = default)
    {
        var normalizedKey = YaraXObjectKeyValidator.ValidateAndNormalize(StoreName, objectKey);
        var (blobClient, downloadOptions) = PrepareDownloadTarget(normalizedKey, expectedVersion);

        try
        {
            var response = await blobClient
                .DownloadStreamingAsync(downloadOptions, cancellationToken)
                .ConfigureAwait(false);
            var downloadResult = response.Value;
            var details = downloadResult.Details;
            var actualVersion = ResolveEffectiveVersion(details.VersionId, details.ETag, _useBlobVersioning);

            if (!string.IsNullOrWhiteSpace(expectedVersion)
                && !MatchesExpectedVersion(expectedVersion, details.VersionId, details.ETag))
            {
                downloadResult.Dispose();
                throw new YaraXPayloadVersionMismatchException(
                    StoreName,
                    normalizedKey,
                    expectedVersion,
                    actualVersion);
            }

            var wrappedStream = new OwnedDownloadStream(downloadResult);
            var metadata = new YaraXPayloadMetadata(details.ContentLength, actualVersion);
            return (wrappedStream, metadata);
        }
        catch (RequestFailedException ex)
        {
            throw TranslateStorageException(ex, normalizedKey, expectedVersion);
        }
    }

    internal static bool IsTransientStatusCode(int status) => status is 408 or 429 or >= 500;

    internal static bool LooksLikeETag(string value)
    {
        var trimmed = value.Trim();
        return trimmed.StartsWith('"')
               || trimmed.StartsWith("W/\"", StringComparison.OrdinalIgnoreCase)
               || trimmed.StartsWith("0x", StringComparison.OrdinalIgnoreCase);
    }

    internal static string? ResolveEffectiveVersion(
        string? versionId,
        ETag eTag,
        bool preferVersionId)
    {
        if (preferVersionId && !string.IsNullOrWhiteSpace(versionId))
        {
            return versionId;
        }

        var rawTag = eTag.ToString();
        return !string.IsNullOrWhiteSpace(rawTag) ? rawTag : versionId;
    }

    internal static bool MatchesExpectedVersion(
        string expectedVersion,
        string? actualVersionId,
        ETag actualETag)
    {
        var trimmedExpected = expectedVersion.Trim();
        if (!string.IsNullOrWhiteSpace(actualVersionId)
            && string.Equals(actualVersionId, trimmedExpected, StringComparison.Ordinal))
        {
            return true;
        }

        var actualTagText = actualETag.ToString();
        if (string.IsNullOrWhiteSpace(actualTagText))
        {
            return false;
        }

        return string.Equals(actualTagText, trimmedExpected, StringComparison.Ordinal)
               || string.Equals(actualTagText.Trim('"'), trimmedExpected.Trim('"'), StringComparison.Ordinal);
    }

    private static string ValidateStoreName(AzureBlobPayloadStoreOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        if (string.IsNullOrWhiteSpace(options.StoreName))
        {
            throw new ArgumentException("AzureBlobPayloadStoreOptions.StoreName is required.", nameof(options));
        }

        return options.StoreName.Trim();
    }

    private static BlobContainerClient CreateContainerClient(AzureBlobPayloadStoreOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        if (string.IsNullOrWhiteSpace(options.ContainerName))
        {
            throw new ArgumentException("AzureBlobPayloadStoreOptions.ContainerName is required.", nameof(options));
        }

        var containerName = options.ContainerName.Trim();
        if (!string.IsNullOrWhiteSpace(options.ConnectionString))
        {
            return new BlobContainerClient(options.ConnectionString.Trim(), containerName);
        }

        if (string.IsNullOrWhiteSpace(options.ServiceUri)
            || !Uri.TryCreate(options.ServiceUri.Trim(), UriKind.Absolute, out var serviceUri))
        {
            throw new ArgumentException(
                "AzureBlobPayloadStoreOptions requires either a valid ServiceUri or ConnectionString.",
                nameof(options));
        }

        var credential = AzureCredentialFactory.Create(options.Credential, options.ManagedIdentityClientId);
        var serviceClient = new BlobServiceClient(serviceUri, credential);
        return serviceClient.GetBlobContainerClient(containerName);
    }

    private (BlobClient Client, BlobDownloadOptions Options) PrepareDownloadTarget(
        string normalizedKey,
        string? expectedVersion)
    {
        var blobClient = _containerClient.GetBlobClient(normalizedKey);
        var downloadOptions = new BlobDownloadOptions();

        if (string.IsNullOrWhiteSpace(expectedVersion))
        {
            return (blobClient, downloadOptions);
        }

        var trimmed = expectedVersion.Trim();
        if (_useBlobVersioning && !LooksLikeETag(trimmed))
        {
            blobClient = blobClient.WithVersion(trimmed);
        }
        else
        {
            downloadOptions.Conditions = new BlobRequestConditions
            {
                IfMatch = new ETag(trimmed),
            };
        }

        return (blobClient, downloadOptions);
    }

    private Exception TranslateStorageException(
        RequestFailedException ex,
        string objectKey,
        string? expectedVersion)
    {
        if (ex.Status == 404)
        {
            return new YaraXPayloadNotFoundException(StoreName, objectKey);
        }

        if (ex.Status == 412)
        {
            return new YaraXPayloadVersionMismatchException(
                StoreName,
                objectKey,
                expectedVersion,
                actualVersion: null);
        }

        if (IsTransientStatusCode(ex.Status))
        {
            return new YaraXTransientStorageException(
                StoreName,
                objectKey,
                string.Create(
                    CultureInfo.InvariantCulture,
                    $"Azure Blob Storage returned transient HTTP {ex.Status} for '{objectKey}'."),
                ex);
        }

        return ex;
    }

    private sealed class OwnedDownloadStream(BlobDownloadStreamingResult owner) : Stream
    {
        private readonly BlobDownloadStreamingResult _owner = owner;
        private readonly Stream _inner = owner.Content;
        private int _disposed;

        public override bool CanRead => _inner.CanRead;

        public override bool CanSeek => _inner.CanSeek;

        public override bool CanWrite => false;

        public override long Length => _inner.Length;

        public override long Position
        {
            get => _inner.Position;
            set => _inner.Position = value;
        }

        public override void Flush() => _inner.Flush();

        public override int Read(
            byte[] buffer,
            int offset,
            int count) =>
            _inner.Read(buffer, offset, count);

        public override int Read(Span<byte> buffer) => _inner.Read(buffer);

        public override Task<int> ReadAsync(
            byte[] buffer,
            int offset,
            int count,
            CancellationToken cancellationToken) =>
            _inner.ReadAsync(buffer, offset, count, cancellationToken);

        public override ValueTask<int> ReadAsync(
            Memory<byte> buffer,
            CancellationToken cancellationToken = default) =>
            _inner.ReadAsync(buffer, cancellationToken);

        public override long Seek(
            long offset,
            SeekOrigin origin) =>
            _inner.Seek(offset, origin);

        public override void SetLength(long value) => throw new NotSupportedException();

        public override void Write(
            byte[] buffer,
            int offset,
            int count) =>
            throw new NotSupportedException();

        public override async ValueTask DisposeAsync()
        {
            if (Interlocked.Exchange(ref _disposed, 1) == 0)
            {
#pragma warning disable IDISP007 // OwnedDownloadStream explicitly takes ownership of the download result and content stream.
                await _inner.DisposeAsync().ConfigureAwait(false);
                _owner.Dispose();
#pragma warning restore IDISP007
            }

            await base.DisposeAsync().ConfigureAwait(false);
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing && Interlocked.Exchange(ref _disposed, 1) == 0)
            {
#pragma warning disable IDISP007 // OwnedDownloadStream explicitly takes ownership of the download result and content stream.
                _inner.Dispose();
                _owner.Dispose();
#pragma warning restore IDISP007
            }

            base.Dispose(disposing);
        }
    }
}
