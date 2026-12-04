using System;
using System.Diagnostics.CodeAnalysis;
using System.Globalization;
using System.IO;
using System.Net;
using System.Threading;
using System.Threading.Tasks;
using AdaskoTheBeAsT.YaraX.Storage.Abstractions;
using Amazon.S3;
using Amazon.S3.Model;

namespace AdaskoTheBeAsT.YaraX.Storage.Aws;

public sealed class AwsS3PayloadStore
    : IYaraXPayloadStore,
        IDisposable
{
    private readonly AmazonS3Client? _ownedClient;
    private readonly IAmazonS3 _s3Client;
    private readonly string _bucketName;
    private readonly bool _useObjectVersioning;
    private int _disposed;

    public AwsS3PayloadStore(AwsS3PayloadStoreOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        if (string.IsNullOrWhiteSpace(options.StoreName))
        {
            throw new ArgumentException("AwsS3PayloadStoreOptions.StoreName is required.", nameof(options));
        }

        if (string.IsNullOrWhiteSpace(options.BucketName))
        {
            throw new ArgumentException("AwsS3PayloadStoreOptions.BucketName is required.", nameof(options));
        }

        StoreName = options.StoreName.Trim();
        _bucketName = options.BucketName.Trim();
        _useObjectVersioning = options.UseObjectVersioning;
        _ownedClient = CreateS3Client(options);
        _s3Client = _ownedClient;
    }

    public AwsS3PayloadStore(
        string storeName,
        string bucketName,
        IAmazonS3 s3Client,
        bool useObjectVersioning = true)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(storeName);
        ArgumentException.ThrowIfNullOrWhiteSpace(bucketName);
        ArgumentNullException.ThrowIfNull(s3Client);

        StoreName = storeName.Trim();
        _bucketName = bucketName.Trim();
        _s3Client = s3Client;
        _useObjectVersioning = useObjectVersioning;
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
            var response = await _s3Client
                .GetObjectMetadataAsync(
                    new GetObjectMetadataRequest
                    {
                        BucketName = _bucketName,
                        Key = normalizedKey,
                    },
                    cancellationToken)
                .ConfigureAwait(false);
            var version = ResolveEffectiveVersion(response.VersionId, response.ETag, _useObjectVersioning);
            return new YaraXPayloadMetadata(response.ContentLength, version);
        }
        catch (AmazonS3Exception ex)
        {
            throw TranslateS3Exception(ex, normalizedKey, expectedVersion: null);
        }
    }

    [SuppressMessage(
        "Reliability",
        "CA2000:Dispose objects before losing scope",
        Justification = "Ownership of GetObjectResponse transfers to the returned OwnedS3ResponseStream.")]
    public async Task<(Stream Stream, YaraXPayloadMetadata Metadata)> OpenReadAsync(
        string objectKey,
        string? expectedVersion = null,
        CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        var normalizedKey = YaraXObjectKeyValidator.ValidateAndNormalize(StoreName, objectKey);
        var request = BuildGetObjectRequest(normalizedKey, expectedVersion);

        try
        {
#pragma warning disable IDISP001 // Ownership of GetObjectResponse transfers to OwnedS3ResponseStream (or disposed on mismatch).
            var response = await _s3Client.GetObjectAsync(request, cancellationToken).ConfigureAwait(false);
#pragma warning restore IDISP001
            var actualVersion = ResolveEffectiveVersion(response.VersionId, response.ETag, _useObjectVersioning);

            if (!string.IsNullOrWhiteSpace(expectedVersion)
                && !MatchesExpectedVersion(expectedVersion, response.VersionId, response.ETag))
            {
                response.Dispose();
                throw new YaraXPayloadVersionMismatchException(
                    StoreName,
                    normalizedKey,
                    expectedVersion,
                    actualVersion);
            }

            var stream = new OwnedS3ResponseStream(response);
            var metadata = new YaraXPayloadMetadata(response.ContentLength, actualVersion);
            return (stream, metadata);
        }
        catch (AmazonS3Exception ex)
        {
            throw TranslateS3Exception(ex, normalizedKey, expectedVersion);
        }
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) == 0)
        {
            _ownedClient?.Dispose();
        }
    }

    internal static bool LooksLikeETag(string value)
    {
        var trimmed = value.Trim();
        return trimmed.StartsWith('"') && trimmed.EndsWith('"');
    }

    internal static string? ResolveEffectiveVersion(
        string? versionId,
        string? eTag,
        bool preferVersionId)
    {
        if (preferVersionId
            && !string.IsNullOrWhiteSpace(versionId)
            && !string.Equals(versionId, "null", StringComparison.OrdinalIgnoreCase))
        {
            return versionId;
        }

        return !string.IsNullOrWhiteSpace(eTag) ? eTag : versionId;
    }

    internal static bool MatchesExpectedVersion(
        string expectedVersion,
        string? actualVersionId,
        string? actualETag)
    {
        var trimmedExpected = expectedVersion.Trim();
        if (!string.IsNullOrWhiteSpace(actualVersionId)
            && !string.Equals(actualVersionId, "null", StringComparison.OrdinalIgnoreCase)
            && string.Equals(actualVersionId, trimmedExpected, StringComparison.Ordinal))
        {
            return true;
        }

        if (string.IsNullOrWhiteSpace(actualETag))
        {
            return false;
        }

        return string.Equals(actualETag, trimmedExpected, StringComparison.Ordinal)
               || string.Equals(actualETag.Trim('"'), trimmedExpected.Trim('"'), StringComparison.Ordinal);
    }

    private static AmazonS3Client CreateS3Client(AwsS3PayloadStoreOptions options)
    {
        var config = new AmazonS3Config
        {
            ForcePathStyle = options.ForcePathStyle,
        };
        AwsClientHelper.ApplyEndpointSettings(config, options.Region, options.ServiceUrl);
        return new AmazonS3Client(config);
    }

    private GetObjectRequest BuildGetObjectRequest(
        string normalizedKey,
        string? expectedVersion)
    {
        var request = new GetObjectRequest
        {
            BucketName = _bucketName,
            Key = normalizedKey,
        };

        if (string.IsNullOrWhiteSpace(expectedVersion))
        {
            return request;
        }

        var trimmed = expectedVersion.Trim();
        if (_useObjectVersioning && !LooksLikeETag(trimmed))
        {
            request.VersionId = trimmed;
        }
        else
        {
            request.EtagToMatch = trimmed;
        }

        return request;
    }

    private Exception TranslateS3Exception(
        AmazonS3Exception ex,
        string objectKey,
        string? expectedVersion)
    {
        if (ex.StatusCode == HttpStatusCode.NotFound
            || string.Equals(ex.ErrorCode, "NoSuchKey", StringComparison.OrdinalIgnoreCase)
            || string.Equals(ex.ErrorCode, "NoSuchVersion", StringComparison.OrdinalIgnoreCase)
            || string.Equals(ex.ErrorCode, "NoSuchBucket", StringComparison.OrdinalIgnoreCase))
        {
            return new YaraXPayloadNotFoundException(StoreName, objectKey);
        }

        if (ex.StatusCode == HttpStatusCode.PreconditionFailed
            || string.Equals(ex.ErrorCode, "PreconditionFailed", StringComparison.OrdinalIgnoreCase))
        {
            return new YaraXPayloadVersionMismatchException(
                StoreName,
                objectKey,
                expectedVersion,
                actualVersion: null);
        }

        if (AwsClientHelper.IsTransientError(ex))
        {
            return new YaraXTransientStorageException(
                StoreName,
                objectKey,
                string.Create(
                    CultureInfo.InvariantCulture,
                    $"Amazon S3 returned transient HTTP {(int)ex.StatusCode} for '{objectKey}'."),
                ex);
        }

        return ex;
    }

    private sealed class OwnedS3ResponseStream(GetObjectResponse response) : Stream
    {
        private readonly GetObjectResponse _response = response;
        private readonly Stream _inner = response.ResponseStream;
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
#pragma warning disable IDISP007 // OwnedS3ResponseStream explicitly owns the S3 GetObjectResponse lifetime.
                await _inner.DisposeAsync().ConfigureAwait(false);
                _response.Dispose();
#pragma warning restore IDISP007
            }

            await base.DisposeAsync().ConfigureAwait(false);
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing && Interlocked.Exchange(ref _disposed, 1) == 0)
            {
#pragma warning disable IDISP007 // OwnedS3ResponseStream explicitly owns the S3 GetObjectResponse lifetime.
                _inner.Dispose();
                _response.Dispose();
#pragma warning restore IDISP007
            }

            base.Dispose(disposing);
        }
    }
}
