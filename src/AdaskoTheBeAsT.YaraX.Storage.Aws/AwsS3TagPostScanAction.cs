using System;
using System.Collections.Generic;
using System.Globalization;
using System.Threading;
using System.Threading.Tasks;
using AdaskoTheBeAsT.YaraX.Contracts;
using AdaskoTheBeAsT.YaraX.Storage.Abstractions;
using Amazon.S3;
using Amazon.S3.Model;

namespace AdaskoTheBeAsT.YaraX.Storage.Aws;

public sealed class AwsS3TagPostScanAction
    : IYaraXPostScanAction,
        IDisposable
{
    private readonly AmazonS3Client? _ownedClient;
    private readonly IAmazonS3 _s3Client;
    private readonly string _storeName;
    private readonly string _bucketName;
    private readonly string _verdictTagKey;
    private readonly string _rulesVersionTagKey;
    private readonly string _scannedAtTagKey;
    private int _disposed;

    public AwsS3TagPostScanAction(AwsS3TagPostScanActionOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        if (string.IsNullOrWhiteSpace(options.StoreName))
        {
            throw new ArgumentException("AwsS3TagPostScanActionOptions.StoreName is required.", nameof(options));
        }

        if (string.IsNullOrWhiteSpace(options.BucketName))
        {
            throw new ArgumentException("AwsS3TagPostScanActionOptions.BucketName is required.", nameof(options));
        }

        _storeName = options.StoreName.Trim();
        _bucketName = options.BucketName.Trim();
        _verdictTagKey = string.IsNullOrWhiteSpace(options.VerdictTagKey)
            ? "yarax-verdict"
            : options.VerdictTagKey.Trim();
        _rulesVersionTagKey = string.IsNullOrWhiteSpace(options.RulesVersionTagKey)
            ? "yarax-rules-version"
            : options.RulesVersionTagKey.Trim();
        _scannedAtTagKey = string.IsNullOrWhiteSpace(options.ScannedAtTagKey)
            ? "yarax-scanned-at"
            : options.ScannedAtTagKey.Trim();
        _ownedClient = CreateS3Client(options);
        _s3Client = _ownedClient;
    }

    public AwsS3TagPostScanAction(
        string storeName,
        string bucketName,
        IAmazonS3 s3Client,
        string verdictTagKey = "yarax-verdict",
        string rulesVersionTagKey = "yarax-rules-version",
        string scannedAtTagKey = "yarax-scanned-at")
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(storeName);
        ArgumentException.ThrowIfNullOrWhiteSpace(bucketName);
        ArgumentNullException.ThrowIfNull(s3Client);

        _storeName = storeName.Trim();
        _bucketName = bucketName.Trim();
        _s3Client = s3Client;
        _verdictTagKey = verdictTagKey;
        _rulesVersionTagKey = rulesVersionTagKey;
        _scannedAtTagKey = scannedAtTagKey;
    }

    public string ActionName => $"aws-s3-tags:{_storeName}";

    public bool CanHandle(string storeName) => string.Equals(storeName, _storeName, StringComparison.OrdinalIgnoreCase);

    public async Task ExecuteAsync(
        YaraXScanJob job,
        YaraXScanJobResult result,
        CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        ArgumentNullException.ThrowIfNull(job);
        ArgumentNullException.ThrowIfNull(result);

        if (!string.Equals(job.StoreName, _storeName, StringComparison.OrdinalIgnoreCase))
        {
            return;
        }

        var normalizedKey = YaraXObjectKeyValidator.ValidateAndNormalize(_storeName, job.ObjectKey);
        var tags = new List<Tag>
        {
            new()
            {
                Key = _verdictTagKey,
                Value = result.Verdict.ToString(),
            },
            new()
            {
                Key = _scannedAtTagKey,
                Value = result.CompletedAtUtc.ToString("O", CultureInfo.InvariantCulture),
            },
        };

        if (result.RulesVersion > 0)
        {
            tags.Add(
                new Tag
                {
                    Key = _rulesVersionTagKey,
                    Value = result.RulesVersion.ToString(CultureInfo.InvariantCulture),
                });
        }

        var request = new PutObjectTaggingRequest
        {
            BucketName = _bucketName,
            Key = normalizedKey,
            Tagging = new Tagging
            {
                TagSet = tags,
            },
        };

        if (!string.IsNullOrWhiteSpace(result.ScannedVersion)
            && !AwsS3PayloadStore.LooksLikeETag(result.ScannedVersion))
        {
            request.VersionId = result.ScannedVersion;
        }

        await _s3Client.PutObjectTaggingAsync(request, cancellationToken).ConfigureAwait(false);
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) == 0)
        {
            _ownedClient?.Dispose();
        }
    }

    private static AmazonS3Client CreateS3Client(AwsS3TagPostScanActionOptions options)
    {
        var config = new AmazonS3Config
        {
            ForcePathStyle = options.ForcePathStyle,
        };
        AwsClientHelper.ApplyEndpointSettings(config, options.Region, options.ServiceUrl);
        return new AmazonS3Client(config);
    }
}
