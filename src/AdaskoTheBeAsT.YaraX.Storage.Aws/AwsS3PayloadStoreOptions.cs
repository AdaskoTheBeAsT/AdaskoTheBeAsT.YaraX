namespace AdaskoTheBeAsT.YaraX.Storage.Aws;

public sealed class AwsS3PayloadStoreOptions
{
    public string StoreName { get; set; } = string.Empty;

    public string BucketName { get; set; } = string.Empty;

    public string? Region { get; set; }

    /// <summary>
    /// Optional custom S3-compatible endpoint (e.g., LocalStack or MinIO for local testing).
    /// </summary>
    public string? ServiceUrl { get; set; }

    public bool ForcePathStyle { get; set; }

    /// <summary>
    /// When <c>true</c> (default), prefers S3 <c>VersionId</c> for TOCTOU pinning and falls back to <c>ETag</c> (<c>If-Match</c>).
    /// </summary>
    public bool UseObjectVersioning { get; set; } = true;
}
