namespace AdaskoTheBeAsT.YaraX.Storage.Aws;

public sealed class AwsS3TagPostScanActionOptions
{
    public bool Enabled { get; set; }

    public string StoreName { get; set; } = string.Empty;

    public string BucketName { get; set; } = string.Empty;

    public string? Region { get; set; }

    public string? ServiceUrl { get; set; }

    public bool ForcePathStyle { get; set; }

    public string VerdictTagKey { get; set; } = "yarax-verdict";

    public string RulesVersionTagKey { get; set; } = "yarax-rules-version";

    public string ScannedAtTagKey { get; set; } = "yarax-scanned-at";
}
