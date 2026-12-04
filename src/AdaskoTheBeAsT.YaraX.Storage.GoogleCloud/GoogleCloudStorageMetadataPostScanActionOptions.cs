namespace AdaskoTheBeAsT.YaraX.Storage.GoogleCloud;

public sealed class GoogleCloudStorageMetadataPostScanActionOptions
{
    public bool Enabled { get; set; }

    public string StoreName { get; set; } = string.Empty;

    public string BucketName { get; set; } = string.Empty;

    public string? BaseUri { get; set; }

    public bool UseUnauthenticatedEmulator { get; set; }

    public string VerdictMetadataKey { get; set; } = "yarax-verdict";

    public string RulesVersionMetadataKey { get; set; } = "yarax-rules-version";

    public string ScannedAtMetadataKey { get; set; } = "yarax-scanned-at";
}
