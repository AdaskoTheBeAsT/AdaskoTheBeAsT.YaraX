namespace AdaskoTheBeAsT.YaraX.Storage.GoogleCloud;

public sealed class GoogleCloudStoragePayloadStoreOptions
{
    public string StoreName { get; set; } = string.Empty;

    public string BucketName { get; set; } = string.Empty;

    /// <summary>
    /// Optional custom GCS base URI (e.g., fake-gcs-server for local emulator testing).
    /// </summary>
    public string? BaseUri { get; set; }

    /// <summary>
    /// Enables unauthenticated access for local emulator endpoints only. Leave <c>false</c> in production.
    /// </summary>
    public bool UseUnauthenticatedEmulator { get; set; }
}
