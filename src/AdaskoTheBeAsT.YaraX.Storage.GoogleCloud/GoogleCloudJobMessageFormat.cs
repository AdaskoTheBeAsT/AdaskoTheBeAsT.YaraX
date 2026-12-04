namespace AdaskoTheBeAsT.YaraX.Storage.GoogleCloud;

public enum GoogleCloudJobMessageFormat
{
    /// <summary>
    /// Accepts explicit <c>YaraXScanJob</c> JSON payloads and falls back to GCS Pub/Sub <c>OBJECT_FINALIZE</c> notifications.
    /// </summary>
    Auto = 0,

    /// <summary>
    /// Accepts explicit <c>YaraXScanJob</c> JSON payloads only.
    /// </summary>
    ScanJob = 1,

    /// <summary>
    /// Accepts Google Cloud Storage Pub/Sub <c>OBJECT_FINALIZE</c> notifications only.
    /// </summary>
    GcsNotification = 2,
}
