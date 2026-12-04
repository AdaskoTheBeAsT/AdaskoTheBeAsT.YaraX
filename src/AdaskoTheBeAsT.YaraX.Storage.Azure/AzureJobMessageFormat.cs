namespace AdaskoTheBeAsT.YaraX.Storage.Azure;

public enum AzureJobMessageFormat
{
    /// <summary>
    /// Accepts explicit <c>YaraXScanJob</c> JSON payloads and falls back to Event Grid <c>Microsoft.Storage.BlobCreated</c> events.
    /// </summary>
    Auto = 0,

    /// <summary>
    /// Accepts explicit <c>YaraXScanJob</c> JSON payloads only.
    /// </summary>
    ScanJob = 1,

    /// <summary>
    /// Accepts Azure Event Grid <c>Microsoft.Storage.BlobCreated</c> payloads only.
    /// </summary>
    EventGridBlobCreated = 2,
}
