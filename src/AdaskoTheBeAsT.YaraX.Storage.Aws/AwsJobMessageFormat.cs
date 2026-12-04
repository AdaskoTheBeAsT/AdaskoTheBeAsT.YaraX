namespace AdaskoTheBeAsT.YaraX.Storage.Aws;

public enum AwsJobMessageFormat
{
    /// <summary>
    /// Accepts explicit <c>YaraXScanJob</c> JSON payloads (including SNS-wrapped envelopes) and falls back to S3 Event Notifications.
    /// </summary>
    Auto = 0,

    /// <summary>
    /// Accepts explicit <c>YaraXScanJob</c> JSON payloads only.
    /// </summary>
    ScanJob = 1,

    /// <summary>
    /// Accepts Amazon S3 Event Notification / EventBridge S3 Object Created payloads only.
    /// </summary>
    S3EventNotification = 2,
}
