using System;
using System.Collections.Generic;
using System.Diagnostics.CodeAnalysis;
using System.Linq;
using System.Text.Json;
using AdaskoTheBeAsT.YaraX.Contracts;
using AdaskoTheBeAsT.YaraX.Storage.Abstractions;

namespace AdaskoTheBeAsT.YaraX.Storage.Aws;

/// <summary>
/// Parses explicit <see cref="YaraXScanJob"/> messages (including SNS notification wrappers),
/// Amazon S3 Event Notifications (<c>Records[].s3</c>), and EventBridge S3 <c>Object Created</c> events.
/// </summary>
public static class AwsScanJobPayloadParser
{
    public static bool TryParse(
        string payload,
        AwsJobMessageFormat format,
        string? defaultStoreName,
        IReadOnlyDictionary<string, string>? bucketStoreMappings,
        string? defaultReplySinkName,
        [NotNullWhen(true)] out YaraXScanJob? job,
        out string? errorReason)
    {
        if (string.IsNullOrWhiteSpace(payload))
        {
            job = null;
            errorReason = "AWS SQS message payload is empty.";
            return false;
        }

        var effectivePayload = UnwrapSnsNotificationEnvelope(payload);

        if (format == AwsJobMessageFormat.ScanJob)
        {
            return YaraXScanJobSerializer.TryDeserializeJob(effectivePayload, out job, out errorReason);
        }

        if (format == AwsJobMessageFormat.S3EventNotification)
        {
            return TryParseS3EventNotification(
                effectivePayload,
                defaultStoreName,
                bucketStoreMappings,
                defaultReplySinkName,
                out job,
                out errorReason);
        }

        if (YaraXScanJobSerializer.TryDeserializeJob(effectivePayload, out job, out _))
        {
            errorReason = null;
            return true;
        }

        return TryParseS3EventNotification(
            effectivePayload,
            defaultStoreName,
            bucketStoreMappings,
            defaultReplySinkName,
            out job,
            out errorReason);
    }

    public static bool TryParseS3EventNotification(
        string payload,
        string? defaultStoreName,
        IReadOnlyDictionary<string, string>? bucketStoreMappings,
        string? defaultReplySinkName,
        [NotNullWhen(true)] out YaraXScanJob? job,
        out string? errorReason)
    {
        job = null;
        try
        {
            using var doc = JsonDocument.Parse(payload);
            var root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object)
            {
                errorReason = "S3 event payload must be a JSON object.";
                return false;
            }

            if (root.TryGetProperty("Records", out var records)
                && records.ValueKind == JsonValueKind.Array)
            {
                return TryParseS3RecordsEvent(
                    records,
                    defaultStoreName,
                    bucketStoreMappings,
                    defaultReplySinkName,
                    out job,
                    out errorReason);
            }

            if (root.TryGetProperty("detail", out var detail)
                && detail.ValueKind == JsonValueKind.Object)
            {
                return TryParseEventBridgeS3Event(
                    root,
                    detail,
                    defaultStoreName,
                    bucketStoreMappings,
                    defaultReplySinkName,
                    out job,
                    out errorReason);
            }

            errorReason = "AWS event payload did not match S3 Event Notification or EventBridge S3 format.";
            return false;
        }
        catch (JsonException ex)
        {
            errorReason = $"Invalid S3 event JSON payload: {ex.Message}";
            return false;
        }
    }

    internal static string DecodeS3ObjectKey(string rawKey) => Uri.UnescapeDataString(rawKey.Replace('+', ' '));

    private static string UnwrapSnsNotificationEnvelope(string payload)
    {
        try
        {
            using var doc = JsonDocument.Parse(payload);
            var root = doc.RootElement;
            if (root.ValueKind == JsonValueKind.Object
                && string.Equals(GetOptionalString(root, "Type"), "Notification", StringComparison.OrdinalIgnoreCase))
            {
                var inner = GetOptionalString(root, "Message");
                if (!string.IsNullOrWhiteSpace(inner))
                {
                    return inner;
                }
            }
        }
        catch (JsonException)
        {
            return payload;
        }

        return payload;
    }

    private static bool TryExtractS3Record(
        JsonElement records,
        out JsonElement bucket,
        out JsonElement obj,
        out string? errorReason)
    {
        bucket = default;
        obj = default;
        using var enumerator = records.EnumerateArray();
        if (!enumerator.MoveNext()
            || enumerator.Current.ValueKind != JsonValueKind.Object)
        {
            errorReason = "S3 event 'Records' array is empty.";
            return false;
        }

        var record = enumerator.Current;
        var eventName = GetOptionalString(record, "eventName");
        if (eventName is not null
            && !eventName.StartsWith("ObjectCreated:", StringComparison.OrdinalIgnoreCase))
        {
            errorReason = $"Unsupported S3 eventName '{eventName}'. Expected 'ObjectCreated:*'.";
            return false;
        }

        if (!record.TryGetProperty("s3", out var s3)
            || s3.ValueKind != JsonValueKind.Object
            || !s3.TryGetProperty(nameof(bucket), out bucket)
            || bucket.ValueKind != JsonValueKind.Object
            || !s3.TryGetProperty("object", out obj)
            || obj.ValueKind != JsonValueKind.Object)
        {
            errorReason = "S3 event record is missing required 's3.bucket' or 's3.object' fields.";
            return false;
        }

        errorReason = null;
        return true;
    }

    private static bool TryParseS3RecordsEvent(
        JsonElement records,
        string? defaultStoreName,
        IReadOnlyDictionary<string, string>? bucketStoreMappings,
        string? defaultReplySinkName,
        [NotNullWhen(true)] out YaraXScanJob? job,
        out string? errorReason)
    {
        job = null;
        if (!TryExtractS3Record(records, out var bucket, out var obj, out errorReason))
        {
            return false;
        }

        var bucketName = GetOptionalString(bucket, "name");
        var rawKey = GetOptionalString(obj, "key");
        if (string.IsNullOrWhiteSpace(bucketName)
            || string.IsNullOrWhiteSpace(rawKey))
        {
            errorReason = "S3 event record is missing bucket name or object key.";
            return false;
        }

        var storeName = ResolveStoreName(bucketName, defaultStoreName, bucketStoreMappings);
        if (string.IsNullOrWhiteSpace(storeName))
        {
            errorReason = $"Amazon S3 bucket '{bucketName}' is not mapped to an allowlisted StoreName.";
            return false;
        }

        var sequencer = GetOptionalString(obj, "sequencer");
        job = new YaraXScanJob
        {
            JobId = !string.IsNullOrWhiteSpace(sequencer) ? sequencer : Guid.NewGuid().ToString("N"),
            CorrelationId = sequencer,
            StoreName = storeName,
            ObjectKey = DecodeS3ObjectKey(rawKey),
            ExpectedVersion = GetOptionalString(obj, "versionId") ?? GetOptionalString(obj, "eTag"),
            ExpectedLength = GetOptionalInt64(obj, "size"),
            ReplySinkName = defaultReplySinkName,
        };
        errorReason = null;
        return true;
    }

    private static bool TryParseEventBridgeS3Event(
        JsonElement root,
        JsonElement detail,
        string? defaultStoreName,
        IReadOnlyDictionary<string, string>? bucketStoreMappings,
        string? defaultReplySinkName,
        [NotNullWhen(true)] out YaraXScanJob? job,
        out string? errorReason)
    {
        job = null;
        var detailType = GetOptionalString(root, "detail-type");
        if (!string.Equals(detailType, "Object Created", StringComparison.OrdinalIgnoreCase))
        {
            errorReason =
                $"Unsupported EventBridge detail-type '{detailType ?? "(missing)"}'. Expected 'Object Created'.";
            return false;
        }

        if (!detail.TryGetProperty("bucket", out var bucket)
            || bucket.ValueKind != JsonValueKind.Object
            || !detail.TryGetProperty("object", out var obj)
            || obj.ValueKind != JsonValueKind.Object)
        {
            errorReason = "EventBridge S3 event is missing 'detail.bucket' or 'detail.object'.";
            return false;
        }

        var bucketName = GetOptionalString(bucket, "name");
        var rawKey = GetOptionalString(obj, "key");
        if (string.IsNullOrWhiteSpace(bucketName)
            || string.IsNullOrWhiteSpace(rawKey))
        {
            errorReason = "EventBridge S3 event is missing bucket name or object key.";
            return false;
        }

        var storeName = ResolveStoreName(bucketName, defaultStoreName, bucketStoreMappings);
        if (string.IsNullOrWhiteSpace(storeName))
        {
            errorReason = $"Amazon S3 bucket '{bucketName}' is not mapped to an allowlisted StoreName.";
            return false;
        }

        var eventId = GetOptionalString(root, "id");
        var jobId = !string.IsNullOrWhiteSpace(eventId) ? eventId : Guid.NewGuid().ToString("N");
        var version = GetOptionalString(obj, "version-id") ?? GetOptionalString(obj, "etag");
        var size = GetOptionalInt64(obj, "size");

        job = new YaraXScanJob
        {
            JobId = jobId,
            CorrelationId = eventId,
            StoreName = storeName,
            ObjectKey = rawKey,
            ExpectedVersion = version,
            ExpectedLength = size,
            ReplySinkName = defaultReplySinkName,
        };
        errorReason = null;
        return true;
    }

    private static string? ResolveStoreName(
        string bucketName,
        string? defaultStoreName,
        IReadOnlyDictionary<string, string>? bucketStoreMappings)
    {
        if (bucketStoreMappings is not null)
        {
            var matched = bucketStoreMappings
                .Where(pair =>
                    string.Equals(pair.Key, bucketName, StringComparison.OrdinalIgnoreCase)
                    && !string.IsNullOrWhiteSpace(pair.Value))
                .Select(static pair => pair.Value.Trim())
                .FirstOrDefault();
            if (matched is not null)
            {
                return matched;
            }
        }

        return !string.IsNullOrWhiteSpace(defaultStoreName) ? defaultStoreName.Trim() : null;
    }

    private static string? GetOptionalString(
        JsonElement element,
        string propertyName)
    {
        if (!element.TryGetProperty(propertyName, out var prop)
            || prop.ValueKind != JsonValueKind.String)
        {
            return null;
        }

        var value = prop.GetString();
        return string.IsNullOrWhiteSpace(value) ? null : value.Trim();
    }

    private static long? GetOptionalInt64(
        JsonElement element,
        string propertyName) =>
        element.TryGetProperty(propertyName, out var prop)
        && prop.ValueKind == JsonValueKind.Number
        && prop.TryGetInt64(out var parsed)
            ? parsed
            : null;
}
