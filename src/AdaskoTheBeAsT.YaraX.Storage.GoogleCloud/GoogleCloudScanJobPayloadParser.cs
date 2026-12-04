using System;
using System.Collections.Generic;
using System.Diagnostics.CodeAnalysis;
using System.Globalization;
using System.Linq;
using System.Text.Json;
using AdaskoTheBeAsT.YaraX.Contracts;
using AdaskoTheBeAsT.YaraX.Storage.Abstractions;

namespace AdaskoTheBeAsT.YaraX.Storage.GoogleCloud;

/// <summary>
/// Parses explicit <see cref="YaraXScanJob"/> messages and Google Cloud Storage Pub/Sub
/// <c>OBJECT_FINALIZE</c> notification messages into normalized <see cref="YaraXScanJob"/> contracts.
/// </summary>
public static class GoogleCloudScanJobPayloadParser
{
    public static bool TryParse(
        string payload,
        IReadOnlyDictionary<string, string>? attributes,
        GoogleCloudJobMessageFormat format,
        string? defaultStoreName,
        IReadOnlyDictionary<string, string>? bucketStoreMappings,
        string? defaultReplySinkName,
        [NotNullWhen(true)] out YaraXScanJob? job,
        out string? errorReason)
    {
        if (format == GoogleCloudJobMessageFormat.ScanJob)
        {
            return YaraXScanJobSerializer.TryDeserializeJob(payload, out job, out errorReason);
        }

        if (format == GoogleCloudJobMessageFormat.GcsNotification)
        {
            return TryParseGcsNotification(
                payload,
                attributes,
                defaultStoreName,
                bucketStoreMappings,
                defaultReplySinkName,
                out job,
                out errorReason);
        }

        if (!string.IsNullOrWhiteSpace(payload)
            && YaraXScanJobSerializer.TryDeserializeJob(payload, out job, out _))
        {
            errorReason = null;
            return true;
        }

        return TryParseGcsNotification(
            payload,
            attributes,
            defaultStoreName,
            bucketStoreMappings,
            defaultReplySinkName,
            out job,
            out errorReason);
    }

    public static bool TryParseGcsNotification(
        string payload,
        IReadOnlyDictionary<string, string>? attributes,
        string? defaultStoreName,
        IReadOnlyDictionary<string, string>? bucketStoreMappings,
        string? defaultReplySinkName,
        [NotNullWhen(true)] out YaraXScanJob? job,
        out string? errorReason)
    {
        job = null;

        var eventType = GetAttribute(attributes, "eventType");
        if (eventType is not null
            && !string.Equals(eventType, "OBJECT_FINALIZE", StringComparison.OrdinalIgnoreCase))
        {
            errorReason = $"Unsupported GCS Pub/Sub eventType '{eventType}'. Expected 'OBJECT_FINALIZE'.";
            return false;
        }

        var bucketName = GetAttribute(attributes, "bucketId");
        var objectKey = GetAttribute(attributes, "objectId");
        var objectGeneration = GetAttribute(attributes, "objectGeneration");
        var notificationId = GetAttribute(attributes, "notificationConfig");

        if (!TryEnrichFromJsonPayload(
                payload,
                ref bucketName,
                ref objectKey,
                ref objectGeneration,
                ref notificationId,
                out var objectSize,
                out errorReason))
        {
            return false;
        }

        if (string.IsNullOrWhiteSpace(bucketName)
            || string.IsNullOrWhiteSpace(objectKey))
        {
            errorReason = "GCS notification is missing required bucket or object name.";
            return false;
        }

        var storeName = ResolveStoreName(bucketName, defaultStoreName, bucketStoreMappings);
        if (string.IsNullOrWhiteSpace(storeName))
        {
            errorReason = $"Google Cloud Storage bucket '{bucketName}' is not mapped to an allowlisted StoreName.";
            return false;
        }

        var jobId = !string.IsNullOrWhiteSpace(notificationId)
            ? notificationId
            : Guid.NewGuid().ToString("N");

        job = new YaraXScanJob
        {
            JobId = jobId,
            CorrelationId = notificationId,
            StoreName = storeName,
            ObjectKey = objectKey,
            ExpectedVersion = objectGeneration,
            ExpectedLength = objectSize,
            ReplySinkName = defaultReplySinkName,
        };
        errorReason = null;
        return true;
    }

    private static bool TryEnrichFromJsonPayload(
        string payload,
        ref string? bucketName,
        ref string? objectKey,
        ref string? objectGeneration,
        ref string? notificationId,
        out long? objectSize,
        out string? errorReason)
    {
        objectSize = null;
        errorReason = null;
        if (string.IsNullOrWhiteSpace(payload))
        {
            return true;
        }

        try
        {
            using var doc = JsonDocument.Parse(payload);
            var root = doc.RootElement;
            if (root.ValueKind == JsonValueKind.Object)
            {
                bucketName ??= GetOptionalString(root, "bucket");
                objectKey ??= GetOptionalString(root, "name");
                objectGeneration ??= GetOptionalStringOrNumber(root, "generation");
                objectSize = GetOptionalInt64OrNumericString(root, "size");
                notificationId ??= GetOptionalString(root, "id");
            }

            return true;
        }
        catch (JsonException ex)
        {
            if (string.IsNullOrWhiteSpace(bucketName)
                || string.IsNullOrWhiteSpace(objectKey))
            {
                errorReason = $"Invalid GCS notification JSON payload: {ex.Message}";
                return false;
            }

            return true;
        }
    }

    private static string? GetAttribute(
        IReadOnlyDictionary<string, string>? attributes,
        string key)
    {
        if (attributes is null
            || !attributes.TryGetValue(key, out var value))
        {
            return null;
        }

        return string.IsNullOrWhiteSpace(value) ? null : value.Trim();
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

    private static string? GetOptionalStringOrNumber(
        JsonElement element,
        string propertyName)
    {
        if (!element.TryGetProperty(propertyName, out var prop))
        {
            return null;
        }

        if (prop.ValueKind == JsonValueKind.String)
        {
            var str = prop.GetString();
            return string.IsNullOrWhiteSpace(str) ? null : str.Trim();
        }

        if (prop.ValueKind == JsonValueKind.Number
            && prop.TryGetInt64(out var num))
        {
            return num.ToString(CultureInfo.InvariantCulture);
        }

        return null;
    }

    private static long? GetOptionalInt64OrNumericString(
        JsonElement element,
        string propertyName)
    {
        if (!element.TryGetProperty(propertyName, out var prop))
        {
            return null;
        }

        if (prop.ValueKind == JsonValueKind.Number
            && prop.TryGetInt64(out var parsed))
        {
            return parsed;
        }

        if (prop.ValueKind == JsonValueKind.String
            && long.TryParse(prop.GetString(), NumberStyles.Integer, CultureInfo.InvariantCulture, out var parsedStr))
        {
            return parsedStr;
        }

        return null;
    }
}
