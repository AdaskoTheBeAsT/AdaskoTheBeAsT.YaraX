using System;
using System.Collections.Generic;
using System.Diagnostics.CodeAnalysis;
using System.Linq;
using System.Text.Json;
using AdaskoTheBeAsT.YaraX.Contracts;
using AdaskoTheBeAsT.YaraX.Storage.Abstractions;

namespace AdaskoTheBeAsT.YaraX.Storage.Azure;

/// <summary>
/// Parses Azure Event Grid <c>Microsoft.Storage.BlobCreated</c> messages (Event Grid schema or CloudEvents)
/// and explicit <see cref="YaraXScanJob"/> payloads into <see cref="YaraXScanJob"/> instances.
/// </summary>
public static class AzureScanJobPayloadParser
{
    private const string BlobCreatedEventType = "Microsoft.Storage.BlobCreated";

    public static bool TryParse(
        string payload,
        AzureJobMessageFormat format,
        string? defaultStoreName,
        IReadOnlyDictionary<string, string>? containerStoreMappings,
        string? defaultReplySinkName,
        [NotNullWhen(true)] out YaraXScanJob? job,
        out string? errorReason)
    {
        if (string.IsNullOrWhiteSpace(payload))
        {
            job = null;
            errorReason = "Azure queue/Service Bus message payload is empty.";
            return false;
        }

        if (format == AzureJobMessageFormat.ScanJob)
        {
            return YaraXScanJobSerializer.TryDeserializeJob(payload, out job, out errorReason);
        }

        if (format == AzureJobMessageFormat.EventGridBlobCreated)
        {
            return TryParseEventGridBlobCreated(
                payload,
                defaultStoreName,
                containerStoreMappings,
                defaultReplySinkName,
                out job,
                out errorReason);
        }

        if (YaraXScanJobSerializer.TryDeserializeJob(payload, out job, out _))
        {
            errorReason = null;
            return true;
        }

        return TryParseEventGridBlobCreated(
            payload,
            defaultStoreName,
            containerStoreMappings,
            defaultReplySinkName,
            out job,
            out errorReason);
    }

    public static bool TryParseEventGridBlobCreated(
        string payload,
        string? defaultStoreName,
        IReadOnlyDictionary<string, string>? containerStoreMappings,
        string? defaultReplySinkName,
        [NotNullWhen(true)] out YaraXScanJob? job,
        out string? errorReason)
    {
        job = null;
        try
        {
            using var doc = JsonDocument.Parse(payload);
            var root = doc.RootElement;
            var eventElement = root.ValueKind == JsonValueKind.Array
                ? ExtractFirstArrayElement(root)
                : root;

            if (eventElement is null
                || eventElement.Value.ValueKind != JsonValueKind.Object)
            {
                errorReason = "Event Grid payload must be a JSON object or non-empty JSON array.";
                return false;
            }

            return TryExtractBlobCreatedJob(
                eventElement.Value,
                defaultStoreName,
                containerStoreMappings,
                defaultReplySinkName,
                out job,
                out errorReason);
        }
        catch (JsonException ex)
        {
            errorReason = $"Invalid Event Grid JSON payload: {ex.Message}";
            return false;
        }
    }

    private static JsonElement? ExtractFirstArrayElement(JsonElement arrayElement)
    {
        using var enumerator = arrayElement.EnumerateArray();
        return enumerator.MoveNext() ? enumerator.Current : null;
    }

    private static bool TryExtractBlobCreatedJob(
        JsonElement eventElement,
        string? defaultStoreName,
        IReadOnlyDictionary<string, string>? containerStoreMappings,
        string? defaultReplySinkName,
        [NotNullWhen(true)] out YaraXScanJob? job,
        out string? errorReason)
    {
        job = null;
        var eventType = GetOptionalString(eventElement, "eventType") ?? GetOptionalString(eventElement, "type");
        if (!string.Equals(eventType, BlobCreatedEventType, StringComparison.OrdinalIgnoreCase))
        {
            errorReason =
                $"Unsupported Azure event type '{eventType ?? "(missing)"}'. Expected '{BlobCreatedEventType}'.";
            return false;
        }

        if (!eventElement.TryGetProperty("data", out var dataElement)
            || dataElement.ValueKind != JsonValueKind.Object)
        {
            errorReason = "Event Grid BlobCreated event is missing required 'data' object.";
            return false;
        }

        var blobUrl = GetOptionalString(dataElement, "url");
        if (!TryExtractContainerAndBlobKey(blobUrl, out var containerName, out var objectKey))
        {
            errorReason = "Event Grid BlobCreated event is missing a valid blob URL containing container and key.";
            return false;
        }

        var storeName = ResolveStoreName(containerName, defaultStoreName, containerStoreMappings);
        if (string.IsNullOrWhiteSpace(storeName))
        {
            errorReason = $"Azure Blob container '{containerName}' is not mapped to an allowlisted StoreName.";
            return false;
        }

        var eventId = GetOptionalString(eventElement, "id");
        var jobId = !string.IsNullOrWhiteSpace(eventId) ? eventId : Guid.NewGuid().ToString("N");
        var version = GetOptionalString(dataElement, "versionId") ?? GetOptionalString(dataElement, "eTag");
        var contentLength = GetOptionalInt64(dataElement, "contentLength");

        job = new YaraXScanJob
        {
            JobId = jobId,
            CorrelationId = eventId,
            StoreName = storeName,
            ObjectKey = objectKey,
            ExpectedVersion = version,
            ExpectedLength = contentLength,
            ReplySinkName = defaultReplySinkName,
        };
        errorReason = null;
        return true;
    }

    private static bool TryExtractContainerAndBlobKey(
        string? blobUrl,
        out string containerName,
        out string objectKey)
    {
        containerName = string.Empty;
        objectKey = string.Empty;

        if (string.IsNullOrWhiteSpace(blobUrl)
            || !Uri.TryCreate(blobUrl.Trim(), UriKind.Absolute, out var uri))
        {
            return false;
        }

        var trimmedPath = uri.AbsolutePath.TrimStart('/');
        var firstSlash = trimmedPath.IndexOf('/', StringComparison.Ordinal);
        if (firstSlash <= 0
            || firstSlash >= trimmedPath.Length - 1)
        {
            return false;
        }

        containerName = Uri.UnescapeDataString(trimmedPath[..firstSlash]);
        objectKey = Uri.UnescapeDataString(trimmedPath[(firstSlash + 1)..]);
        return !string.IsNullOrWhiteSpace(containerName) && !string.IsNullOrWhiteSpace(objectKey);
    }

    private static string? ResolveStoreName(
        string containerName,
        string? defaultStoreName,
        IReadOnlyDictionary<string, string>? containerStoreMappings)
    {
        if (containerStoreMappings is not null)
        {
            var matched = containerStoreMappings
                .Where(pair =>
                    string.Equals(pair.Key, containerName, StringComparison.OrdinalIgnoreCase)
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

    private static long? GetOptionalInt64(
        JsonElement element,
        string propertyName) =>
        element.TryGetProperty(propertyName, out var prop)
        && prop.ValueKind == JsonValueKind.Number
        && prop.TryGetInt64(out var parsed)
            ? parsed
            : null;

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
}
