using System;
using System.Diagnostics.CodeAnalysis;
using System.Text.Json;
using AdaskoTheBeAsT.YaraX.Contracts;

namespace AdaskoTheBeAsT.YaraX.Storage.Abstractions;

/// <summary>
/// AOT-safe JSON serialization helpers for <see cref="YaraXScanJob"/> and <see cref="YaraXScanJobResult"/>.
/// </summary>
public static class YaraXScanJobSerializer
{
    public static bool TryDeserializeJob(
        string payloadJson,
        [NotNullWhen(true)] out YaraXScanJob? job,
        out string? errorReason)
    {
        if (string.IsNullOrWhiteSpace(payloadJson))
        {
            job = null;
            errorReason = "Scan job payload is empty.";
            return false;
        }

        try
        {
            var parsed = JsonSerializer.Deserialize(
                payloadJson,
                YaraXJsonSerializerContext.Default.YaraXScanJob);
            if (parsed is null)
            {
                job = null;
                errorReason = "Scan job JSON deserialized to null.";
                return false;
            }

            job = parsed;
            errorReason = null;
            return true;
        }
        catch (JsonException ex)
        {
            job = null;
            errorReason = $"Invalid scan job JSON: {ex.Message}";
            return false;
        }
    }

    public static string SerializeJob(YaraXScanJob job)
    {
        ArgumentNullException.ThrowIfNull(job);
        return JsonSerializer.Serialize(
            job,
            YaraXJsonSerializerContext.Default.YaraXScanJob);
    }

    public static string SerializeResult(YaraXScanJobResult result)
    {
        ArgumentNullException.ThrowIfNull(result);
        return JsonSerializer.Serialize(
            result,
            YaraXJsonSerializerContext.Default.YaraXScanJobResult);
    }

    public static byte[] SerializeResultToUtf8Bytes(YaraXScanJobResult result)
    {
        ArgumentNullException.ThrowIfNull(result);
        return JsonSerializer.SerializeToUtf8Bytes(
            result,
            YaraXJsonSerializerContext.Default.YaraXScanJobResult);
    }
}
