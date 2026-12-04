using System.Text.Json.Serialization;

namespace AdaskoTheBeAsT.YaraX.Contracts;

[JsonUnmappedMemberHandling(JsonUnmappedMemberHandling.Disallow)]
public sealed record YaraXScanJob
{
    public required string JobId { get; init; }

    public string? CorrelationId { get; init; }

    public required string StoreName { get; init; }

    public required string ObjectKey { get; init; }

    public string? ExpectedVersion { get; init; }

    public long? ExpectedLength { get; init; }

    public YaraXScanOptions? Options { get; init; }

    public string? ReplySinkName { get; init; }
}
