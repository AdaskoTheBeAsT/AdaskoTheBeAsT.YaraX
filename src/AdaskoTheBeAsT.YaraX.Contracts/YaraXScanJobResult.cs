using System;

namespace AdaskoTheBeAsT.YaraX.Contracts;

public sealed record YaraXScanJobResult
{
    public required string JobId { get; init; }

    public string? CorrelationId { get; init; }

    public required string StoreName { get; init; }

    public required string ObjectKey { get; init; }

    public string? ScannedVersion { get; init; }

    public long ScannedBytes { get; init; }

    public required YaraXScanVerdict Verdict { get; init; }

    public long RulesVersion { get; init; }

    public YaraXScanResult? ScanResult { get; init; }

    public string? FailureCode { get; init; }

    public DateTimeOffset CompletedAtUtc { get; init; }
}
