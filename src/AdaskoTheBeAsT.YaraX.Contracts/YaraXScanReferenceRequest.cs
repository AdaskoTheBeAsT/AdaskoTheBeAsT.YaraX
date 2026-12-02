namespace AdaskoTheBeAsT.YaraX.Contracts;

public sealed record YaraXScanReferenceRequest
{
    public string StoreName { get; init; } = string.Empty;

    public string ObjectKey { get; init; } = string.Empty;

    public string? ExpectedVersion { get; init; }

    public long? ExpectedLength { get; init; }

    public YaraXScanOptions? Options { get; init; }
}
