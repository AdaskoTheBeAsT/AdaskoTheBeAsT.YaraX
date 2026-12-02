namespace AdaskoTheBeAsT.YaraX.Contracts;

public sealed record YaraXReferenceScanResult
{
    public string StoreName { get; init; } = string.Empty;

    public string ObjectKey { get; init; } = string.Empty;

    public string? ScannedVersion { get; init; }

    public long RulesVersion { get; init; }

    public YaraXScanResult ScanResult { get; init; } = new();

    public bool IsMatch => ScanResult.IsMatch;
}
