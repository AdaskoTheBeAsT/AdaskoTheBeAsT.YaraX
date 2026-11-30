namespace AdaskoTheBeAsT.YaraX.Contracts;

public sealed record YaraXScanOptions
{
    public bool IncludeTags { get; init; } = true;

    public bool IncludeMetadata { get; init; } = true;

    public bool IncludePatterns { get; init; } = true;

    public bool? FastScan { get; init; }

    public int? TimeoutSeconds { get; init; }

    public int? MaxMatchesPerPattern { get; init; }
}
