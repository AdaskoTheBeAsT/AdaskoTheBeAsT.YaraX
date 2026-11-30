using System.Collections.Generic;

namespace AdaskoTheBeAsT.YaraX.Contracts;

public sealed record YaraXScanResult
{
    public bool IsMatch => Matches.Count > 0;

    public long ScannedBytes { get; init; }

    public double DurationMilliseconds { get; init; }

    public IReadOnlyList<YaraXRuleMatch> Matches { get; init; } = [];
}
