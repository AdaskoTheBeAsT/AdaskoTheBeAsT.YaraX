using System.Collections.Generic;

namespace AdaskoTheBeAsT.YaraX.Contracts;

public sealed record YaraXRuleMatch
{
    public string Identifier { get; init; } = string.Empty;

    public string Namespace { get; init; } = string.Empty;

    public IReadOnlyList<string> Tags { get; init; } = [];

    public IReadOnlyList<YaraXMetadataEntry> Metadata { get; init; } = [];

    public IReadOnlyList<YaraXPatternMatchGroup> Patterns { get; init; } = [];
}
