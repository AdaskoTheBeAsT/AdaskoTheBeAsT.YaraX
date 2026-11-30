using System.Collections.Generic;

namespace AdaskoTheBeAsT.YaraX.Contracts;

public sealed record YaraXPatternMatchGroup
{
    public string Identifier { get; init; } = string.Empty;

    public IReadOnlyList<YaraXPatternMatch> Matches { get; init; } = [];
}
