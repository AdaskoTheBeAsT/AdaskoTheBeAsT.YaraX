using System;
using System.Collections.Generic;

namespace AdaskoTheBeAsT.YaraX.Contracts;

public sealed record YaraXRulesInfo
{
    public long Version { get; init; }

    public DateTimeOffset LoadedAtUtc { get; init; }

    public int RuleCount { get; init; }

    public IReadOnlyList<string> Imports { get; init; } = [];

    public IReadOnlyList<YaraXRuleInfo> Rules { get; init; } = [];
}
