using System;
using System.Collections.Generic;

namespace AdaskoTheBeAsT.YaraX.Contracts;

public sealed record YaraXRulesStatus
{
    public long Version { get; init; }

    public int RuleCount { get; init; }

    public IReadOnlyList<string> Imports { get; init; } = [];

    public DateTimeOffset LoadedAtUtc { get; init; }

    public string SourceDescription { get; init; } = string.Empty;

    public YaraForgeManifest? ForgeManifest { get; init; }
}
