using System;

namespace AdaskoTheBeAsT.YaraX.Contracts;

public sealed record YaraForgeManifest
{
    public YaraForgePackage Package { get; init; }

    public string ReleaseTag { get; init; } = string.Empty;

    public string AssetName { get; init; } = string.Empty;

    public string AssetSha256 { get; init; } = string.Empty;

    public string CompiledFileName { get; init; } = string.Empty;

    public string CompiledFileSha256 { get; init; } = string.Empty;

    public int RuleCount { get; init; }

    public DateTimeOffset SyncedAtUtc { get; init; }

    public string? SourceFileName { get; init; }
}
