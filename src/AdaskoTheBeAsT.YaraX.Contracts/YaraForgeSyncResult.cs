using System;

namespace AdaskoTheBeAsT.YaraX.Contracts;

public sealed record YaraForgeSyncResult
{
    public bool Updated { get; init; }

    public bool Reloaded { get; init; }

    public YaraForgePackage Package { get; init; }

    public string ReleaseTag { get; init; } = string.Empty;

    public string CompiledFilePath { get; init; } = string.Empty;

    public int RuleCount { get; init; }

    public string AssetSha256 { get; init; } = string.Empty;

    public string CompiledFileSha256 { get; init; } = string.Empty;

    public DateTimeOffset SyncedAtUtc { get; init; }

    public string Message { get; init; } = string.Empty;
}
