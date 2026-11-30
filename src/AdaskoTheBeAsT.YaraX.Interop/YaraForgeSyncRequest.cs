using AdaskoTheBeAsT.YaraX.Contracts;

namespace AdaskoTheBeAsT.YaraX.Interop;

public sealed record YaraForgeSyncRequest
{
    public YaraForgePackage? Package { get; init; }

    public string? TargetDirectory { get; init; }

    public string? ReleaseTag { get; init; }

    public bool Force { get; init; }

    public bool? KeepSourceRuleFile { get; init; }

    public bool ReloadProvider { get; init; } = true;
}
