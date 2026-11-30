using System;
using System.Collections.Generic;
using System.Diagnostics.CodeAnalysis;
using AdaskoTheBeAsT.YaraX.Contracts;

namespace AdaskoTheBeAsT.YaraX.Interop;

public sealed class YaraForgeOptions
{
    public const string DefaultRepositoryOwner = "YARAHQ";

    public const string DefaultRepositoryName = "yara-forge";

    public const long DefaultMaxDownloadBytes = 256L * 1024 * 1024;

    [SuppressMessage(
        "Minor Code Smell",
        "S1075:URIs should not be hardcoded",
        Justification = "Configurable default GitHub Releases API base URL for YARA Forge downloads.")]
    public const string DefaultApiBaseUrl = "https://api.github.com";

    public const string ManifestFileName = "yara-forge-manifest.json";

    public bool AutoUpdate { get; set; }

    public bool AllowOnDemandSync { get; set; }

    public YaraForgePackage Package { get; set; } = YaraForgePackage.Core;

    public string? TargetDirectory { get; set; }

    public bool SyncOnStartup { get; set; } = true;

    public TimeSpan UpdateInterval { get; set; } = TimeSpan.FromHours(6);

    public string? ReleaseTag { get; set; }

    public string? GitHubToken { get; set; }

    public bool KeepSourceRuleFile { get; set; }

    public string ApiBaseUrl { get; set; } = DefaultApiBaseUrl;

    public string RepositoryOwner { get; set; } = DefaultRepositoryOwner;

    public string RepositoryName { get; set; } = DefaultRepositoryName;

    public TimeSpan HttpTimeout { get; set; } = TimeSpan.FromMinutes(2);

    public bool EnforceOutboundUrlValidation { get; set; } = true;

    public long MaxDownloadBytes { get; set; } = DefaultMaxDownloadBytes;

    public IList<string> AllowedHosts { get; } =
    [
        "api.github.com",
        "github.com",
        "objects.githubusercontent.com",
        "release-assets.githubusercontent.com",
    ];

    public bool IsSyncEnabled => AutoUpdate || AllowOnDemandSync;
}
