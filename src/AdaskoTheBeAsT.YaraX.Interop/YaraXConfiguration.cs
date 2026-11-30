using System;
using System.Collections.Generic;
using System.IO;
using AdaskoTheBeAsT.YaraX.Contracts;

namespace AdaskoTheBeAsT.YaraX.Interop;

public sealed class YaraXConfiguration
{
    public const long DefaultMaxFileBytes = 64L * 1024 * 1024;

    public const long MaximumSupportedFileBytes = 2L * 1024 * 1024 * 1024;

    public const int DefaultMaxInMemoryScanBytes = 4 * 1024 * 1024;

    public const int DefaultMaxJsonScanBytes = 2 * 1024 * 1024;

    public const long DefaultSpoolBudgetBytes = 512L * 1024 * 1024;

    public const int DefaultMaxConcurrentSpools = 32;

    public string? LibraryPath { get; set; }

    public string? RulesDirectory { get; set; }

    public bool RecursiveRulesDirectory { get; set; } = true;

    public string? CompiledRulesFilePath { get; set; }

    public IList<string> RuleSources { get; } = [];

    public IList<string> IncludeDirectories { get; } = [];

    public IList<string> IgnoredModules { get; } = [];

    public YaraXCompilerFlags CompilerFlags { get; set; } = YaraXCompilerFlags.None;

    public bool AllowEmptyRules { get; set; }

    public int WorkerCount { get; set; } = 1;

    public int QueueCapacity { get; set; } = 64;

    public int DefaultExecutionTimeoutSeconds { get; set; } = 30;

    public int ScanTimeoutSeconds { get; set; } = 30;

    public int MaxOperationsPerSession { get; set; }

    public long MaxFileBytes { get; set; } = DefaultMaxFileBytes;

    public int MaxInMemoryScanBytes { get; set; } = DefaultMaxInMemoryScanBytes;

    public int? MaxJsonScanBytes { get; set; }

    public long SpoolBudgetBytes { get; set; } = DefaultSpoolBudgetBytes;

    public int MaxConcurrentSpools { get; set; } = DefaultMaxConcurrentSpools;

    public bool CleanupAbandonedSpoolFilesOnStartup { get; set; } = true;

    public int EffectiveMaxJsonScanBytes =>
        (int)Math.Min(
            MaxJsonScanBytes ?? DefaultMaxJsonScanBytes,
            Math.Min(MaxInMemoryScanBytes, MaxFileBytes));

    public bool FastScan { get; set; }

    public int MaxMatchesPerPattern { get; set; }

    public bool IncludeTags { get; set; } = true;

    public bool IncludeMetadata { get; set; } = true;

    public bool IncludePatterns { get; set; } = true;

    public string TempDirectory { get; set; } = Path.Combine(Path.GetTempPath(), "AdaskoTheBeAsT.YaraX");

    public YaraXHotReloadOptions HotReload { get; } = new();

    public YaraForgeOptions YaraForge { get; } = new();

    internal bool HasRuleSourceConfigured() =>
        !string.IsNullOrWhiteSpace(CompiledRulesFilePath)
        || !string.IsNullOrWhiteSpace(RulesDirectory)
        || RuleSources.Count > 0
        || (YaraForge.AutoUpdate && !string.IsNullOrWhiteSpace(YaraForge.TargetDirectory));

    internal string? ResolveEffectiveRulesDirectory() =>
        !string.IsNullOrWhiteSpace(YaraForge.TargetDirectory)
            ? YaraForge.TargetDirectory
            : RulesDirectory;
}
