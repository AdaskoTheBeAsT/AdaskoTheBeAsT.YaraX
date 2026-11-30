using System;
using AdaskoTheBeAsT.YaraX.Contracts;
using Microsoft.Extensions.Logging;

namespace AdaskoTheBeAsT.YaraX.Interop;

internal static partial class YaraXLogMessages
{
    [LoggerMessage(
        EventId = 1001,
        Level = LogLevel.Information,
        Message = "YARA Forge rules ({Package}, tag {ReleaseTag}) are already up to date in '{TargetDirectory}'.")]
    public static partial void LogForgeAlreadyUpToDate(
        ILogger logger,
        YaraForgePackage package,
        string releaseTag,
        string targetDirectory);

    [LoggerMessage(
        EventId = 1002,
        Level = LogLevel.Information,
        Message =
            "Synced YARA Forge rules ({Package}, tag {ReleaseTag}): compiled {RuleCount} rules to '{CompiledFilePath}'.")]
    public static partial void LogForgeSynced(
        ILogger logger,
        YaraForgePackage package,
        string releaseTag,
        int ruleCount,
        string compiledFilePath);

    [LoggerMessage(
        EventId = 1003,
        Level = LogLevel.Warning,
        Message = "Initial YARA Forge sync on startup failed; continuing with existing local rules if available.")]
    public static partial void LogStartupSyncFailed(
        ILogger logger,
        Exception exception);

    [LoggerMessage(
        EventId = 1004,
        Level = LogLevel.Warning,
        Message = "Scheduled YARA Forge update check failed; keeping currently active ruleset.")]
    public static partial void LogScheduledSyncFailed(
        ILogger logger,
        Exception exception);

    [LoggerMessage(
        EventId = 1005,
        Level = LogLevel.Information,
        Message = "Hot-reloaded YARA rules to version {Version} ({RuleCount} rules) from {SourceDescription}.")]
    public static partial void LogRulesHotReloaded(
        ILogger logger,
        long version,
        int ruleCount,
        string sourceDescription);

    [LoggerMessage(
        EventId = 1006,
        Level = LogLevel.Warning,
        Message = "Transient I/O error while hot-reloading YARA rules; will retry on next poll.")]
    public static partial void LogHotReloadTransientError(
        ILogger logger,
        Exception exception);

    [LoggerMessage(
        EventId = 1007,
        Level = LogLevel.Error,
        Message = "Failed to hot-reload YARA rules; keeping previous active ruleset until files change.")]
    public static partial void LogHotReloadFailed(
        ILogger logger,
        Exception exception);

    [LoggerMessage(
        EventId = 1008,
        Level = LogLevel.Information,
        Message = "Cleaned up {RemovedCount} abandoned YARA-X spool file(s) from '{TempDirectory}' on startup.")]
    public static partial void LogAbandonedSpoolFilesCleaned(
        ILogger logger,
        int removedCount,
        string tempDirectory);
}
