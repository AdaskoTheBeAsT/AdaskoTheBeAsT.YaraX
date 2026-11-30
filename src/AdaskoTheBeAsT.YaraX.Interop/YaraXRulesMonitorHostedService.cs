using System;
using System.Diagnostics.CodeAnalysis;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using AdaskoTheBeAsT.YaraX.Contracts;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;

namespace AdaskoTheBeAsT.YaraX.Interop;

/// <summary>
/// Polls the configured compiled rule file or mounted rules directory and hot-reloads
/// <see cref="IYaraXRulesProvider"/> when files change and stabilize.
/// </summary>
internal sealed class YaraXRulesMonitorHostedService(
    IYaraXRulesProvider rulesProvider,
    IOptions<YaraXConfiguration> options,
    ILogger<YaraXRulesMonitorHostedService>? logger = null)
    : BackgroundService
{
    private const long SmallFileHashThresholdBytes = 64 * 1024;

    private readonly ILogger<YaraXRulesMonitorHostedService> _logger =
        logger ?? NullLogger<YaraXRulesMonitorHostedService>.Instance;

    private string _lastLoadedFingerprint = string.Empty;
    private string? _lastFailedFingerprint;

    public override Task StartAsync(CancellationToken cancellationToken)
    {
        var config = options.Value;
        if (config.HotReload.Enabled
            && HasWatchableFileSource(config))
        {
            Volatile.Write(ref _lastLoadedFingerprint, TryComputeFingerprint(config) ?? string.Empty);
            rulesProvider.RulesReloaded += OnRulesReloaded;
        }

        return base.StartAsync(cancellationToken);
    }

    public override void Dispose()
    {
        rulesProvider.RulesReloaded -= OnRulesReloaded;
        base.Dispose();
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        var config = options.Value;
        if (!config.HotReload.Enabled
            || !HasWatchableFileSource(config))
        {
            return;
        }

        using var timer = new PeriodicTimer(config.HotReload.PollInterval);
        try
        {
            while (await timer.WaitForNextTickAsync(stoppingToken).ConfigureAwait(false))
            {
                await CheckAndReloadAsync(config, stoppingToken).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException ex) when (stoppingToken.IsCancellationRequested)
        {
            _ = ex;
        }
        finally
        {
            rulesProvider.RulesReloaded -= OnRulesReloaded;
        }
    }

    private static bool HasWatchableFileSource(YaraXConfiguration config) =>
        !string.IsNullOrWhiteSpace(config.CompiledRulesFilePath)
        || !string.IsNullOrWhiteSpace(config.ResolveEffectiveRulesDirectory());

    [SuppressMessage(
        "Security",
        "SCS0018:Potential Path Traversal vulnerability",
        Justification = "Trusted application configuration controls YARA rule file and directory paths.")]
    private static string? TryComputeFingerprint(YaraXConfiguration config)
    {
        var sb = new StringBuilder();
        if (!string.IsNullOrWhiteSpace(config.CompiledRulesFilePath))
        {
            var compiledPath = YaraXRulesProvider.ResolveConfiguredPath(
                config.CompiledRulesFilePath,
                isDirectory: false);
            if (!TryAppendFileStamp(sb, compiledPath))
            {
                return null;
            }

            var parentDir = Path.GetDirectoryName(compiledPath);
            if (!string.IsNullOrWhiteSpace(parentDir)
                && !TryAppendFileStamp(sb, Path.Combine(parentDir, YaraForgeOptions.ManifestFileName)))
            {
                return null;
            }

            return sb.ToString();
        }

        var effectiveDirectory = config.ResolveEffectiveRulesDirectory();
        if (string.IsNullOrWhiteSpace(effectiveDirectory))
        {
            return string.Empty;
        }

        var resolvedDir = YaraXRulesProvider.ResolveConfiguredPath(effectiveDirectory, isDirectory: true);
        if (!Directory.Exists(resolvedDir))
        {
            return "MISSING";
        }

        if (!TryAppendFileStamp(sb, Path.Combine(resolvedDir, YaraForgeOptions.ManifestFileName)))
        {
            return null;
        }

        var searchOption = config.RecursiveRulesDirectory
            ? SearchOption.AllDirectories
            : SearchOption.TopDirectoryOnly;
        var ruleFiles = Directory.EnumerateFiles(resolvedDir, "*", searchOption)
            .Where(IsWatchedRuleFile)
            .OrderBy(static path => path, StringComparer.OrdinalIgnoreCase);

        return ruleFiles.All(file => TryAppendFileStamp(sb, file)) ? sb.ToString() : null;
    }

    private static bool IsWatchedRuleFile(string filePath)
    {
        var fileName = Path.GetFileName(filePath);
        if (string.IsNullOrEmpty(fileName)
            || fileName[0] == '.'
            || fileName.EndsWith(".tmp", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        var extension = Path.GetExtension(fileName);
        return string.Equals(extension, ".yrxc", StringComparison.OrdinalIgnoreCase)
               || string.Equals(extension, ".yar", StringComparison.OrdinalIgnoreCase)
               || string.Equals(extension, ".yara", StringComparison.OrdinalIgnoreCase);
    }

    [SuppressMessage(
        "Security",
        "SCS0018:Potential Path Traversal vulnerability",
        Justification = "Inspects file metadata and small-file content hashes for trusted configured YARA rule files.")]
    [SuppressMessage(
        "Security",
        "SEC0112:Path Tampering Unvalidated File Path",
        Justification = "Reads only trusted YARA rule files enumerated from the configured rules directory.")]
    private static bool TryAppendFileStamp(
        StringBuilder sb,
        string path)
    {
        var info = new FileInfo(path);
        if (!info.Exists)
        {
            return true;
        }

        sb.Append(path)
            .Append('|')
            .Append(info.Length.ToString(CultureInfo.InvariantCulture))
            .Append('|')
            .Append(info.LastWriteTimeUtc.Ticks.ToString(CultureInfo.InvariantCulture))
            .Append('|')
            .Append(info.CreationTimeUtc.Ticks.ToString(CultureInfo.InvariantCulture));

        if (info.Length <= SmallFileHashThresholdBytes)
        {
            try
            {
                using var stream = new FileStream(
                    path,
                    FileMode.Open,
                    FileAccess.Read,
                    FileShare.ReadWrite | FileShare.Delete);
                var hash = SHA256.HashData(stream);
                sb.Append('|').Append(Convert.ToHexStringLower(hash));
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                _ = ex;
                return false;
            }
        }

        sb.Append('\n');
        return true;
    }

    private void OnRulesReloaded(
        object? sender,
        YaraXRulesReloadedEventArgs args)
    {
        var fingerprint = TryComputeFingerprint(options.Value);
        if (fingerprint is not null)
        {
            Volatile.Write(ref _lastLoadedFingerprint, fingerprint);
        }

        Volatile.Write(ref _lastFailedFingerprint, null);
    }

    private async Task CheckAndReloadAsync(
        YaraXConfiguration config,
        CancellationToken cancellationToken)
    {
        var current = TryComputeFingerprint(config);
        if (current is null
            || string.Equals(current, Volatile.Read(ref _lastLoadedFingerprint), StringComparison.Ordinal)
            || string.Equals(current, Volatile.Read(ref _lastFailedFingerprint), StringComparison.Ordinal))
        {
            return;
        }

        if (config.HotReload.DebounceDelay > TimeSpan.Zero)
        {
            await Task.Delay(config.HotReload.DebounceDelay, cancellationToken).ConfigureAwait(false);
            var stabilized = TryComputeFingerprint(config);
            if (!string.Equals(current, stabilized, StringComparison.Ordinal))
            {
                return;
            }
        }

        try
        {
            var status = rulesProvider.Reload();
            Volatile.Write(ref _lastLoadedFingerprint, current);
            Volatile.Write(ref _lastFailedFingerprint, null);
            YaraXLogMessages.LogRulesHotReloaded(_logger, status.Version, status.RuleCount, status.SourceDescription);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            YaraXLogMessages.LogHotReloadTransientError(_logger, ex);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            Volatile.Write(ref _lastFailedFingerprint, current);
            YaraXLogMessages.LogHotReloadFailed(_logger, ex);
        }
    }
}
