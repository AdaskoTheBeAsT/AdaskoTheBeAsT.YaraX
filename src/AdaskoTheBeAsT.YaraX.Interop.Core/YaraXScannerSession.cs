using System;
using System.Diagnostics.CodeAnalysis;
using System.IO;
using System.Threading;
using AdaskoTheBeAsT.Interop.Threading;
using AdaskoTheBeAsT.YaraX.Contracts;

namespace AdaskoTheBeAsT.YaraX.Interop;

/// <summary>
/// Thread-affine worker session that owns a reusable native <see cref="YaraXScanner"/> instance
/// over a shared <see cref="YaraXRules"/> ruleset and refreshes it lazily when rules reload.
/// </summary>
public sealed class YaraXScannerSession : IDisposable
{
    private readonly ThreadAffinity _affinity = ThreadAffinity.Capture();
    private readonly IYaraXRulesProvider? _rulesProvider;
    private readonly YaraXConfiguration _configuration;
    private readonly YaraXScanOptions _defaultOptions;
    private readonly long _maxFileBytes;
    private YaraXScanner _scanner;
    private long _loadedVersion;
    private bool _disposed;

    public YaraXScannerSession(
        YaraXRules rules,
        YaraXConfiguration configuration)
    {
        ArgumentNullException.ThrowIfNull(rules);
        ArgumentNullException.ThrowIfNull(configuration);

        _configuration = configuration;
        _maxFileBytes = configuration.MaxFileBytes;
        _defaultOptions = CreateDefaultOptions(configuration);
        _scanner = CreateConfiguredScanner(rules, configuration);
    }

    public YaraXScannerSession(
        IYaraXRulesProvider rulesProvider,
        YaraXConfiguration configuration)
    {
        ArgumentNullException.ThrowIfNull(rulesProvider);
        ArgumentNullException.ThrowIfNull(configuration);

        _rulesProvider = rulesProvider;
        _configuration = configuration;
        _maxFileBytes = configuration.MaxFileBytes;
        _defaultOptions = CreateDefaultOptions(configuration);

        using var lease = rulesProvider.AcquireRules();
        _scanner = CreateConfiguredScanner(lease.Rules, configuration);
        _loadedVersion = lease.Version;
    }

    public long LoadedRulesVersion => _loadedVersion;

    public YaraXScanResult ScanBytes(
        ReadOnlySpan<byte> data,
        YaraXScanOptions? options = null,
        CancellationToken cancellationToken = default)
    {
        EnsureValidSessionState();
        cancellationToken.ThrowIfCancellationRequested();
        if (data.Length > _maxFileBytes)
        {
            throw new YaraXPayloadTooLargeException(_maxFileBytes, data.Length);
        }

        RefreshScannerIfNeeded();
        var effectiveOptions = options ?? _defaultOptions;
        return _scanner.Scan(data, effectiveOptions);
    }

    public YaraXScanResult ScanFile(
        string filePath,
        YaraXScanOptions? options = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(filePath);
        EnsureValidSessionState();
        cancellationToken.ThrowIfCancellationRequested();

        RefreshScannerIfNeeded();
        var effectiveOptions = options ?? _defaultOptions;
        return _scanner.ScanFile(filePath, effectiveOptions);
    }

    public void Dispose()
    {
        _affinity.ThrowIfWrongThread(nameof(YaraXScannerSession));
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        _scanner.Dispose();
    }

    [SuppressMessage(
        "Security",
        "SCS0018:Potential Path Traversal vulnerability",
        Justification = "Caller supplies target file path to scan explicitly.")]
    internal YaraXScanResult ScanValidatedFile(
        string fullPath,
        YaraXScanOptions? options,
        CancellationToken cancellationToken)
    {
        EnsureValidSessionState();
        cancellationToken.ThrowIfCancellationRequested();

        var info = new FileInfo(fullPath);
        if (!info.Exists)
        {
            throw new FileNotFoundException($"File to scan '{fullPath}' was not found.", fullPath);
        }

        var currentLength = info.Length;
        if (currentLength > _maxFileBytes)
        {
            throw new YaraXPayloadTooLargeException(_maxFileBytes, currentLength);
        }

        RefreshScannerIfNeeded();
        return _scanner.ScanFileCore(fullPath, currentLength, options ?? _defaultOptions);
    }

    internal YaraXScanResult ScanSpoolFile(
        string fullPath,
        long fileLength,
        YaraXScanOptions? options,
        CancellationToken cancellationToken)
    {
        EnsureValidSessionState();
        cancellationToken.ThrowIfCancellationRequested();
        RefreshScannerIfNeeded();
        return _scanner.ScanFileCore(fullPath, fileLength, options ?? _defaultOptions);
    }

    private static YaraXScanOptions CreateDefaultOptions(YaraXConfiguration configuration) =>
        new()
        {
            IncludeTags = configuration.IncludeTags,
            IncludeMetadata = configuration.IncludeMetadata,
            IncludePatterns = configuration.IncludePatterns,
        };

    private static YaraXScanner CreateConfiguredScanner(
        YaraXRules rules,
        YaraXConfiguration configuration)
    {
        var scanner = rules.CreateScanner();
        try
        {
            if (configuration.ScanTimeoutSeconds > 0)
            {
                scanner.SetTimeout(TimeSpan.FromSeconds(configuration.ScanTimeoutSeconds));
            }

            if (configuration.FastScan)
            {
                scanner.SetFastScan(enabled: true);
            }

            if (configuration.MaxMatchesPerPattern > 0)
            {
                scanner.SetMaxMatchesPerPattern(configuration.MaxMatchesPerPattern);
            }

            return scanner;
        }
        catch
        {
            scanner.Dispose();
            throw;
        }
    }

    private void RefreshScannerIfNeeded()
    {
        if (_rulesProvider is null
            || _rulesProvider.CurrentVersion == _loadedVersion)
        {
            return;
        }

        using var lease = _rulesProvider.AcquireRules();
        if (lease.Version == _loadedVersion)
        {
            return;
        }

        var nextScanner = CreateConfiguredScanner(lease.Rules, _configuration);
        var previousScanner = _scanner;
        _scanner = nextScanner;
        _loadedVersion = lease.Version;
        previousScanner.Dispose();
    }

    private void EnsureValidSessionState()
    {
        _affinity.ThrowIfWrongThread(nameof(YaraXScannerSession));
        ObjectDisposedException.ThrowIf(_disposed, this);
    }
}
