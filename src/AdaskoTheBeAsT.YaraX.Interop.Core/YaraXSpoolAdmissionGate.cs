using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Diagnostics.CodeAnalysis;
using System.IO;
using System.Threading;
using Microsoft.Extensions.Options;

namespace AdaskoTheBeAsT.YaraX.Interop;

internal sealed class YaraXSpoolAdmissionGate : IYaraXSpoolCapacityMonitor
{
    private const string SpoolPrefix = "scan-";
    private const string SpoolExtension = ".tmp";

    private readonly IOptions<YaraXConfiguration> _configuration;
    private readonly Lock _gate = new();
    private readonly HashSet<string> _activeFiles;

    private long _reservedBytes;
    private int _activeSpools;

    public YaraXSpoolAdmissionGate(IOptions<YaraXConfiguration> configuration)
    {
        ArgumentNullException.ThrowIfNull(configuration);
        _configuration = configuration;
        var comparer = OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal;
#pragma warning disable IDE0028 // Keep classic HashSet constructor for net10.0 compatibility in multi-targeted assembly.
        _activeFiles = new HashSet<string>(comparer);
#pragma warning restore IDE0028
    }

    public long SpoolBudgetBytes => _configuration.Value.SpoolBudgetBytes;

    public int MaxConcurrentSpools => _configuration.Value.MaxConcurrentSpools;

    public long ReservedBytes
    {
        get
        {
            lock (_gate)
            {
                return _reservedBytes;
            }
        }
    }

    public long AvailableSpoolBytes
    {
        get
        {
            var budget = _configuration.Value.SpoolBudgetBytes;
            lock (_gate)
            {
                return Math.Max(0L, budget - _reservedBytes);
            }
        }
    }

    public int ActiveSpools
    {
        get
        {
            lock (_gate)
            {
                return _activeSpools;
            }
        }
    }

    public bool HasCapacity(long requiredBytes = 1)
    {
        var config = _configuration.Value;
        var clampedRequest = Math.Max(0L, requiredBytes);

        lock (_gate)
        {
            var available = config.SpoolBudgetBytes - _reservedBytes;
            return _activeSpools < config.MaxConcurrentSpools && clampedRequest <= available;
        }
    }

    public SpoolLease Acquire(long requestedBytes)
    {
        var config = _configuration.Value;
        var budget = config.SpoolBudgetBytes;
        var maxConcurrent = config.MaxConcurrentSpools;
        var clampedRequest = Math.Max(0L, requestedBytes);

        lock (_gate)
        {
            var available = budget - _reservedBytes;
            if (_activeSpools >= maxConcurrent
                || clampedRequest > available)
            {
                throw new YaraXStagingBusyException(clampedRequest, available, _activeSpools, maxConcurrent);
            }

            _activeSpools++;
            _reservedBytes += clampedRequest;
        }

        return new SpoolLease(this, clampedRequest);
    }

    public void RegisterActiveFile(string fullPath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(fullPath);
        lock (_gate)
        {
            _activeFiles.Add(Path.GetFullPath(fullPath));
        }
    }

    public void UnregisterActiveFile(string? fullPath)
    {
        if (string.IsNullOrWhiteSpace(fullPath))
        {
            return;
        }

        lock (_gate)
        {
            _activeFiles.Remove(Path.GetFullPath(fullPath));
        }
    }

#pragma warning disable S3776 // Spool cleanup performs guarded per-file validation and deletion in a single pass.
    [SuppressMessage(
        "Security",
        "SCS0018:Potential Path Traversal vulnerability",
        Justification =
            "Cleans only private scan-*.tmp spool files inside configured TempDirectory, skipping reparse points and active files.")]
    [SuppressMessage(
        "Security",
        "SEC0116:Unvalidated file paths are passed to a file delete API",
        Justification =
            "Cleans only private scan-*.tmp spool files inside configured TempDirectory, skipping reparse points and active files.")]
    public int CleanupAbandonedSpoolFiles(
        string? tempDirectory = null,
        TimeSpan? minimumAge = null)
    {
        var resolvedDir = ResolveTempDirectory(tempDirectory ?? _configuration.Value.TempDirectory);
        if (!Directory.Exists(resolvedDir))
        {
            return 0;
        }

        var dirInfo = new DirectoryInfo(resolvedDir);
        if (dirInfo.Attributes.HasFlag(FileAttributes.ReparsePoint))
        {
            return 0;
        }

        var threshold = minimumAge ?? TimeSpan.Zero;
        var now = DateTime.UtcNow;
        var removed = 0;

        foreach (var file in dirInfo.EnumerateFiles($"{SpoolPrefix}*{SpoolExtension}", SearchOption.TopDirectoryOnly))
        {
            if (!IsValidSpoolFileName(file.Name))
            {
                continue;
            }

            lock (_gate)
            {
                if (_activeFiles.Contains(file.FullName))
                {
                    continue;
                }
            }

            try
            {
                file.Refresh();
                if (!file.Exists
                    || file.Attributes.HasFlag(FileAttributes.ReparsePoint))
                {
                    continue;
                }

                if (threshold > TimeSpan.Zero
                    && now - file.LastWriteTimeUtc < threshold)
                {
                    continue;
                }

                file.Delete();
                removed++;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                Trace.TraceWarning($"Skipping abandoned spool file '{file.Name}': {ex.Message}");
            }
        }

        return removed;
    }
#pragma warning restore S3776

    internal static string ResolveTempDirectory(string? tempDirectory) =>
        Path.GetFullPath(
            string.IsNullOrWhiteSpace(tempDirectory)
                ? Path.Combine(Path.GetTempPath(), "AdaskoTheBeAsT.YaraX")
                : tempDirectory);

    internal static bool IsValidSpoolFileName(string fileName)
    {
        if (!fileName.StartsWith(SpoolPrefix, StringComparison.Ordinal)
            || !fileName.EndsWith(SpoolExtension, StringComparison.Ordinal))
        {
            return false;
        }

        var guidSpan = fileName.AsSpan(
            SpoolPrefix.Length,
            fileName.Length - SpoolPrefix.Length - SpoolExtension.Length);
        return guidSpan.Length == 32 && Guid.TryParseExact(guidSpan, "N", out _);
    }

    private void Release(long reservedBytes)
    {
        lock (_gate)
        {
            _activeSpools = Math.Max(0, _activeSpools - 1);
            _reservedBytes = Math.Max(0L, _reservedBytes - reservedBytes);
        }
    }

    internal sealed class SpoolLease : IDisposable
    {
        private readonly YaraXSpoolAdmissionGate _owner;
        private readonly long _reservedBytes;
        private int _released;

        public SpoolLease(
            YaraXSpoolAdmissionGate owner,
            long reservedBytes)
        {
            _owner = owner;
            _reservedBytes = reservedBytes;
        }

        public void Dispose()
        {
            if (Interlocked.Exchange(ref _released, 1) == 0)
            {
                _owner.Release(_reservedBytes);
            }
        }
    }
}
