using System;
using System.Diagnostics.CodeAnalysis;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text.Json;
using System.Threading;
using AdaskoTheBeAsT.YaraX.Contracts;
using Microsoft.Extensions.Options;

namespace AdaskoTheBeAsT.YaraX.Interop;

public sealed class YaraXRulesProvider : IYaraXRulesProvider
{
    private readonly YaraXConfiguration _configuration;
    private readonly Lock _gate = new();
    private readonly Lock _reloadGate = new();
    private YaraXRulesSnapshot? _current;
    private long _version;
    private long _currentVersion;
    private int _disposed;

    public YaraXRulesProvider(IOptions<YaraXConfiguration> options)
    {
        ArgumentNullException.ThrowIfNull(options);
        _configuration = options.Value
                         ?? throw new ArgumentException("YaraXConfiguration options value was null.", nameof(options));
    }

    public event EventHandler<YaraXRulesReloadedEventArgs>? RulesReloaded;

    public long CurrentVersion => Volatile.Read(ref _currentVersion);

    public YaraXRules Rules
    {
        get
        {
            using var lease = AcquireRules();
            return lease.Rules;
        }
    }

    public YaraXRulesInfo GetRulesInfo()
    {
        using var lease = AcquireRules();
        return lease.GetRulesInfo();
    }

    public YaraXRulesStatus GetRulesStatus()
    {
        using var lease = AcquireRules();
        return lease.Status;
    }

    public YaraXRulesLease AcquireRules()
    {
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
            if (_current is not null
                && _current.TryAddRef())
            {
                return new YaraXRulesLease(_current);
            }
        }

        return LoadInitialAndAcquire();
    }

    public YaraXRulesStatus Reload()
    {
        using var activity = YaraXTelemetry.ActivitySource.StartActivity("yarax.rules.reload");
        try
        {
            lock (_reloadGate)
            {
                ThrowIfDisposed();
                var loaded = LoadRules(_configuration);
                var status = InstallRules(loaded.Rules, loaded.SourceDescription, loaded.Manifest);
                YaraXTelemetry.RecordRulesReload(activity, succeeded: true, status.Version, status.RuleCount);
                return status;
            }
        }
        catch
        {
            YaraXTelemetry.RecordRulesReload(activity, succeeded: false);
            throw;
        }
    }

    public YaraXRulesStatus SwapRules(
        YaraXRules rules,
        string sourceDescription,
        YaraForgeManifest? forgeManifest = null)
    {
        ArgumentNullException.ThrowIfNull(rules);
        ArgumentException.ThrowIfNullOrWhiteSpace(sourceDescription);

        lock (_reloadGate)
        {
            if (Volatile.Read(ref _disposed) != 0)
            {
#pragma warning disable IDISP007 // SwapRules assumes ownership of rules on handoff and disposes it if provider is already disposed.
                rules.Dispose();
#pragma warning restore IDISP007
                throw new ObjectDisposedException(nameof(YaraXRulesProvider));
            }

            return InstallRules(rules, sourceDescription, forgeManifest);
        }
    }

    public void Dispose()
    {
        YaraXRulesSnapshot? previous;
        lock (_gate)
        {
            if (Interlocked.Exchange(ref _disposed, 1) != 0)
            {
                return;
            }

            previous = _current;
            _current = null;
            Volatile.Write(ref _currentVersion, 0);
        }

        previous?.Release();
    }

    [SuppressMessage(
        "Security",
        "SCS0018:Potential Path Traversal vulnerability",
        Justification = "Trusted application configuration controls YARA rule file and directory paths.")]
    internal static string ResolveConfiguredPath(
        string configuredPath,
        bool isDirectory)
    {
        if (Path.IsPathRooted(configuredPath))
        {
            return Path.GetFullPath(configuredPath);
        }

        var baseRelative = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, configuredPath));
        if (isDirectory ? Directory.Exists(baseRelative) : File.Exists(baseRelative))
        {
            return baseRelative;
        }

        return Path.GetFullPath(configuredPath);
    }

    [SuppressMessage(
        "Security",
        "SCS0018:Potential Path Traversal vulnerability",
        Justification = "Trusted application configuration controls YARA rule file and directory paths.")]
    [SuppressMessage(
        "Security",
        "SEC0116:Unvalidated file paths are passed to a file open API",
        Justification = "Manifest file path is constrained to ManifestFileName inside the configured rules directory.")]
    internal static YaraForgeManifest? TryReadManifestFromDirectory(string directoryPath)
    {
        if (string.IsNullOrWhiteSpace(directoryPath)
            || !Directory.Exists(directoryPath))
        {
            return null;
        }

        var manifestPath = Path.Combine(directoryPath, YaraForgeOptions.ManifestFileName);
        if (!File.Exists(manifestPath))
        {
            return null;
        }

        try
        {
            using var stream = File.OpenRead(manifestPath);
            return JsonSerializer.Deserialize(stream, YaraXJsonSerializerContext.Default.YaraForgeManifest);
        }
        catch (Exception ex) when (ex is IOException or JsonException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    [SuppressMessage(
        "Security",
        "SCS0018:Potential Path Traversal vulnerability",
        Justification = "Trusted application configuration controls YARA rule file and directory paths.")]
    internal static string? TryResolveManifestCompiledPath(
        string directoryPath,
        YaraForgeManifest manifest)
    {
        if (string.IsNullOrWhiteSpace(manifest.CompiledFileName))
        {
            return null;
        }

        var safeFileName = Path.GetFileName(manifest.CompiledFileName);
        if (!string.Equals(safeFileName, manifest.CompiledFileName, StringComparison.Ordinal))
        {
            return null;
        }

        var compiledPath = Path.Combine(directoryPath, safeFileName);
        return File.Exists(compiledPath) ? compiledPath : null;
    }

    internal bool HasCachedYaraForgeRulesForConfiguredPackage()
    {
        var effectiveDirectory = _configuration.ResolveEffectiveRulesDirectory();
        if (string.IsNullOrWhiteSpace(effectiveDirectory))
        {
            return false;
        }

        var resolvedDir = ResolveConfiguredPath(effectiveDirectory, isDirectory: true);
        var manifest = TryReadManifestFromDirectory(resolvedDir);
        if (manifest is null
            || manifest.Package != _configuration.YaraForge.Package)
        {
            return false;
        }

        return TryResolveManifestCompiledPath(resolvedDir, manifest) is not null;
    }

    [SuppressMessage(
        "Security",
        "SCS0018:Potential Path Traversal vulnerability",
        Justification = "Trusted application configuration controls YARA rule file and directory paths.")]
    [SuppressMessage(
        "Reliability",
        "CA2000:Dispose objects before losing scope",
        Justification = "Ownership of the returned YaraXRules transfers to YaraXRulesSnapshot.")]
    private static LoadedRules LoadRules(YaraXConfiguration configuration)
    {
        if (!string.IsNullOrWhiteSpace(configuration.CompiledRulesFilePath))
        {
            var compiledPath = ResolveConfiguredPath(configuration.CompiledRulesFilePath, isDirectory: false);
            if (!File.Exists(compiledPath))
            {
                throw new FileNotFoundException(
                    $"Compiled YARA rules file '{compiledPath}' was not found.",
                    compiledPath);
            }

            var directory = Path.GetDirectoryName(compiledPath);
            var manifest = directory is not null ? TryReadManifestFromDirectory(directory) : null;
            var isMatchingManifest = manifest is not null
                                     && string.Equals(
                                         manifest.CompiledFileName,
                                         Path.GetFileName(compiledPath),
                                         StringComparison.OrdinalIgnoreCase);
            var matchedManifest = isMatchingManifest ? manifest : null;
#pragma warning disable IDISP001 // Ownership of deserialized YaraXRules transfers to LoadedRules / YaraXRulesSnapshot.
            var deserialized = YaraXRules.DeserializeFromFile(compiledPath, configuration.LibraryPath);
#pragma warning restore IDISP001
            return new LoadedRules(deserialized, $"Compiled: {compiledPath}", matchedManifest);
        }

        var manifestLoaded = TryLoadFromManifestInDirectory(configuration);
        if (manifestLoaded is not null)
        {
            return manifestLoaded;
        }

        return CompileFromSources(configuration);
    }

    [SuppressMessage(
        "Security",
        "SCS0018:Potential Path Traversal vulnerability",
        Justification = "Trusted application configuration controls YARA rule file and directory paths.")]
    [SuppressMessage(
        "Reliability",
        "CA2000:Dispose objects before losing scope",
        Justification = "Ownership of the returned YaraXRules transfers to YaraXRulesSnapshot.")]
    private static LoadedRules? TryLoadFromManifestInDirectory(YaraXConfiguration configuration)
    {
        var effectiveDirectory = configuration.ResolveEffectiveRulesDirectory();
        if (string.IsNullOrWhiteSpace(effectiveDirectory))
        {
            return null;
        }

        var resolvedDir = ResolveConfiguredPath(effectiveDirectory, isDirectory: true);
        var manifest = TryReadManifestFromDirectory(resolvedDir);
        if (manifest is null)
        {
            return null;
        }

        var compiledPath = TryResolveManifestCompiledPath(resolvedDir, manifest);
        if (compiledPath is null)
        {
            return null;
        }

#pragma warning disable IDISP001 // Ownership of deserialized YaraXRules transfers to LoadedRules / YaraXRulesSnapshot.
        var rules = YaraXRules.DeserializeFromFile(compiledPath, configuration.LibraryPath);
#pragma warning restore IDISP001
        return new LoadedRules(
            rules,
            $"YARA Forge ({manifest.Package}, {manifest.ReleaseTag}): {compiledPath}",
            manifest);
    }

    [SuppressMessage(
        "Security",
        "SCS0018:Potential Path Traversal vulnerability",
        Justification = "Trusted application configuration controls YARA rule file and directory paths.")]
    [SuppressMessage(
        "Reliability",
        "CA2000:Dispose objects before losing scope",
        Justification =
            "Ownership of compiled YaraXRules transfers to YaraXRulesSnapshot on success and is disposed on failure.")]
    private static LoadedRules CompileFromSources(YaraXConfiguration configuration)
    {
        using var compiler = new YaraXCompiler(configuration.CompilerFlags, configuration.LibraryPath);
        foreach (var ignoredModule in configuration.IgnoredModules.Where(m => !string.IsNullOrWhiteSpace(m)))
        {
            compiler.IgnoreModule(ignoredModule);
        }

        foreach (var includeDir in configuration.IncludeDirectories.Where(d => !string.IsNullOrWhiteSpace(d)))
        {
            compiler.AddIncludeDirectory(ResolveConfiguredPath(includeDir, isDirectory: true));
        }

        string? resolvedRulesDir = null;
        if (!string.IsNullOrWhiteSpace(configuration.RulesDirectory))
        {
            resolvedRulesDir = ResolveConfiguredPath(configuration.RulesDirectory, isDirectory: true);
            compiler.AddSourceDirectory(resolvedRulesDir, configuration.RecursiveRulesDirectory);
        }

        for (var i = 0; i < configuration.RuleSources.Count; i++)
        {
            var source = configuration.RuleSources[i];
            if (!string.IsNullOrWhiteSpace(source))
            {
                compiler.AddSource(
                    source,
                    string.Create(CultureInfo.InvariantCulture, $"inline-rule-{i}"));
            }
        }

#pragma warning disable IDISP001 // Ownership transfers to YaraXRulesSnapshot; disposed explicitly on empty-rules error.
        var compiled = compiler.Build();
#pragma warning restore IDISP001
        if (compiled.Count == 0
            && !configuration.AllowEmptyRules)
        {
            compiled.Dispose();
            throw new InvalidOperationException(
                "No YARA rules were loaded. Configure CompiledRulesFilePath, RulesDirectory, RuleSources, or set AllowEmptyRules to true.");
        }

        var description = resolvedRulesDir is not null
            ? $"Directory: {resolvedRulesDir}"
            : "Inline rule sources";
        return new LoadedRules(compiled, description, Manifest: null);
    }

    private YaraXRulesLease LoadInitialAndAcquire()
    {
        lock (_reloadGate)
        {
            lock (_gate)
            {
                ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
                if (_current is not null
                    && _current.TryAddRef())
                {
                    return new YaraXRulesLease(_current);
                }
            }

            var loaded = LoadRules(_configuration);
            return InstallRulesAndAcquire(loaded.Rules, loaded.SourceDescription, loaded.Manifest);
        }
    }

    private YaraXRulesStatus InstallRules(
        YaraXRules rules,
        string sourceDescription,
        YaraForgeManifest? manifest)
    {
        YaraXRulesSnapshot? previous;
        YaraXRulesStatus status;
        lock (_gate)
        {
            if (Volatile.Read(ref _disposed) != 0)
            {
#pragma warning disable IDISP007 // InstallRules owns rules and disposes it when provider was disposed concurrently.
                rules.Dispose();
#pragma warning restore IDISP007
                throw new ObjectDisposedException(nameof(YaraXRulesProvider));
            }

            var nextVersion = ++_version;
            var next = new YaraXRulesSnapshot(
                nextVersion,
                rules,
                DateTimeOffset.UtcNow,
                sourceDescription,
                manifest);
            previous = _current;
            _current = next;
            Volatile.Write(ref _currentVersion, nextVersion);
            status = next.Status;
        }

        previous?.Release();
        RulesReloaded?.Invoke(this, new YaraXRulesReloadedEventArgs(status));
        return status;
    }

    private YaraXRulesLease InstallRulesAndAcquire(
        YaraXRules rules,
        string sourceDescription,
        YaraForgeManifest? manifest)
    {
        YaraXRulesSnapshot? previous;
        YaraXRulesLease lease;
        YaraXRulesStatus status;
        lock (_gate)
        {
            if (Volatile.Read(ref _disposed) != 0)
            {
#pragma warning disable IDISP007 // InstallRulesAndAcquire owns rules and disposes it when provider was disposed concurrently.
                rules.Dispose();
#pragma warning restore IDISP007
                throw new ObjectDisposedException(nameof(YaraXRulesProvider));
            }

            var nextVersion = ++_version;
            var next = new YaraXRulesSnapshot(
                nextVersion,
                rules,
                DateTimeOffset.UtcNow,
                sourceDescription,
                manifest);
            if (!next.TryAddRef())
            {
                next.Release();
                throw new InvalidOperationException("Failed to acquire reference to newly loaded YARA rules.");
            }

            previous = _current;
            _current = next;
            Volatile.Write(ref _currentVersion, nextVersion);
            status = next.Status;
            lease = new YaraXRulesLease(next);
        }

        previous?.Release();
        RulesReloaded?.Invoke(this, new YaraXRulesReloadedEventArgs(status));
        return lease;
    }

    private void ThrowIfDisposed()
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
    }

    private sealed record LoadedRules(
        YaraXRules Rules,
        string SourceDescription,
        YaraForgeManifest? Manifest);
}
