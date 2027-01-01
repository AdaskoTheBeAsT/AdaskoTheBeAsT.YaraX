using System;
using System.Diagnostics;
using System.Diagnostics.CodeAnalysis;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text.Json;
using System.Threading;
using AdaskoTheBeAsT.Interop.Execution;
using AdaskoTheBeAsT.YaraX.Contracts;
using Microsoft.Extensions.Options;

namespace AdaskoTheBeAsT.YaraX.Interop;

public sealed class YaraXRulesProvider : IYaraXRulesProvider
{
    private readonly YaraXConfiguration _configuration;
    private readonly VersionedResourceProvider<YaraXRulesSnapshot> _provider;
    private int _disposed;

    public YaraXRulesProvider(IOptions<YaraXConfiguration> options)
    {
        ArgumentNullException.ThrowIfNull(options);
        _configuration = options.Value
                         ?? throw new ArgumentException("YaraXConfiguration options value was null.", nameof(options));
        _provider = new VersionedResourceProvider<YaraXRulesSnapshot>(LoadSnapshot);
        _provider.ResourceChanged += OnResourceChanged;
    }

    public event EventHandler<YaraXRulesReloadedEventArgs>? RulesReloaded;

    public long CurrentVersion => _provider.CurrentVersion;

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

    [SuppressMessage(
        "Reliability",
        "CA2000:Dispose objects before losing scope",
        Justification =
            "Ownership of the underlying VersionedResourceLease transfers to the returned YaraXRulesLease.")]
    public YaraXRulesLease AcquireRules()
    {
#pragma warning disable IDISP001 // Ownership of VersionedResourceLease transfers to YaraXRulesLease.
        return new YaraXRulesLease(_provider.Acquire());
#pragma warning restore IDISP001
    }

    public YaraXRulesStatus Reload()
    {
        using var activity = YaraXTelemetry.ActivitySource.StartActivity(
            "yarax.rules.reload",
            ActivityKind.Internal,
            parentContext: default);
        try
        {
            using var lease = _provider.ReloadAndAcquire();
            var status = lease.Resource.GetOrCreateStatus(lease.Version, lease.LoadedAtUtc);
            YaraXTelemetry.RecordRulesReload(activity, succeeded: true, status.Version, status.RuleCount);
            return status;
        }
        catch
        {
            YaraXTelemetry.RecordRulesReload(activity, succeeded: false);
            throw;
        }
    }

    [SuppressMessage(
        "Reliability",
        "CA2000:Dispose objects before losing scope",
        Justification = "Ownership of YaraXRulesSnapshot transfers to VersionedResourceProvider on SwapAndAcquire.")]
    public YaraXRulesStatus SwapRules(
        YaraXRules rules,
        string sourceDescription,
        YaraForgeManifest? forgeManifest = null)
    {
        ArgumentNullException.ThrowIfNull(rules);
        ArgumentException.ThrowIfNullOrWhiteSpace(sourceDescription);

        if (Volatile.Read(ref _disposed) != 0)
        {
#pragma warning disable IDISP007 // SwapRules assumes ownership of rules on handoff and disposes it if provider is already disposed.
            rules.Dispose();
#pragma warning restore IDISP007
            throw new ObjectDisposedException(nameof(YaraXRulesProvider));
        }

#pragma warning disable IDISP001 // Ownership of YaraXRulesSnapshot transfers to VersionedResourceProvider.
        var snapshot = new YaraXRulesSnapshot(rules, sourceDescription, forgeManifest);
#pragma warning restore IDISP001
        using var lease = _provider.SwapAndAcquire(snapshot);
        return lease.Resource.GetOrCreateStatus(lease.Version, lease.LoadedAtUtc);
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        _provider.ResourceChanged -= OnResourceChanged;
        _provider.Dispose();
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

        return TryLoadFromManifestInDirectory(configuration)
               ?? CompileFromSources(configuration);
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

    [SuppressMessage(
        "Reliability",
        "CA2000:Dispose objects before losing scope",
        Justification = "Ownership of the returned YaraXRulesSnapshot transfers to VersionedResourceProvider.")]
    private YaraXRulesSnapshot LoadSnapshot()
    {
        var loaded = LoadRules(_configuration);
        try
        {
            return new YaraXRulesSnapshot(loaded.Rules, loaded.SourceDescription, loaded.Manifest);
        }
        catch
        {
            loaded.Rules.Dispose();
            throw;
        }
    }

    private void OnResourceChanged(
        object? sender,
        VersionedResourceChangedEventArgs e)
    {
        var handler = RulesReloaded;
        if (handler is null)
        {
            return;
        }

        if (!_provider.TryAcquire(out var lease))
        {
            return;
        }

        YaraXRulesStatus status;
        using (lease)
        {
            status = lease.Resource.GetOrCreateStatus(e.Version, e.LoadedAtUtc);
        }

        handler(this, new YaraXRulesReloadedEventArgs(status));
    }

    private sealed record LoadedRules(
        YaraXRules Rules,
        string SourceDescription,
        YaraForgeManifest? Manifest);
}
