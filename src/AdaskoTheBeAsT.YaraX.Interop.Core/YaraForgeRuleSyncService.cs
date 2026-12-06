using System;
using System.Collections.Generic;
using System.Diagnostics.CodeAnalysis;
using System.Globalization;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using AdaskoTheBeAsT.YaraX.Contracts;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;

namespace AdaskoTheBeAsT.YaraX.Interop;

public sealed partial class YaraForgeRuleSyncService
    : IYaraForgeRuleSyncService,
        IDisposable
{
    private const int DownloadBufferSize = 128 * 1024;
    private const long MaximumExtractedRuleBytes = 256L * 1024 * 1024;

    private readonly YaraXConfiguration _configuration;
    private readonly IYaraXRulesProvider? _rulesProvider;
    private readonly ILogger<YaraForgeRuleSyncService> _logger;
    private readonly HttpClient? _ownedHttpClient;
    private readonly HttpClient _httpClient;
    private readonly SemaphoreSlim _syncLock = new(1, 1);
    private int _disposed;

    public YaraForgeRuleSyncService(
        IOptions<YaraXConfiguration> options,
        IYaraXRulesProvider? rulesProvider = null,
        ILogger<YaraForgeRuleSyncService>? logger = null)
        : this(
            (options ?? throw new ArgumentNullException(nameof(options))).Value,
            rulesProvider,
            httpMessageHandler: null,
            logger)
    {
    }

    public YaraForgeRuleSyncService(
        YaraXConfiguration configuration,
        IYaraXRulesProvider? rulesProvider = null,
        HttpMessageHandler? httpMessageHandler = null,
        ILogger<YaraForgeRuleSyncService>? logger = null)
    {
        ArgumentNullException.ThrowIfNull(configuration);
        _configuration = configuration;
        _rulesProvider = rulesProvider;
        _logger = logger ?? NullLogger<YaraForgeRuleSyncService>.Instance;
        _ownedHttpClient = CreateHttpClient(configuration, httpMessageHandler);
        _httpClient = _ownedHttpClient;
    }

    public YaraForgeRuleSyncService(
        YaraXConfiguration configuration,
        HttpClient httpClient,
        IYaraXRulesProvider? rulesProvider = null,
        ILogger<YaraForgeRuleSyncService>? logger = null)
    {
        ArgumentNullException.ThrowIfNull(configuration);
        ArgumentNullException.ThrowIfNull(httpClient);
        _configuration = configuration;
        _rulesProvider = rulesProvider;
        _logger = logger ?? NullLogger<YaraForgeRuleSyncService>.Instance;
        _httpClient = httpClient;
    }

    [GeneratedRegex(
        "^[A-Za-z0-9._-]{1,64}$",
        RegexOptions.CultureInvariant | RegexOptions.ExplicitCapture,
        matchTimeoutMilliseconds: 1000)]
    private static partial Regex ReleaseTagPattern { get; }

    public static string GetPackageSlug(YaraForgePackage package) =>
        package switch
        {
            YaraForgePackage.Core => "core",
            YaraForgePackage.Extended => "extended",
            YaraForgePackage.Full => "full",
            _ => throw new ArgumentOutOfRangeException(nameof(package), package, "Unsupported YARA Forge package."),
        };

    public static string GetAssetFileName(YaraForgePackage package) =>
        $"yara-forge-rules-{GetPackageSlug(package)}.zip";

    public static string GetCompiledFileName(YaraForgePackage package) => $"yara-forge-{GetPackageSlug(package)}.yrxc";

    public static string GetSourceFileName(YaraForgePackage package) => $"yara-rules-{GetPackageSlug(package)}.yar";

    public static bool IsValidReleaseTag(string? releaseTag)
    {
        if (string.IsNullOrWhiteSpace(releaseTag))
        {
            return false;
        }

        var trimmed = releaseTag.Trim();
        return trimmed is not "." and not ".."
               && ReleaseTagPattern.IsMatch(trimmed);
    }

    public static IReadOnlyCollection<string> BuildEffectiveAllowedHosts(YaraForgeOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);

        var hosts = new HashSet<string>(
            options.AllowedHosts.Where(static h => !string.IsNullOrWhiteSpace(h)).Select(static h => h.Trim()),
            StringComparer.OrdinalIgnoreCase);

        if (Uri.TryCreate(options.ApiBaseUrl, UriKind.Absolute, out var apiUri)
            && !string.IsNullOrWhiteSpace(apiUri.IdnHost))
        {
            hosts.Add(apiUri.IdnHost);
        }

        return hosts;
    }

    public async Task<YaraForgeSyncResult> SyncAsync(
        YaraForgeSyncRequest? request = null,
        CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        var effectiveRequest = request ?? new YaraForgeSyncRequest();
        var package = effectiveRequest.Package ?? _configuration.YaraForge.Package;
        if (!Enum.IsDefined(package))
        {
            throw new ArgumentOutOfRangeException(
                nameof(request),
                package,
                "Unsupported YARA Forge package. Supported values are Core, Extended, and Full.");
        }

        var targetDirectory = ResolveTargetDirectory(effectiveRequest.TargetDirectory);
        var releaseTagOverride = !string.IsNullOrWhiteSpace(effectiveRequest.ReleaseTag)
            ? effectiveRequest.ReleaseTag
            : _configuration.YaraForge.ReleaseTag;
        var keepSourceFile = effectiveRequest.KeepSourceRuleFile ?? _configuration.YaraForge.KeepSourceRuleFile;
        if (!string.IsNullOrWhiteSpace(releaseTagOverride)
            && !IsValidReleaseTag(releaseTagOverride.Trim()))
        {
            throw new ArgumentException(
                "Invalid releaseTag format. Release tags must be 1 to 64 characters matching [A-Za-z0-9._-] and cannot be '.' or '..'.",
                nameof(request));
        }

        using var activity = YaraXTelemetry.ActivitySource.StartActivity("yarax.forge.sync");
        activity?.SetTag("yarax.forge.package", package.ToString());

        await _syncLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
            var result = await SyncCoreAsync(
                    package,
                    targetDirectory,
                    releaseTagOverride,
                    effectiveRequest.Force,
                    keepSourceFile,
                    effectiveRequest.ReloadProvider,
                    cancellationToken)
                .ConfigureAwait(false);
            YaraXTelemetry.RecordForgeSync(
                activity,
                result.Updated ? "updated" : "up_to_date",
                result.ReleaseTag,
                result.RuleCount);
            return result;
        }
        catch
        {
            YaraXTelemetry.RecordForgeSync(activity, "error");
            throw;
        }
        finally
        {
            _syncLock.Release();
        }
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        _ownedHttpClient?.Dispose();
        _syncLock.Dispose();
    }

    internal static string? NormalizeSha256Digest(string? digest)
    {
        if (string.IsNullOrWhiteSpace(digest))
        {
            return null;
        }

        var trimmed = digest.Trim();
        const string prefix = "sha256:";
        if (trimmed.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
        {
            trimmed = trimmed[prefix.Length..];
        }

        return trimmed.ToLowerInvariant();
    }

    [SuppressMessage(
        "Reliability",
        "CA2000:Dispose objects before losing scope",
        Justification =
            "HttpClient takes ownership of SocketsHttpHandler / validation handler via disposeHandler: true and disposes them on failure.")]
    private static HttpClient CreateHttpClient(
        YaraXConfiguration configuration,
        HttpMessageHandler? httpMessageHandler)
    {
        HttpClient client;
#pragma warning disable IDISP014 // Singleton service owns one HttpClient configured with SocketsHttpHandler.PooledConnectionLifetime or a caller-provided handler.
        if (httpMessageHandler is not null)
        {
            client = new HttpClient(httpMessageHandler, disposeHandler: false);
        }
        else
        {
            var pipelineHandler = CreateManagedOutboundHandler(configuration.YaraForge);
            try
            {
                client = new HttpClient(pipelineHandler, disposeHandler: true);
            }
            catch
            {
                pipelineHandler.Dispose();
                throw;
            }
        }
#pragma warning restore IDISP014

        client.Timeout = configuration.YaraForge.HttpTimeout > TimeSpan.Zero
            ? configuration.YaraForge.HttpTimeout
            : TimeSpan.FromMinutes(2);
        return client;
    }

    [SuppressMessage(
        "Reliability",
        "CA2000:Dispose objects before losing scope",
        Justification = "Ownership of returned HttpMessageHandler transfers to HttpClient(disposeHandler: true).")]
    private static HttpMessageHandler CreateManagedOutboundHandler(YaraForgeOptions forgeOptions)
    {
#pragma warning disable IDISP001 // Ownership transferred to YaraForgeOutboundValidationHandler or HttpClient.
        var socketsHandler = new SocketsHttpHandler
        {
            PooledConnectionLifetime = TimeSpan.FromMinutes(2),
            AllowAutoRedirect = !forgeOptions.EnforceOutboundUrlValidation,
        };
#pragma warning restore IDISP001

        if (!forgeOptions.EnforceOutboundUrlValidation)
        {
            return socketsHandler;
        }

        try
        {
            var allowedHosts = BuildEffectiveAllowedHosts(forgeOptions);
            return new YaraForgeOutboundValidationHandler(allowedHosts, socketsHandler);
        }
        catch
        {
            socketsHandler.Dispose();
            throw;
        }
    }

    private static GitHubReleaseAssetResponse FindPackageAsset(
        GitHubReleaseResponse release,
        YaraForgePackage package)
    {
        var assetName = GetAssetFileName(package);
        var asset = release.Assets.FirstOrDefault(a => string.Equals(
            a.Name,
            assetName,
            StringComparison.OrdinalIgnoreCase));
        if (asset is null
            || string.IsNullOrWhiteSpace(asset.BrowserDownloadUrl))
        {
            throw new InvalidOperationException(
                $"YARA Forge release '{release.TagName}' does not contain asset '{assetName}'.");
        }

        return asset;
    }

    [SuppressMessage(
        "Security",
        "SCS0018:Potential Path Traversal vulnerability",
        Justification =
            "Reads a locally downloaded YARA Forge zip archive and validates entry size before extracting.")]
    [SuppressMessage(
        "Security",
        "SEC0112:Unvalidated file paths are passed to a FileStream API",
        Justification = "Reads a locally staged YARA Forge archive created by this service.")]
    private static async Task<string> ExtractRuleSourceAsync(
        string zipPath,
        YaraForgePackage package,
        CancellationToken cancellationToken)
    {
        var fileStream = new FileStream(
            zipPath,
            FileMode.Open,
            FileAccess.Read,
            FileShare.Read,
            DownloadBufferSize,
            useAsync: true);
        await using (fileStream.ConfigureAwait(false))
        {
            var archive = new ZipArchive(fileStream, ZipArchiveMode.Read, leaveOpen: false);
            await using (archive.ConfigureAwait(false))
            {
                var entry = FindRuleArchiveEntry(archive, zipPath, package);
                var entryStream = await entry.OpenAsync(cancellationToken).ConfigureAwait(false);
                await using (entryStream.ConfigureAwait(false))
                {
                    return await ReadValidatedRuleTextAsync(entryStream, entry, cancellationToken)
                        .ConfigureAwait(false);
                }
            }
        }
    }

    private static ZipArchiveEntry FindRuleArchiveEntry(
        ZipArchive archive,
        string zipPath,
        YaraForgePackage package)
    {
        var slug = GetPackageSlug(package);
        var expectedEntrySuffix = $"yara-rules-{slug}.yar";
        var entry = archive.Entries.FirstOrDefault(e => e.FullName.EndsWith(
                        expectedEntrySuffix,
                        StringComparison.OrdinalIgnoreCase))
                    ?? archive.Entries.FirstOrDefault(e =>
                        e.FullName.EndsWith(".yar", StringComparison.OrdinalIgnoreCase)
                        || e.FullName.EndsWith(".yara", StringComparison.OrdinalIgnoreCase));
        if (entry is null)
        {
            throw new InvalidDataException(
                $"YARA Forge archive '{Path.GetFileName(zipPath)}' does not contain a .yar rule file.");
        }

        if (entry.Length > MaximumExtractedRuleBytes)
        {
            throw new InvalidDataException(
                string.Create(
                    CultureInfo.InvariantCulture,
                    $"YARA Forge rule entry '{entry.FullName}' exceeds maximum allowed size ({MaximumExtractedRuleBytes} bytes)."));
        }

        return entry;
    }

    private static async Task<string> ReadValidatedRuleTextAsync(
        Stream entryStream,
        ZipArchiveEntry entry,
        CancellationToken cancellationToken)
    {
        var initialCapacity = entry.Length is > 0 and <= int.MaxValue ? (int)entry.Length : 65536;
        var buffer = new MemoryStream(initialCapacity);
        await using (buffer.ConfigureAwait(false))
        {
            return await CopyValidatedRuleTextAsync(entryStream, buffer, entry, cancellationToken)
                .ConfigureAwait(false);
        }
    }

    private static async Task<string> CopyValidatedRuleTextAsync(
        Stream entryStream,
        MemoryStream buffer,
        ZipArchiveEntry entry,
        CancellationToken cancellationToken)
    {
        var chunk = new byte[DownloadBufferSize];
        long totalRead = 0;
        while (true)
        {
            var bytesRead = await entryStream.ReadAsync(chunk, cancellationToken).ConfigureAwait(false);
            if (bytesRead == 0)
            {
                break;
            }

            totalRead += bytesRead;
            if (totalRead > MaximumExtractedRuleBytes)
            {
                throw new InvalidDataException(
                    string.Create(
                        CultureInfo.InvariantCulture,
                        $"YARA Forge rule entry '{entry.FullName}' exceeded maximum allowed size ({MaximumExtractedRuleBytes} bytes)."));
            }

            await buffer.WriteAsync(chunk.AsMemory(0, bytesRead), cancellationToken).ConfigureAwait(false);
        }

        var text = Encoding.UTF8.GetString(buffer.GetBuffer(), 0, checked((int)buffer.Length));
        return text.Length > 0 && text[0] == '\uFEFF' ? text[1..] : text;
    }

    private static async Task<string> CopyResponseToFileWithHashAsync(
        Stream responseStream,
        FileStream fileStream,
        IncrementalHash hasher,
        long maxDownloadBytes,
        CancellationToken cancellationToken)
    {
        var buffer = new byte[DownloadBufferSize];
        long totalRead = 0;
        while (true)
        {
            var bytesRead = await responseStream.ReadAsync(buffer, cancellationToken).ConfigureAwait(false);
            if (bytesRead == 0)
            {
                break;
            }

            totalRead += bytesRead;
            if (totalRead > maxDownloadBytes)
            {
                throw new InvalidDataException(
                    string.Create(
                        CultureInfo.InvariantCulture,
                        $"YARA Forge asset download exceeded maximum allowed size ({maxDownloadBytes} bytes)."));
            }

            hasher.AppendData(buffer, 0, bytesRead);
            await fileStream.WriteAsync(buffer.AsMemory(0, bytesRead), cancellationToken).ConfigureAwait(false);
        }

        await fileStream.FlushAsync(cancellationToken).ConfigureAwait(false);
        return Convert.ToHexStringLower(hasher.GetHashAndReset());
    }

    [SuppressMessage(
        "Security",
        "SCS0018:Potential Path Traversal vulnerability",
        Justification = "Computes SHA-256 of a controlled YARA rules file within the configured rules directory.")]
    [SuppressMessage(
        "Security",
        "SEC0112:Unvalidated file paths are passed to a FileStream API",
        Justification = "Computes SHA-256 of a controlled YARA rules file within the configured rules directory.")]
    private static async Task<string> ComputeFileSha256Async(
        string filePath,
        CancellationToken cancellationToken)
    {
        var stream = new FileStream(
            filePath,
            FileMode.Open,
            FileAccess.Read,
            FileShare.Read,
            DownloadBufferSize,
            useAsync: true);
        await using (stream.ConfigureAwait(false))
        {
            var hash = await SHA256.HashDataAsync(stream, cancellationToken).ConfigureAwait(false);
            return Convert.ToHexStringLower(hash);
        }
    }

    [SuppressMessage(
        "Security",
        "SCS0018:Potential Path Traversal vulnerability",
        Justification = "Writes manifest atomically inside the configured YARA rules directory.")]
    [SuppressMessage(
        "Security",
        "SEC0116:Unvalidated file paths are passed to a file write API",
        Justification = "Writes manifest atomically inside the configured YARA rules directory.")]
    private static async Task WriteManifestAtomicallyAsync(
        string targetDirectory,
        YaraForgeManifest manifest,
        CancellationToken cancellationToken)
    {
        var manifestPath = Path.Combine(targetDirectory, YaraForgeOptions.ManifestFileName);
        var tempPath = Path.Combine(
            targetDirectory,
            $".yara-forge-manifest-{Guid.NewGuid():N}.json.tmp");
        try
        {
            var json = JsonSerializer.SerializeToUtf8Bytes(
                manifest,
                YaraXJsonSerializerContext.Default.YaraForgeManifest);
            await File.WriteAllBytesAsync(tempPath, json, cancellationToken).ConfigureAwait(false);
            File.Move(tempPath, manifestPath, overwrite: true);
        }
        finally
        {
            TryDeleteFileQuietly(tempPath);
        }
    }

    [SuppressMessage(
        "Security",
        "SCS0018:Potential Path Traversal vulnerability",
        Justification = "Writes optional source rule file atomically inside the configured YARA rules directory.")]
    [SuppressMessage(
        "Security",
        "SEC0116:Unvalidated file paths are passed to a file write API",
        Justification = "Writes optional source rule file atomically inside the configured YARA rules directory.")]
    private static async Task WriteSourceRuleFileAtomicallyAsync(
        string targetDirectory,
        string sourceFileName,
        string ruleSource,
        CancellationToken cancellationToken)
    {
        var finalPath = Path.Combine(targetDirectory, sourceFileName);
        var tempPath = Path.Combine(
            targetDirectory,
            $".yara-forge-source-{Guid.NewGuid():N}.yar.tmp");
        try
        {
            await File.WriteAllTextAsync(
                    tempPath,
                    ruleSource,
                    new UTF8Encoding(encoderShouldEmitUTF8Identifier: false),
                    cancellationToken)
                .ConfigureAwait(false);
            File.Move(tempPath, finalPath, overwrite: true);
        }
        finally
        {
            TryDeleteFileQuietly(tempPath);
        }
    }

    [SuppressMessage(
        "Security",
        "SCS0018:Potential Path Traversal vulnerability",
        Justification = "Deletes temporary staging files created by this service.")]
    [SuppressMessage(
        "Security",
        "SEC0116:Unvalidated file paths are passed to a file delete API",
        Justification = "Deletes temporary staging files created by this service.")]
    private static void TryDeleteFileQuietly(string? path)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            return;
        }

        try
        {
            if (File.Exists(path))
            {
                File.Delete(path);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            _ = ex;
        }
    }

    private static string CreateStagingPath(
        string targetDirectory,
        string extension) =>
        Path.Combine(
            targetDirectory,
            $".yara-forge-{Guid.NewGuid():N}.{extension}.tmp");

    private static async Task<YaraForgeManifest> PersistArtifactsAndManifestAsync(
        PublishContext context,
        string ruleSource,
        string actualAssetSha256,
        string compiledSha256,
        int ruleCount,
        CancellationToken cancellationToken)
    {
        string? sourceFileName = null;
        if (context.KeepSourceFile)
        {
            sourceFileName = GetSourceFileName(context.Package);
            await WriteSourceRuleFileAtomicallyAsync(
                    context.TargetDirectory,
                    sourceFileName,
                    ruleSource,
                    cancellationToken)
                .ConfigureAwait(false);
        }

        var manifest = new YaraForgeManifest
        {
            Package = context.Package,
            ReleaseTag = context.ReleaseTag,
            AssetName = context.Asset.Name,
            AssetSha256 = actualAssetSha256,
            CompiledFileName = context.CompiledFileName,
            CompiledFileSha256 = compiledSha256,
            RuleCount = ruleCount,
            SyncedAtUtc = DateTimeOffset.UtcNow,
            SourceFileName = sourceFileName,
        };
        await WriteManifestAtomicallyAsync(context.TargetDirectory, manifest, cancellationToken).ConfigureAwait(false);
        return manifest;
    }

    private static YaraForgeSyncResult BuildUpdatedResult(
        PublishContext context,
        YaraForgeManifest manifest,
        bool reloaded) =>
        new()
        {
            Updated = true,
            Reloaded = reloaded,
            Package = context.Package,
            ReleaseTag = context.ReleaseTag,
            CompiledFilePath = context.FinalCompiledPath,
            RuleCount = manifest.RuleCount,
            AssetSha256 = manifest.AssetSha256,
            CompiledFileSha256 = manifest.CompiledFileSha256,
            SyncedAtUtc = manifest.SyncedAtUtc,
            Message = string.Create(
                CultureInfo.InvariantCulture,
                $"Downloaded and compiled YARA Forge {context.Package} ({context.ReleaseTag}) with {manifest.RuleCount} rules."),
        };

    [SuppressMessage(
        "Security",
        "SCS0018:Potential Path Traversal vulnerability",
        Justification = "Target directory is supplied by trusted application configuration or CLI arguments.")]
    private async Task<YaraForgeSyncResult> SyncCoreAsync(
        YaraForgePackage package,
        string targetDirectory,
        string? releaseTagOverride,
        bool force,
        bool keepSourceFile,
        bool reloadProvider,
        CancellationToken cancellationToken)
    {
        Directory.CreateDirectory(targetDirectory);

        var release = await FetchReleaseMetadataAsync(releaseTagOverride, cancellationToken).ConfigureAwait(false);
        var asset = FindPackageAsset(release, package);
        var expectedAssetSha256 = NormalizeSha256Digest(asset.Digest);
        var compiledFileName = GetCompiledFileName(package);
        var finalCompiledPath = Path.Combine(targetDirectory, compiledFileName);

        var upToDateResult = await TryBuildUpToDateResultAsync(
                package,
                targetDirectory,
                release.TagName,
                expectedAssetSha256,
                finalCompiledPath,
                force,
                reloadProvider,
                cancellationToken)
            .ConfigureAwait(false);
        return upToDateResult
               ?? await DownloadCompileAndPublishAsync(
                       new PublishContext(
                           package,
                           targetDirectory,
                           release.TagName,
                           asset,
                           expectedAssetSha256,
                           compiledFileName,
                           finalCompiledPath,
                           keepSourceFile,
                           reloadProvider),
                       cancellationToken)
                   .ConfigureAwait(false);
    }

#pragma warning disable S107 // Internal helper receives resolved release and file state explicitly.
    private async Task<YaraForgeSyncResult?> TryBuildUpToDateResultAsync(
        YaraForgePackage package,
        string targetDirectory,
        string releaseTag,
        string? expectedAssetSha256,
        string finalCompiledPath,
        bool force,
        bool reloadProvider,
        CancellationToken cancellationToken)
    {
        if (force)
        {
            return null;
        }

        var existingManifest = YaraXRulesProvider.TryReadManifestFromDirectory(targetDirectory);
        if (existingManifest is null
            || existingManifest.Package != package
            || !string.Equals(existingManifest.ReleaseTag, releaseTag, StringComparison.OrdinalIgnoreCase)
            || !File.Exists(finalCompiledPath))
        {
            return null;
        }

        if (expectedAssetSha256 is not null
            && !string.Equals(existingManifest.AssetSha256, expectedAssetSha256, StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }

        var actualCompiledSha =
            await ComputeFileSha256Async(finalCompiledPath, cancellationToken).ConfigureAwait(false);
        if (!string.Equals(existingManifest.CompiledFileSha256, actualCompiledSha, StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }

        var reloaded = ReloadProviderIfOutOfSync(reloadProvider, existingManifest);
        YaraXLogMessages.LogForgeAlreadyUpToDate(_logger, package, releaseTag, targetDirectory);
        return new YaraForgeSyncResult
        {
            Updated = false,
            Reloaded = reloaded,
            Package = package,
            ReleaseTag = existingManifest.ReleaseTag,
            CompiledFilePath = finalCompiledPath,
            RuleCount = existingManifest.RuleCount,
            AssetSha256 = existingManifest.AssetSha256,
            CompiledFileSha256 = existingManifest.CompiledFileSha256,
            SyncedAtUtc = existingManifest.SyncedAtUtc,
            Message = reloaded
                ? $"YARA Forge {package} ({releaseTag}) was already cached and loaded into the active scanner."
                : $"YARA Forge {package} ({releaseTag}) is already up to date.",
        };
    }
#pragma warning restore S107

    private bool ReloadProviderIfOutOfSync(
        bool reloadProvider,
        YaraForgeManifest manifest)
    {
        if (!reloadProvider
            || _rulesProvider is null)
        {
            return false;
        }

        var currentManifest = _rulesProvider.CurrentVersion > 0
            ? _rulesProvider.GetRulesStatus().ForgeManifest
            : null;
        var alreadyServing = currentManifest is not null
                             && currentManifest.Package == manifest.Package
                             && string.Equals(
                                 currentManifest.ReleaseTag,
                                 manifest.ReleaseTag,
                                 StringComparison.OrdinalIgnoreCase)
                             && string.Equals(
                                 currentManifest.CompiledFileSha256,
                                 manifest.CompiledFileSha256,
                                 StringComparison.OrdinalIgnoreCase);
        if (alreadyServing)
        {
            return false;
        }

        _ = _rulesProvider.Reload();
        return true;
    }

    [SuppressMessage(
        "Security",
        "SCS0018:Potential Path Traversal vulnerability",
        Justification = "All staging and final file paths are constructed inside the configured rules directory.")]
    [SuppressMessage(
        "Security",
        "SEC0116:Unvalidated file paths are passed to a file write API",
        Justification = "All staging and final file paths are constructed inside the configured rules directory.")]
    private async Task<YaraForgeSyncResult> DownloadCompileAndPublishAsync(
        PublishContext context,
        CancellationToken cancellationToken)
    {
        var tempZipPath = CreateStagingPath(context.TargetDirectory, "zip");
        var tempCompiledPath = CreateStagingPath(context.TargetDirectory, "yrxc");
        YaraXRules? compiledRules = null;
        try
        {
            var actualAssetSha256 = await DownloadAndVerifyAssetAsync(
                    context.Asset,
                    context.ExpectedAssetSha256,
                    tempZipPath,
                    cancellationToken)
                .ConfigureAwait(false);
            var ruleSource = await ExtractRuleSourceAsync(tempZipPath, context.Package, cancellationToken)
                .ConfigureAwait(false);

#pragma warning disable IDISP001, IDISP003 // compiledRules is either transferred to SwapRules or disposed in finally.
            compiledRules = CompileRuleSource(ruleSource, context.Package, context.ReleaseTag);
#pragma warning restore IDISP001, IDISP003

            var ruleCount = compiledRules.Count;
            compiledRules.SerializeToFile(tempCompiledPath);
            var compiledSha256 =
                await ComputeFileSha256Async(tempCompiledPath, cancellationToken).ConfigureAwait(false);
            File.Move(tempCompiledPath, context.FinalCompiledPath, overwrite: true);

            var manifest = await PersistArtifactsAndManifestAsync(
                    context,
                    ruleSource,
                    actualAssetSha256,
                    compiledSha256,
                    ruleCount,
                    cancellationToken)
                .ConfigureAwait(false);
            var reloaded = TrySwapCompiledRules(context, manifest, compiledRules);
            if (reloaded)
            {
#pragma warning disable IDISP003 // Ownership of compiledRules transferred to _rulesProvider.SwapRules.
                compiledRules = null;
#pragma warning restore IDISP003
            }

            YaraXLogMessages.LogForgeSynced(
                _logger,
                context.Package,
                context.ReleaseTag,
                ruleCount,
                context.FinalCompiledPath);
            return BuildUpdatedResult(context, manifest, reloaded);
        }
        finally
        {
            compiledRules?.Dispose();
            TryDeleteFileQuietly(tempZipPath);
            TryDeleteFileQuietly(tempCompiledPath);
        }
    }

    private bool TrySwapCompiledRules(
        PublishContext context,
        YaraForgeManifest manifest,
        YaraXRules compiledRules)
    {
        if (!context.ReloadProvider
            || _rulesProvider is null)
        {
            return false;
        }

        _ = _rulesProvider.SwapRules(
            compiledRules,
            $"YARA Forge ({context.Package}, {context.ReleaseTag}): {context.FinalCompiledPath}",
            manifest);
        return true;
    }

    private async Task<string> DownloadAndVerifyAssetAsync(
        GitHubReleaseAssetResponse asset,
        string? expectedAssetSha256,
        string tempZipPath,
        CancellationToken cancellationToken)
    {
        var actualAssetSha256 = await DownloadAssetWithSha256Async(
                asset.BrowserDownloadUrl,
                tempZipPath,
                cancellationToken)
            .ConfigureAwait(false);
        if (expectedAssetSha256 is not null
            && !string.Equals(actualAssetSha256, expectedAssetSha256, StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidDataException(
                $"SHA-256 mismatch for '{asset.Name}': expected '{expectedAssetSha256}', got '{actualAssetSha256}'.");
        }

        return actualAssetSha256;
    }

    private YaraXRules CompileRuleSource(
        string ruleSource,
        YaraForgePackage package,
        string releaseTag)
    {
        using var compiler = new YaraXCompiler(_configuration.CompilerFlags, _configuration.LibraryPath);
        foreach (var ignoredModule in _configuration.IgnoredModules.Where(m => !string.IsNullOrWhiteSpace(m)))
        {
            compiler.IgnoreModule(ignoredModule);
        }

        compiler.AddSource(ruleSource, $"yara-forge-{GetPackageSlug(package)}-{releaseTag}.yar");
        return compiler.Build();
    }

    private async Task<GitHubReleaseResponse> FetchReleaseMetadataAsync(
        string? releaseTagOverride,
        CancellationToken cancellationToken)
    {
        var baseUrl = _configuration.YaraForge.ApiBaseUrl.TrimEnd('/');
        var owner = Uri.EscapeDataString(_configuration.YaraForge.RepositoryOwner);
        var repo = Uri.EscapeDataString(_configuration.YaraForge.RepositoryName);
        var endpoint = string.IsNullOrWhiteSpace(releaseTagOverride)
            ? $"{baseUrl}/repos/{owner}/{repo}/releases/latest"
            : $"{baseUrl}/repos/{owner}/{repo}/releases/tags/{Uri.EscapeDataString(releaseTagOverride.Trim())}";

        using var request = new HttpRequestMessage(HttpMethod.Get, new Uri(endpoint, UriKind.Absolute));
        ApplyGitHubHeaders(request, isApiRequest: true);

        using var response = await _httpClient.SendAsync(
                request,
                HttpCompletionOption.ResponseHeadersRead,
                cancellationToken)
            .ConfigureAwait(false);
        response.EnsureSuccessStatusCode();

        var stream = await response.Content.ReadAsStreamAsync(cancellationToken).ConfigureAwait(false);
        await using (stream.ConfigureAwait(false))
        {
            var release = await JsonSerializer.DeserializeAsync(
                    stream,
                    YaraForgeGitHubJsonContext.Default.GitHubReleaseResponse,
                    cancellationToken)
                .ConfigureAwait(false);
            if (release is null
                || string.IsNullOrWhiteSpace(release.TagName))
            {
                throw new InvalidDataException(
                    $"GitHub release endpoint '{endpoint}' returned an empty or invalid payload.");
            }

            return release;
        }
    }

    [SuppressMessage(
        "Security",
        "SCS0018:Potential Path Traversal vulnerability",
        Justification = "Destination is a temporary staging file created inside the configured rules directory.")]
    [SuppressMessage(
        "Security",
        "SEC0112:Unvalidated file paths are passed to a FileStream API",
        Justification = "Destination is a temporary staging file created inside the configured rules directory.")]
    [SuppressMessage(
        "Security",
        "SEC0116:Unvalidated file paths are passed to a file write API",
        Justification = "Destination is a temporary staging file created inside the configured rules directory.")]
    private async Task<string> DownloadAssetWithSha256Async(
        string downloadUrl,
        string destinationPath,
        CancellationToken cancellationToken)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, new Uri(downloadUrl, UriKind.Absolute));
        ApplyGitHubHeaders(request, isApiRequest: false);

        using var response = await _httpClient.SendAsync(
                request,
                HttpCompletionOption.ResponseHeadersRead,
                cancellationToken)
            .ConfigureAwait(false);
        response.EnsureSuccessStatusCode();

        var maxDownloadBytes = _configuration.YaraForge.MaxDownloadBytes > 0
            ? _configuration.YaraForge.MaxDownloadBytes
            : YaraForgeOptions.DefaultMaxDownloadBytes;
        if (response.Content.Headers.ContentLength is > 0 and var contentLength
            && contentLength > maxDownloadBytes)
        {
            throw new InvalidDataException(
                string.Create(
                    CultureInfo.InvariantCulture,
                    $"YARA Forge asset Content-Length ({contentLength} bytes) exceeds maximum allowed size ({maxDownloadBytes} bytes)."));
        }

        using var hasher = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        var responseStream = await response.Content.ReadAsStreamAsync(cancellationToken).ConfigureAwait(false);
        await using (responseStream.ConfigureAwait(false))
        {
            var fileStream = new FileStream(
                destinationPath,
                FileMode.Create,
                FileAccess.Write,
                FileShare.None,
                DownloadBufferSize,
                useAsync: true);
            await using (fileStream.ConfigureAwait(false))
            {
                return await CopyResponseToFileWithHashAsync(
                        responseStream,
                        fileStream,
                        hasher,
                        maxDownloadBytes,
                        cancellationToken)
                    .ConfigureAwait(false);
            }
        }
    }

    private void ApplyGitHubHeaders(
        HttpRequestMessage request,
        bool isApiRequest)
    {
        request.Headers.UserAgent.Add(new ProductInfoHeaderValue("AdaskoTheBeAsT.YaraX", "1.0"));
        if (isApiRequest)
        {
            request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/vnd.github+json"));
        }

        if (!string.IsNullOrWhiteSpace(_configuration.YaraForge.GitHubToken))
        {
            request.Headers.Authorization = new AuthenticationHeaderValue(
                "Bearer",
                _configuration.YaraForge.GitHubToken.Trim());
        }
    }

    private string ResolveTargetDirectory(string? requestedDirectory)
    {
        var configured = !string.IsNullOrWhiteSpace(requestedDirectory)
            ? requestedDirectory
            : _configuration.ResolveEffectiveRulesDirectory();
        if (string.IsNullOrWhiteSpace(configured))
        {
            throw new InvalidOperationException(
                "No target directory is configured for YARA Forge sync. Configure YaraXConfiguration.YaraForge.TargetDirectory or YaraXConfiguration.RulesDirectory.");
        }

        return YaraXRulesProvider.ResolveConfiguredPath(configured, isDirectory: true);
    }

    private sealed record PublishContext(
        YaraForgePackage Package,
        string TargetDirectory,
        string ReleaseTag,
        GitHubReleaseAssetResponse Asset,
        string? ExpectedAssetSha256,
        string CompiledFileName,
        string FinalCompiledPath,
        bool KeepSourceFile,
        bool ReloadProvider);
}
