using System;
using System.Collections.Generic;
using System.Diagnostics.CodeAnalysis;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using AdaskoTheBeAsT.YaraX.Storage.Abstractions;

namespace AdaskoTheBeAsT.YaraX.Storage.FileSystem;

public sealed class FileSystemPayloadStore : IYaraXPayloadStore
{
    private const int MaxObjectKeyLength = 4096;
    private const int FileStreamBufferSize = 128 * 1024;

    private static readonly char[] PathSeparators = ['/', '\\'];
    private static readonly HashSet<char> InvalidFileNameChars = [.. Path.GetInvalidFileNameChars()];

    private readonly string _rootDirectory;
    private readonly string _rootWithSeparator;
    private readonly bool _computeSha256Metadata;

    [SuppressMessage(
        "Security",
        "SCS0018:Potential Path Traversal vulnerability",
        Justification = "RootDirectory comes from trusted server-side configuration and is canonicalized once.")]
    public FileSystemPayloadStore(FileSystemPayloadStoreOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentException.ThrowIfNullOrWhiteSpace(options.StoreName);
        ArgumentException.ThrowIfNullOrWhiteSpace(options.RootDirectory);

        if (!Enum.IsDefined(options.ReadMode))
        {
            throw new ArgumentOutOfRangeException(nameof(options), "Invalid YaraXPayloadReadMode value.");
        }

        StoreName = options.StoreName.Trim();
        ReadMode = options.ReadMode;
        _computeSha256Metadata = options.ComputeSha256Metadata;

        var fullRoot = Path.GetFullPath(options.RootDirectory.Trim());
        _rootDirectory = TrimTrailingDirectorySeparator(fullRoot);
        _rootWithSeparator = _rootDirectory.EndsWith(Path.DirectorySeparatorChar)
            ? _rootDirectory
            : _rootDirectory + Path.DirectorySeparatorChar;
    }

    public string StoreName { get; }

    public YaraXPayloadReadMode ReadMode { get; }

    public Task<YaraXPayloadMetadata> GetMetadataAsync(
        string objectKey,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var fileInfo = ResolveAndValidateRegularFile(objectKey);
        return BuildMetadataAsync(fileInfo, cancellationToken);
    }

    [SuppressMessage(
        "Reliability",
        "CA2000:Dispose objects before losing scope",
        Justification = "FileStream ownership transfers to the caller on success and is disposed on exception.")]
    [SuppressMessage(
        "Security",
        "SCS0018:Potential Path Traversal vulnerability",
        Justification = "Path is jailed under configured RootDirectory with traversal and reparse-point checks.")]
    [SuppressMessage(
        "Security",
        "SEC0112:Unvalidated file paths are passed to a FileStream API",
        Justification = "Path is jailed under configured RootDirectory with traversal and reparse-point checks.")]
    public async Task<(Stream Stream, YaraXPayloadMetadata Metadata)> OpenReadAsync(
        string objectKey,
        string? expectedVersion = null,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var fileInfo = ResolveAndValidateRegularFile(objectKey);
        var metadata = await BuildMetadataAsync(fileInfo, cancellationToken).ConfigureAwait(false);

        if (!string.IsNullOrEmpty(expectedVersion)
            && !string.Equals(metadata.Version, expectedVersion, StringComparison.Ordinal))
        {
            throw new YaraXPayloadVersionMismatchException(
                StoreName,
                objectKey,
                expectedVersion,
                metadata.Version);
        }

#pragma warning disable IDISP001 // Stream ownership transfers to the caller on success; disposed on failure below.
        var stream = new FileStream(
            fileInfo.FullName,
            FileMode.Open,
            FileAccess.Read,
            FileShare.Read,
            FileStreamBufferSize,
            FileOptions.Asynchronous | FileOptions.SequentialScan);
#pragma warning restore IDISP001

        try
        {
            fileInfo.Refresh();
            var actualLength = stream.Length;
            var actualVersion = ComputeVersion(actualLength, fileInfo.LastWriteTimeUtc.Ticks);
            if (!string.IsNullOrEmpty(expectedVersion)
                && !string.Equals(actualVersion, expectedVersion, StringComparison.Ordinal))
            {
                throw new YaraXPayloadVersionMismatchException(
                    StoreName,
                    objectKey,
                    expectedVersion,
                    actualVersion);
            }

            if (actualLength != metadata.Length
                || !string.Equals(actualVersion, metadata.Version, StringComparison.Ordinal))
            {
                metadata = metadata with
                {
                    Length = actualLength,
                    Version = actualVersion,
                };
            }

            return (stream, metadata);
        }
        catch
        {
            await stream.DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }

    public bool TryResolveTrustedLocalPath(
        string objectKey,
        out string fullPath)
    {
        if (ReadMode != YaraXPayloadReadMode.DirectLocalFileMmap)
        {
            fullPath = string.Empty;
            return false;
        }

        try
        {
            var fileInfo = ResolveAndValidateRegularFile(objectKey);
            fullPath = fileInfo.FullName;
            return true;
        }
        catch (Exception ex) when (ex is YaraXPayloadNotFoundException or YaraXInvalidObjectKeyException)
        {
            fullPath = string.Empty;
            return false;
        }
    }

    internal static string ComputeVersion(
        long length,
        long lastWriteTimeUtcTicks) =>
        string.Create(CultureInfo.InvariantCulture, $"{length}:{lastWriteTimeUtcTicks}");

    internal string[] ValidateAndSplitObjectKey(string objectKey)
    {
        if (string.IsNullOrWhiteSpace(objectKey))
        {
            throw new YaraXInvalidObjectKeyException(
                StoreName,
                objectKey ?? string.Empty,
                "Object key cannot be empty.");
        }

        if (objectKey.Length > MaxObjectKeyLength)
        {
            throw new YaraXInvalidObjectKeyException(
                StoreName,
                objectKey[..64],
                $"Object key exceeds maximum length of {MaxObjectKeyLength} characters.");
        }

        if (objectKey.Any(static ch => ch < 0x20 || ch == ':'))
        {
            throw new YaraXInvalidObjectKeyException(
                StoreName,
                objectKey,
                "Object key contains control characters, drive prefixes, or alternate data stream syntax.");
        }

        if (objectKey[0] is '/' or '\\'
            || objectKey[^1] is '/' or '\\'
            || Path.IsPathRooted(objectKey))
        {
            throw new YaraXInvalidObjectKeyException(
                StoreName,
                objectKey,
                "Object key must be a relative path without leading or trailing separators.");
        }

        var segments = objectKey.Split(PathSeparators, StringSplitOptions.None);
        if (segments.Length == 0)
        {
            throw new YaraXInvalidObjectKeyException(
                StoreName,
                objectKey,
                "Object key must contain at least one path segment.");
        }

        foreach (var segment in segments)
        {
            ValidateSegment(objectKey, segment);
        }

        return segments;
    }

    [SuppressMessage(
        "Security",
        "SCS0018:Potential Path Traversal vulnerability",
        Justification = "Path has already passed strict RootDirectory jailing and reparse-point checks.")]
    [SuppressMessage(
        "Security",
        "SEC0112:Unvalidated file paths are passed to a FileStream API",
        Justification = "Path has already passed strict RootDirectory jailing and reparse-point checks.")]
    private static async Task<string> ComputeSha256HexAsync(
        string fullPath,
        CancellationToken cancellationToken)
    {
        var stream = new FileStream(
            fullPath,
            FileMode.Open,
            FileAccess.Read,
            FileShare.Read,
            FileStreamBufferSize,
            FileOptions.Asynchronous | FileOptions.SequentialScan);
        await using (stream.ConfigureAwait(false))
        {
            var hash = await SHA256.HashDataAsync(stream, cancellationToken).ConfigureAwait(false);
            return Convert.ToHexStringLower(hash);
        }
    }

    private static string TrimTrailingDirectorySeparator(string path)
    {
        var root = Path.GetPathRoot(path);
        if (!string.IsNullOrEmpty(root)
            && string.Equals(path, root, StringComparison.OrdinalIgnoreCase))
        {
            return path;
        }

        return path.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
    }

    private void ValidateSegment(
        string objectKey,
        string segment)
    {
        if (string.IsNullOrEmpty(segment))
        {
            throw new YaraXInvalidObjectKeyException(
                StoreName,
                objectKey,
                "Object key cannot contain empty path segments.");
        }

        if (string.Equals(segment, ".", StringComparison.Ordinal)
            || string.Equals(segment, "..", StringComparison.Ordinal))
        {
            throw new YaraXInvalidObjectKeyException(
                StoreName,
                objectKey,
                "Path traversal segments ('.' and '..') are not permitted.");
        }

        if (segment.Any(static ch => InvalidFileNameChars.Contains(ch)))
        {
            throw new YaraXInvalidObjectKeyException(
                StoreName,
                objectKey,
                "Object key segment contains invalid file name characters.");
        }
    }

    [SuppressMessage(
        "Security",
        "SCS0018:Potential Path Traversal vulnerability",
        Justification =
            "Segments are validated against traversal, rooted paths, and reparse points before resolving under RootDirectory.")]
    private FileInfo ResolveAndValidateRegularFile(string objectKey)
    {
        var segments = ValidateAndSplitObjectKey(objectKey);
        EnsureRootDirectorySafe(objectKey);

        var parentDirectory = ResolveAndValidateIntermediateDirectories(objectKey, segments);
        var candidatePath = Path.GetFullPath(Path.Combine(parentDirectory, segments[^1]));
        EnsureWithinRootBoundary(objectKey, candidatePath);

        return ValidateLeafFile(objectKey, candidatePath);
    }

    [SuppressMessage(
        "Security",
        "SCS0018:Potential Path Traversal vulnerability",
        Justification =
            "Segments are validated against traversal, rooted paths, and reparse points before resolving under RootDirectory.")]
    private string ResolveAndValidateIntermediateDirectories(
        string objectKey,
        string[] segments)
    {
        var currentPath = _rootDirectory;
        for (var i = 0; i < segments.Length - 1; i++)
        {
            currentPath = Path.Combine(currentPath, segments[i]);
            EnsureWithinRootBoundary(objectKey, currentPath);

            var dirInfo = new DirectoryInfo(currentPath);
            if (dirInfo.LinkTarget is not null)
            {
                throw new YaraXInvalidObjectKeyException(
                    StoreName,
                    objectKey,
                    "Symbolic links and directory junctions are not permitted.");
            }

            if (!dirInfo.Exists)
            {
                throw new YaraXPayloadNotFoundException(StoreName, objectKey);
            }

            if (dirInfo.Attributes.HasFlag(FileAttributes.ReparsePoint))
            {
                throw new YaraXInvalidObjectKeyException(
                    StoreName,
                    objectKey,
                    "Symbolic links and reparse points are not permitted.");
            }
        }

        return currentPath;
    }

    [SuppressMessage(
        "Security",
        "SCS0018:Potential Path Traversal vulnerability",
        Justification = "Candidate path has already been bounded under RootDirectory.")]
    private FileInfo ValidateLeafFile(
        string objectKey,
        string candidatePath)
    {
        var fileInfo = new FileInfo(candidatePath);
        if (fileInfo.LinkTarget is not null)
        {
            throw new YaraXInvalidObjectKeyException(
                StoreName,
                objectKey,
                "Symbolic links are not permitted.");
        }

        if (!fileInfo.Exists)
        {
            var maybeDir = new DirectoryInfo(candidatePath);
            if (maybeDir.LinkTarget is not null
                || (maybeDir.Exists && maybeDir.Attributes.HasFlag(FileAttributes.ReparsePoint)))
            {
                throw new YaraXInvalidObjectKeyException(
                    StoreName,
                    objectKey,
                    "Symbolic links and directory junctions are not permitted.");
            }

            if (maybeDir.Exists)
            {
                throw new YaraXInvalidObjectKeyException(
                    StoreName,
                    objectKey,
                    "Object key must refer to a regular file, not a directory.");
            }

            throw new YaraXPayloadNotFoundException(StoreName, objectKey);
        }

        if (fileInfo.Attributes.HasFlag(FileAttributes.ReparsePoint)
            || fileInfo.Attributes.HasFlag(FileAttributes.Directory)
            || fileInfo.Attributes.HasFlag(FileAttributes.Device))
        {
            throw new YaraXInvalidObjectKeyException(
                StoreName,
                objectKey,
                "Object key must refer to a regular non-reparse-point file.");
        }

        return fileInfo;
    }

    [SuppressMessage(
        "Security",
        "SCS0018:Potential Path Traversal vulnerability",
        Justification = "Checks trusted RootDirectory for existence and reparse points.")]
    private void EnsureRootDirectorySafe(string objectKey)
    {
        var rootInfo = new DirectoryInfo(_rootDirectory);
        if (rootInfo.LinkTarget is not null)
        {
            throw new YaraXInvalidObjectKeyException(
                StoreName,
                objectKey,
                "Configured store root directory cannot be a symbolic link or reparse point.");
        }

        if (!rootInfo.Exists)
        {
            throw new YaraXPayloadNotFoundException(StoreName, objectKey);
        }

        if (rootInfo.Attributes.HasFlag(FileAttributes.ReparsePoint))
        {
            throw new YaraXInvalidObjectKeyException(
                StoreName,
                objectKey,
                "Configured store root directory cannot be a symbolic link or reparse point.");
        }
    }

    private void EnsureWithinRootBoundary(
        string objectKey,
        string candidatePath)
    {
        var fullCandidate = Path.GetFullPath(candidatePath);
        var comparison = OperatingSystem.IsWindows()
            ? StringComparison.OrdinalIgnoreCase
            : StringComparison.Ordinal;
        if (!fullCandidate.StartsWith(_rootWithSeparator, comparison))
        {
            throw new YaraXInvalidObjectKeyException(
                StoreName,
                objectKey,
                "Resolved path escapes the configured store root directory.");
        }
    }

    private async Task<YaraXPayloadMetadata> BuildMetadataAsync(
        FileInfo fileInfo,
        CancellationToken cancellationToken)
    {
        var version = ComputeVersion(fileInfo.Length, fileInfo.LastWriteTimeUtc.Ticks);
        string? sha256 = null;
        if (_computeSha256Metadata)
        {
            sha256 = await ComputeSha256HexAsync(fileInfo.FullName, cancellationToken).ConfigureAwait(false);
        }

        return new YaraXPayloadMetadata(fileInfo.Length, version, sha256);
    }
}
