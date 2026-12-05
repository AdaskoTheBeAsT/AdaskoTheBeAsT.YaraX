using System;
using System.Collections.Generic;
using System.Diagnostics.CodeAnalysis;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using AdaskoTheBeAsT.Interop.Unmanaged;
using AdaskoTheBeAsT.YaraX.Interop.Native;

namespace AdaskoTheBeAsT.YaraX.Interop;

/// <summary>
/// Resolves and process-pins the native YARA-X C API library (<c>yara_x_capi</c>).
/// </summary>
/// <remarks>
/// YARA-X embeds a process-wide <c>wasmtime</c> engine that installs process-wide signal/VEH handlers.
/// Unloading the native library while the process is running is unsafe, so loaded module handles are
/// retained in a <see cref="PinnedLibraryCache{TKey, THandles}"/> for the lifetime of the process.
/// </remarks>
public static class YaraXNativeLibrary
{
    public const int MajorVersion = 1;

    public const int MinorVersion = 25;

    public const int PatchVersion = 0;

    private static readonly PinnedLibraryCache<string, YaraXNativeApi> LibraryCache =
        PinnedLibraryCache.CreateOrdinalIgnoreCase<YaraXNativeApi>();

    public static string DefaultLibraryFileName
    {
        get
        {
            if (OperatingSystem.IsWindows())
            {
                return "yara_x_capi.dll";
            }

            return OperatingSystem.IsMacOS() ? "libyara_x_capi.dylib" : "libyara_x_capi.so";
        }
    }

    [SuppressMessage(
        "Security",
        "SCS0018:Potential Path Traversal vulnerability",
        Justification = "Trusted application configuration controls the native YARA-X library path.")]
    public static string ResolveLibraryPath(string? configuredPath = null) =>
        ResolveLibraryPath(
            configuredPath,
            AppContext.BaseDirectory,
            DefaultLibraryFileName,
            RuntimeInformation.RuntimeIdentifier,
            GetFallbackRuntimeIdentifier());

    public static string EnsureLoaded(string? libraryPath = null) => GetApi(libraryPath).LoadedPath;

    internal static YaraXNativeApi GetApi(string? libraryPath = null)
    {
        var resolvedPath = ResolveLibraryPath(libraryPath);
        return LibraryCache.GetOrLoad(resolvedPath, LoadNativeApi);
    }

    [SuppressMessage(
        "Security",
        "SCS0018:Potential Path Traversal vulnerability",
        Justification = "Trusted application configuration controls the native YARA-X library path.")]
    internal static string ResolveLibraryPath(
        string? configuredPath,
        string baseDirectory,
        string fileName,
        string runtimeIdentifier,
        string fallbackRuntimeIdentifier)
    {
        if (!string.IsNullOrWhiteSpace(configuredPath))
        {
            var candidate = configuredPath.Trim();
            if (Directory.Exists(candidate))
            {
                candidate = Path.Combine(candidate, fileName);
            }

            if (Path.IsPathRooted(candidate)
                || candidate.Contains(Path.DirectorySeparatorChar, StringComparison.Ordinal)
                || candidate.Contains(Path.AltDirectorySeparatorChar, StringComparison.Ordinal))
            {
                return Path.GetFullPath(candidate);
            }

            return candidate;
        }

        var candidates = GetDefaultSearchCandidates(
            baseDirectory,
            fileName,
            runtimeIdentifier,
            fallbackRuntimeIdentifier);

        var existing = candidates.FirstOrDefault(File.Exists);
        return existing is not null ? Path.GetFullPath(existing) : fileName;
    }

    internal static IReadOnlyList<string> GetDefaultSearchCandidates(
        string baseDirectory,
        string fileName,
        string runtimeIdentifier,
        string fallbackRuntimeIdentifier)
    {
        var candidates = new List<string>(4);

        if (!string.IsNullOrWhiteSpace(runtimeIdentifier))
        {
            candidates.Add(Path.Combine(baseDirectory, "runtimes", runtimeIdentifier, "native", fileName));
        }

        if (!string.IsNullOrWhiteSpace(fallbackRuntimeIdentifier)
            && !string.Equals(runtimeIdentifier, fallbackRuntimeIdentifier, StringComparison.OrdinalIgnoreCase))
        {
            candidates.Add(Path.Combine(baseDirectory, "runtimes", fallbackRuntimeIdentifier, "native", fileName));
        }

        candidates.Add(Path.Combine(baseDirectory, fileName));
        candidates.Add(Path.Combine(baseDirectory, "YaraXLib", fileName));
        return candidates;
    }

    internal static bool IsMuslRuntimeIdentifier(string? runtimeIdentifier) =>
        !string.IsNullOrWhiteSpace(runtimeIdentifier)
        && (runtimeIdentifier.Contains("musl", StringComparison.OrdinalIgnoreCase)
            || runtimeIdentifier.StartsWith("alpine", StringComparison.OrdinalIgnoreCase));

    internal static string GetFallbackRuntimeIdentifier(
        bool isWindows,
        bool isMacOs,
        Architecture processArchitecture,
        string? runtimeIdentifier,
        bool isMuslLinux)
    {
        var os = GetOsToken(isWindows, isMacOs, runtimeIdentifier, isMuslLinux);

        var arch = processArchitecture switch
        {
            Architecture.X64 => "x64",
            Architecture.Arm64 => "arm64",
            Architecture.X86 => "x86",
            Architecture.Arm => "arm",
            _ => "x64",
        };

        return $"{os}-{arch}";
    }

    internal static bool DetectMuslLinux(Architecture processArchitecture)
    {
        var (muslLoader, glibcLoader) = processArchitecture switch
        {
            Architecture.X64 => ("/lib/ld-musl-x86_64.so.1", "/lib64/ld-linux-x86-64.so.2"),
            Architecture.Arm64 => ("/lib/ld-musl-aarch64.so.1", "/lib/ld-linux-aarch64.so.1"),
            Architecture.X86 => ("/lib/ld-musl-i386.so.1", "/lib/ld-linux.so.2"),
            Architecture.Arm => ("/lib/ld-musl-armhf.so.1", "/lib/ld-linux-armhf.so.3"),
            _ => (null, null),
        };

        return muslLoader is not null
               && File.Exists(muslLoader)
               && (glibcLoader is null || !File.Exists(glibcLoader));
    }

    [SuppressMessage(
        "Security",
        "SCS0018:Potential Path Traversal vulnerability",
        Justification = "Trusted application configuration controls the native YARA-X library path.")]
    private static YaraXNativeApi LoadNativeApi(string resolvedPath)
    {
        if (OperatingSystem.IsWindows()
            && !Environment.Is64BitProcess
            && Path.IsPathRooted(resolvedPath)
            && File.Exists(resolvedPath)
            && string.Equals(Path.GetFileName(resolvedPath), "yara_x_capi.dll", StringComparison.OrdinalIgnoreCase))
        {
            throw new PlatformNotSupportedException(
                "The bundled yara_x_capi.dll requires a 64-bit process on Windows (x64 or arm64).");
        }

        if (Path.IsPathRooted(resolvedPath)
            && !File.Exists(resolvedPath))
        {
            throw new DllNotFoundException($"YARA-X native library was not found at '{resolvedPath}'.");
        }

#pragma warning disable CA2000, IDISP001 // Process-pinned YARA-X native library retained in PinnedLibraryCache for process lifetime.
        UnmanagedLibrary? library = null;
        try
        {
            library = new UnmanagedLibrary(resolvedPath);

            var actualPath = OperatingSystem.IsWindows()
                ? library.GetLoadedFilePath()
                : resolvedPath;

            return new YaraXNativeApi(library, actualPath);
        }
        catch
        {
            library?.Dispose();
            throw;
        }
#pragma warning restore CA2000, IDISP001
    }

    private static string GetFallbackRuntimeIdentifier()
    {
        var isWindows = OperatingSystem.IsWindows();
        var isMacOs = OperatingSystem.IsMacOS();
        var runtimeIdentifier = RuntimeInformation.RuntimeIdentifier;
        var processArchitecture = RuntimeInformation.ProcessArchitecture;
        var isMuslLinux = !isWindows
                          && !isMacOs
                          && (IsMuslRuntimeIdentifier(runtimeIdentifier) || DetectMuslLinux(processArchitecture));

        return GetFallbackRuntimeIdentifier(
            isWindows,
            isMacOs,
            processArchitecture,
            runtimeIdentifier,
            isMuslLinux);
    }

    private static string GetOsToken(
        bool isWindows,
        bool isMacOs,
        string? runtimeIdentifier,
        bool isMuslLinux)
    {
        if (isWindows)
        {
            return "win";
        }

        if (isMacOs)
        {
            return "osx";
        }

        return isMuslLinux || IsMuslRuntimeIdentifier(runtimeIdentifier) ? "linux-musl" : "linux";
    }
}
