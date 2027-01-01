using System;
using System.Collections.Generic;
using System.Diagnostics.CodeAnalysis;
using System.IO;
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

    private static readonly string[] AdditionalProbeDirectories = ["YaraXLib"];

    private static readonly PinnedLibraryCache<string, YaraXNativeApi> LibraryCache =
        PinnedLibraryCache.CreateOrdinalIgnoreCase<YaraXNativeApi>();

    public static string DefaultLibraryFileName => NativeLibraryPathResolver.FormatLibraryFileName("yara_x_capi");

    [SuppressMessage(
        "Security",
        "SCS0018:Potential Path Traversal vulnerability",
        Justification = "Trusted application configuration controls the native YARA-X library path.")]
    public static string ResolveLibraryPath(string? configuredPath = null) =>
        NativeLibraryPathResolver.Resolve(
            DefaultLibraryFileName,
            configuredPath,
            AdditionalProbeDirectories);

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
        string fallbackRuntimeIdentifier) =>
        NativeLibraryPathResolver.Resolve(
            fileName,
            new NativeLibraryPathResolutionOptions
            {
                ConfiguredPath = configuredPath,
                BaseDirectory = baseDirectory,
                RuntimeIdentifier = runtimeIdentifier,
                FallbackRuntimeIdentifier = fallbackRuntimeIdentifier,
                AdditionalProbeDirectories = AdditionalProbeDirectories,
            });

    internal static IReadOnlyList<string> GetDefaultSearchCandidates(
        string baseDirectory,
        string fileName,
        string runtimeIdentifier,
        string fallbackRuntimeIdentifier) =>
        NativeLibraryPathResolver.GetSearchCandidates(
            baseDirectory,
            fileName,
            runtimeIdentifier,
            fallbackRuntimeIdentifier,
            AdditionalProbeDirectories);

    internal static bool IsMuslRuntimeIdentifier(string? runtimeIdentifier) =>
        NativeLibraryPathResolver.IsMuslRuntimeIdentifier(runtimeIdentifier);

    internal static string GetFallbackRuntimeIdentifier(
        bool isWindows,
        bool isMacOs,
        Architecture processArchitecture,
        string? runtimeIdentifier,
        bool isMuslLinux) =>
        NativeLibraryPathResolver.GetFallbackRuntimeIdentifier(
            isWindows,
            isMacOs,
            processArchitecture,
            runtimeIdentifier,
            isMuslLinux);

    internal static bool DetectMuslLinux(Architecture processArchitecture) =>
        NativeLibraryPathResolver.DetectMuslLinux(processArchitecture);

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

        return UnmanagedLibrary.LoadAndBind(
            resolvedPath,
            library =>
            {
                var actualPath = OperatingSystem.IsWindows()
                    ? library.GetLoadedFilePath()
                    : resolvedPath;

                return new YaraXNativeApi(library, actualPath);
            });
    }
}
