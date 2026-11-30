using System;
using System.IO;
using System.Runtime.InteropServices;
using AwesomeAssertions;
using Xunit;

#pragma warning disable SCS0018, SEC0116 // Test creates isolated temporary directories for library path resolution checks.

namespace AdaskoTheBeAsT.YaraX.Interop.Test;

public sealed class YaraXNativeLibraryTests
{
    [Theory]
    [InlineData("linux-musl-x64", true)]
    [InlineData("linux-musl-arm64", true)]
    [InlineData("alpine-x64", true)]
    [InlineData("alpine.3.24-x64", true)]
    [InlineData("ALPINE.3.24-X64", true)]
    [InlineData("linux-x64", false)]
    [InlineData("debian.12-x64", false)]
    [InlineData("ubuntu.26.04-x64", false)]
    [InlineData("win-x64", false)]
    [InlineData("", false)]
    [InlineData(null, false)]
    public void IsMuslRuntimeIdentifier_IdentifiesAlpineAndMuslRids(
        string? runtimeIdentifier,
        bool expected)
    {
        YaraXNativeLibrary.IsMuslRuntimeIdentifier(runtimeIdentifier).Should().Be(expected);
    }

    [Theory]
    [InlineData(true, false, Architecture.X64, "win10-x64", false, "win-x64")]
    [InlineData(false, true, Architecture.Arm64, "osx.15-arm64", false, "osx-arm64")]
    [InlineData(false, false, Architecture.X64, "debian.12-x64", false, "linux-x64")]
    [InlineData(false, false, Architecture.X64, "ubuntu.26.04-x64", false, "linux-x64")]
    [InlineData(false, false, Architecture.X64, "linux-x64", false, "linux-x64")]
    [InlineData(false, false, Architecture.X64, "alpine.3.24-x64", false, "linux-musl-x64")]
    [InlineData(false, false, Architecture.X64, "linux-musl-x64", false, "linux-musl-x64")]
    [InlineData(false, false, Architecture.X64, "linux-x64", true, "linux-musl-x64")]
    [InlineData(false, false, Architecture.Arm64, "alpine.3.24-arm64", false, "linux-musl-arm64")]
    public void GetFallbackRuntimeIdentifier_ReturnsExpectedRid(
        bool isWindows,
        bool isMacOs,
        Architecture architecture,
        string runtimeIdentifier,
        bool isMuslLinux,
        string expected)
    {
        var actual = YaraXNativeLibrary.GetFallbackRuntimeIdentifier(
            isWindows,
            isMacOs,
            architecture,
            runtimeIdentifier,
            isMuslLinux);

        actual.Should().Be(expected);
    }

    [Fact]
    public void GetDefaultSearchCandidates_DeduplicatesMatchingRidAndFallback()
    {
        var baseDir = Path.Combine(Path.GetTempPath(), "yara-candidates-test");
        var candidates = YaraXNativeLibrary.GetDefaultSearchCandidates(
            baseDir,
            "libyara_x_capi.so",
            "linux-musl-x64",
            "linux-musl-x64");

        candidates.Should()
            .Equal(
                Path.Combine(baseDir, "YaraXLib", "libyara_x_capi.so"),
                Path.Combine(baseDir, "runtimes", "linux-musl-x64", "native", "libyara_x_capi.so"),
                Path.Combine(baseDir, "libyara_x_capi.so"));
    }

    [Fact]
    public void ResolveLibraryPath_SelectsMatchingNativeBinaryForWindowsGlibcAndAlpine()
    {
        var tempRoot = Path.Combine(Path.GetTempPath(), $"yara-rid-test-{Guid.NewGuid():N}");
        try
        {
            var winPath = Path.Combine(tempRoot, "YaraXLib", "yara_x_capi.dll");
            var glibcPath = Path.Combine(tempRoot, "runtimes", "linux-x64", "native", "libyara_x_capi.so");
            var muslPath = Path.Combine(tempRoot, "runtimes", "linux-musl-x64", "native", "libyara_x_capi.so");

            Directory.CreateDirectory(Path.GetDirectoryName(winPath)!);
            Directory.CreateDirectory(Path.GetDirectoryName(glibcPath)!);
            Directory.CreateDirectory(Path.GetDirectoryName(muslPath)!);

            File.WriteAllBytes(winPath, []);
            File.WriteAllBytes(glibcPath, []);
            File.WriteAllBytes(muslPath, []);

            var resolvedWin = YaraXNativeLibrary.ResolveLibraryPath(
                configuredPath: null,
                tempRoot,
                "yara_x_capi.dll",
                "win-x64",
                "win-x64");
            resolvedWin.Should().Be(Path.GetFullPath(winPath));

            var resolvedDebian = YaraXNativeLibrary.ResolveLibraryPath(
                configuredPath: null,
                tempRoot,
                "libyara_x_capi.so",
                "debian.12-x64",
                "linux-x64");
            resolvedDebian.Should().Be(Path.GetFullPath(glibcPath));

            var resolvedUbuntu = YaraXNativeLibrary.ResolveLibraryPath(
                configuredPath: null,
                tempRoot,
                "libyara_x_capi.so",
                "ubuntu.26.04-x64",
                "linux-x64");
            resolvedUbuntu.Should().Be(Path.GetFullPath(glibcPath));

            var resolvedAlpine = YaraXNativeLibrary.ResolveLibraryPath(
                configuredPath: null,
                tempRoot,
                "libyara_x_capi.so",
                "alpine.3.24-x64",
                "linux-musl-x64");
            resolvedAlpine.Should().Be(Path.GetFullPath(muslPath));

            var resolvedMuslPortable = YaraXNativeLibrary.ResolveLibraryPath(
                configuredPath: null,
                tempRoot,
                "libyara_x_capi.so",
                "linux-musl-x64",
                "linux-musl-x64");
            resolvedMuslPortable.Should().Be(Path.GetFullPath(muslPath));

            var resolvedExplicitDir = YaraXNativeLibrary.ResolveLibraryPath(
                Path.GetDirectoryName(muslPath),
                tempRoot,
                "libyara_x_capi.so",
                "debian.12-x64",
                "linux-x64");
            resolvedExplicitDir.Should().Be(Path.GetFullPath(muslPath));
        }
        finally
        {
            if (Directory.Exists(tempRoot))
            {
                Directory.Delete(tempRoot, recursive: true);
            }
        }
    }

    [Fact]
    public void EnsureLoaded_LoadsBundledNativeLibraryForCurrentPlatform()
    {
        var loadedPath = YaraXNativeLibrary.EnsureLoaded();
        loadedPath.Should().NotBeNullOrWhiteSpace();
        Path.GetFileName(loadedPath).Should().Be(YaraXNativeLibrary.DefaultLibraryFileName);
        File.Exists(loadedPath).Should().BeTrue();
    }
}
