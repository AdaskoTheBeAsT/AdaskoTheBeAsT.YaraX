using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Threading.Tasks;
using AdaskoTheBeAsT.YaraX.Storage.Abstractions;
using AwesomeAssertions;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

#pragma warning disable SCS0001, SCS0018, SEC0031, SEC0032, SEC0112, SEC0116 // Unit tests manage isolated temp directories and local test junctions.

namespace AdaskoTheBeAsT.YaraX.Storage.FileSystem.Test;

public sealed class FileSystemPayloadStoreTests : IDisposable
{
    private readonly string _tempRoot;

    public FileSystemPayloadStoreTests()
    {
        _tempRoot = Path.Combine(Path.GetTempPath(), $"yarax-fsstore-test-{Guid.NewGuid():N}");
        Directory.CreateDirectory(_tempRoot);
    }

    public void Dispose()
    {
        if (Directory.Exists(_tempRoot))
        {
            try
            {
                Directory.Delete(_tempRoot, recursive: true);
            }
            catch (IOException ex)
            {
                _ = ex.Message;
            }
        }
    }

    [Fact]
    public async Task OpenReadAndGetMetadata_ValidNestedFile_ReturnsContentMetadataAndOptionalSha256Async()
    {
        var nestedDir = Path.Combine(_tempRoot, "tenant-a", "2026");
        Directory.CreateDirectory(nestedDir);
        var payload = Encoding.UTF8.GetBytes("hello-yarax-payload-bytes");
        var filePath = Path.Combine(nestedDir, "sample.bin");
        await File.WriteAllBytesAsync(filePath, payload, TestContext.Current.CancellationToken);

        var store = new FileSystemPayloadStore(
            new FileSystemPayloadStoreOptions
            {
                StoreName = "staging",
                RootDirectory = _tempRoot,
                ComputeSha256Metadata = true,
            });

        store.StoreName.Should().Be("staging");
        store.ReadMode.Should().Be(YaraXPayloadReadMode.StreamToSpool);

        var metadata = await store.GetMetadataAsync(
            "tenant-a/2026/sample.bin",
            TestContext.Current.CancellationToken);
        metadata.Length.Should().Be(payload.LongLength);
        metadata.Version.Should().NotBeNullOrWhiteSpace();
        metadata.ContentSha256.Should().Be(Convert.ToHexStringLower(SHA256.HashData(payload)));

        var (stream, openMetadata) = await store.OpenReadAsync(
            "tenant-a/2026/sample.bin",
            expectedVersion: metadata.Version,
            TestContext.Current.CancellationToken);
        await using (stream)
        {
            await using var ms = new MemoryStream();
            await stream.CopyToAsync(ms, TestContext.Current.CancellationToken);
            ms.ToArray().Should().Equal(payload);
            openMetadata.Should().Be(metadata);
        }
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData(".")]
    [InlineData("..")]
    [InlineData("../outside.bin")]
    [InlineData("sub/../../outside.bin")]
    [InlineData("sub/./file.bin")]
    [InlineData("/etc/passwd")]
    [InlineData("\\Windows\\System32\\cmd.exe")]
    [InlineData("C:\\Windows\\win.ini")]
    [InlineData("C:/Windows/win.ini")]
    [InlineData("sample.bin:ads")]
    [InlineData("\\\\server\\share\\file.bin")]
    [InlineData("dir//file.bin")]
    [InlineData("dir/file.bin/")]
    [InlineData("dir/file\0.bin")]
    [InlineData("dir/file\n.bin")]
    public Task GetMetadataAsync_RejectsInvalidOrTraversalObjectKeysAsync(string invalidKey)
    {
        var store = new FileSystemPayloadStore(
            new FileSystemPayloadStoreOptions
            {
                StoreName = "staging",
                RootDirectory = _tempRoot,
            });

        var act = () => store.GetMetadataAsync(invalidKey, TestContext.Current.CancellationToken);
        return act.Should().ThrowAsync<YaraXInvalidObjectKeyException>();
    }

    [Fact]
    public async Task GetMetadataAsync_RejectsOverlongKeyAndDirectoryTargetAndMissingFilesAsync()
    {
        var subDir = Path.Combine(_tempRoot, "folder-only");
        Directory.CreateDirectory(subDir);

        var store = new FileSystemPayloadStore(
            new FileSystemPayloadStoreOptions
            {
                StoreName = "staging",
                RootDirectory = _tempRoot,
            });

        var overlongKey = new string('a', 4097);
        var overlongAct = () => store.GetMetadataAsync(overlongKey, TestContext.Current.CancellationToken);
        await overlongAct.Should().ThrowAsync<YaraXInvalidObjectKeyException>();

        var dirAct = () => store.GetMetadataAsync("folder-only", TestContext.Current.CancellationToken);
        await dirAct.Should().ThrowAsync<YaraXInvalidObjectKeyException>();

        var missingFileAct = () => store.GetMetadataAsync("does-not-exist.bin", TestContext.Current.CancellationToken);
        await missingFileAct.Should().ThrowAsync<YaraXPayloadNotFoundException>();

        var missingDirAct = () => store.GetMetadataAsync("no-dir/file.bin", TestContext.Current.CancellationToken);
        await missingDirAct.Should().ThrowAsync<YaraXPayloadNotFoundException>();
    }

    [Fact]
    public async Task OpenReadAsync_WhenExpectedVersionMismatches_ThrowsVersionMismatchExceptionAsync()
    {
        var filePath = Path.Combine(_tempRoot, "pinned.bin");
        await File.WriteAllTextAsync(filePath, "initial-content", TestContext.Current.CancellationToken);

        var store = new FileSystemPayloadStore(
            new FileSystemPayloadStoreOptions
            {
                StoreName = "staging",
                RootDirectory = _tempRoot,
            });

        var act = () => store.OpenReadAsync(
            "pinned.bin",
            expectedVersion: "wrong-version",
            TestContext.Current.CancellationToken);
        var exception = await act.Should().ThrowAsync<YaraXPayloadVersionMismatchException>();
        exception.Which.StoreName.Should().Be("staging");
        exception.Which.ObjectKey.Should().Be("pinned.bin");
        exception.Which.ExpectedVersion.Should().Be("wrong-version");
        exception.Which.ActualVersion.Should().NotBeNullOrWhiteSpace();
    }

    [Fact]
    public async Task TryResolveTrustedLocalPath_RespectsConfiguredReadModeAsync()
    {
        var filePath = Path.Combine(_tempRoot, "direct.bin");
        await File.WriteAllBytesAsync(filePath, [1, 2, 3, 4], TestContext.Current.CancellationToken);

        var spoolStore = new FileSystemPayloadStore(
            new FileSystemPayloadStoreOptions
            {
                StoreName = "spool",
                RootDirectory = _tempRoot,
                ReadMode = YaraXPayloadReadMode.StreamToSpool,
            });
        spoolStore.TryResolveTrustedLocalPath("direct.bin", out var spoolPath).Should().BeFalse();
        spoolPath.Should().BeEmpty();

        var mmapStore = new FileSystemPayloadStore(
            new FileSystemPayloadStoreOptions
            {
                StoreName = "mmap",
                RootDirectory = _tempRoot,
                ReadMode = YaraXPayloadReadMode.DirectLocalFileMmap,
            });
        mmapStore.TryResolveTrustedLocalPath("direct.bin", out var directPath).Should().BeTrue();
        directPath.Should().Be(Path.GetFullPath(filePath));
        mmapStore.TryResolveTrustedLocalPath("../outside.bin", out var invalidPath).Should().BeFalse();
        invalidPath.Should().BeEmpty();
        mmapStore.TryResolveTrustedLocalPath("missing.bin", out var missingPath).Should().BeFalse();
        missingPath.Should().BeEmpty();
    }

    [Fact]
    public async Task GetMetadataAsync_RejectsDirectoryJunctionOrSymlinkEscapeAsync()
    {
        var outsideDir = Path.Combine(Path.GetTempPath(), $"yarax-outside-{Guid.NewGuid():N}");
        Directory.CreateDirectory(outsideDir);
        var linkPath = Path.Combine(_tempRoot, "linked-dir");
        try
        {
            await File.WriteAllTextAsync(
                Path.Combine(outsideDir, "secret.txt"),
                "secret-data",
                TestContext.Current.CancellationToken);

            var linkCreated = TryCreateDirectoryLink(linkPath, outsideDir);
            if (!linkCreated)
            {
                return;
            }

            var store = new FileSystemPayloadStore(
                new FileSystemPayloadStoreOptions
                {
                    StoreName = "staging",
                    RootDirectory = _tempRoot,
                });

            var act = () => store.GetMetadataAsync("linked-dir/secret.txt", TestContext.Current.CancellationToken);
            await act.Should().ThrowAsync<YaraXInvalidObjectKeyException>();
        }
        finally
        {
            if (Directory.Exists(linkPath))
            {
                Directory.Delete(linkPath, recursive: false);
            }

            if (Directory.Exists(outsideDir))
            {
                Directory.Delete(outsideDir, recursive: true);
            }
        }
    }

    [Fact]
    public void AddYaraXFileSystemPayloadStores_BindsConfigurationAndResolvesCaseInsensitively()
    {
        var config = new ConfigurationBuilder()
            .AddInMemoryCollection(
                new Dictionary<string, string?>(StringComparer.Ordinal)
                {
                    ["YaraXPayloadStores:FileSystem:0:StoreName"] = "StagingMount",
                    ["YaraXPayloadStores:FileSystem:0:RootDirectory"] = _tempRoot,
                    ["YaraXPayloadStores:FileSystem:0:ReadMode"] = nameof(YaraXPayloadReadMode.DirectLocalFileMmap),
                })
            .Build();

        var services = new ServiceCollection();
        services.AddYaraXFileSystemPayloadStores(config);

        using var provider = services.BuildServiceProvider();
        var resolver = provider.GetRequiredService<IYaraXPayloadStoreResolver>();
        resolver.StoreNames.Should().ContainSingle().Which.Should().Be("StagingMount");

        var store = resolver.GetRequiredStore("stagingmount");
        store.StoreName.Should().Be("StagingMount");
        store.ReadMode.Should().Be(YaraXPayloadReadMode.DirectLocalFileMmap);

        var unknownAct = () => resolver.GetRequiredStore("non-existent");
        unknownAct.Should().Throw<YaraXStoreNotFoundException>();
    }

    private static bool TryCreateDirectoryLink(
        string linkPath,
        string targetDir)
    {
        if (OperatingSystem.IsWindows())
        {
            using var process = Process.Start(
                new ProcessStartInfo
                {
                    FileName = "cmd.exe",
                    Arguments = $"/c mklink /J \"{linkPath}\" \"{targetDir}\"",
                    UseShellExecute = false,
                    CreateNoWindow = true,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                });
            if (process is null)
            {
                return false;
            }

            process.WaitForExit(5000);
            return process.ExitCode == 0 && Directory.Exists(linkPath);
        }

        try
        {
            Directory.CreateSymbolicLink(linkPath, targetDir);
            return true;
        }
        catch (UnauthorizedAccessException)
        {
            return false;
        }
        catch (IOException)
        {
            return false;
        }
    }
}
