using System;
using System.IO;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using AdaskoTheBeAsT.Interop.Execution;
using AdaskoTheBeAsT.YaraX.Contracts;
using AwesomeAssertions;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

#pragma warning disable SCS0018, SEC0116 // Unit tests create isolated temporary files under Path.GetTempPath().

namespace AdaskoTheBeAsT.YaraX.Interop.Test;

public sealed class YaraXScannerSessionTests
{
    private const string SampleRule = """
                                      rule session_affinity_rule : affinity
                                      {
                                          strings:
                                              $marker = "SESSION-AFFINITY-MARKER"
                                          condition:
                                              $marker
                                      }
                                      """;

    [Fact]
    public void YaraXScannerSession_EnforcesThreadAffinity()
    {
        using var rules = YaraXRules.Compile(SampleRule);
        var config = new YaraXConfiguration
        {
            AllowEmptyRules = true,
        };
        using var session = new YaraXScannerSession(rules, config);

        session.ScanBytes("SESSION-AFFINITY-MARKER"u8, cancellationToken: TestContext.Current.CancellationToken)
            .IsMatch.Should()
            .BeTrue();

        Exception? captured = null;
        var otherThread = new Thread(() =>
        {
            try
            {
                _ = session.ScanBytes("SESSION-AFFINITY-MARKER"u8, cancellationToken: CancellationToken.None);
            }
            catch (Exception ex)
            {
                captured = ex;
            }
        });
        otherThread.Start();
        otherThread.Join();

        captured.Should().BeOfType<InvalidOperationException>();
    }

    [Fact]
    public async Task ScanFileAsync_RechecksFileLengthOnWorkerWhenResizedWhileQueuedAsync()
    {
        var ct = TestContext.Current.CancellationToken;
        var tempDir = Path.Combine(Path.GetTempPath(), $"yarax-scanfile-resized-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            var filePath = Path.Combine(tempDir, "target.bin");
            await File.WriteAllBytesAsync(filePath, "short"u8.ToArray(), ct);

            await using var provider = BuildSingleWorkerServiceProvider(
                tempDir,
                maxFileBytes: 64,
                maxInMemoryScanBytes: 16);
            var dispatcher = provider.GetRequiredService<IExecutionDispatcher<YaraXScannerSession>>();
            await dispatcher.InitializeAsync(ct);
            var scannerService = provider.GetRequiredService<IYaraXScannerService>();

            using var workerEntered = new ManualResetEventSlim();
            using var releaseWorker = new ManualResetEventSlim();
            var blocker = dispatcher.ExecuteValueAsync(
                (
                    _,
                    _) =>
                {
                    workerEntered.Set();
                    releaseWorker.Wait(ct);
                    return 0;
                },
                TimeSpan.FromSeconds(10),
                ct);
            workerEntered.Wait(ct);

            var scanTask = scannerService.ScanFileAsync(filePath, cancellationToken: ct);
            scanTask.IsCompleted.Should().BeFalse();

            var updatedBytes = Encoding.UTF8.GetBytes("prefix-SESSION-AFFINITY-MARKER-suffix");
            await File.WriteAllBytesAsync(filePath, updatedBytes, ct);

            releaseWorker.Set();
            await blocker;

            var result = await scanTask;
            result.IsMatch.Should().BeTrue();
            result.ScannedBytes.Should().Be(updatedBytes.Length);
        }
        finally
        {
            Directory.Delete(tempDir, recursive: true);
        }
    }

    [Fact]
    public async Task ScanFileAsync_RejectsFileThatGrowsBeyondMaxFileBytesWhileQueuedAsync()
    {
        var ct = TestContext.Current.CancellationToken;
        var tempDir = Path.Combine(Path.GetTempPath(), $"yarax-scanfile-oversized-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            const long maxFileBytes = 64;
            var filePath = Path.Combine(tempDir, "target.bin");
            await File.WriteAllBytesAsync(filePath, "small"u8.ToArray(), ct);

            await using var provider = BuildSingleWorkerServiceProvider(
                tempDir,
                maxFileBytes,
                maxInMemoryScanBytes: 16);
            var dispatcher = provider.GetRequiredService<IExecutionDispatcher<YaraXScannerSession>>();
            await dispatcher.InitializeAsync(ct);
            var scannerService = provider.GetRequiredService<IYaraXScannerService>();

            using var workerEntered = new ManualResetEventSlim();
            using var releaseWorker = new ManualResetEventSlim();
            var blocker = dispatcher.ExecuteValueAsync(
                (
                    _,
                    _) =>
                {
                    workerEntered.Set();
                    releaseWorker.Wait(ct);
                    return 0;
                },
                TimeSpan.FromSeconds(10),
                ct);
            workerEntered.Wait(ct);

            var scanTask = scannerService.ScanFileAsync(filePath, cancellationToken: ct);
            scanTask.IsCompleted.Should().BeFalse();

            var oversizedBytes = new byte[maxFileBytes + 32];
            await File.WriteAllBytesAsync(filePath, oversizedBytes, ct);

            releaseWorker.Set();
            await blocker;

            YaraXPayloadTooLargeException? caught = null;
            try
            {
                _ = await scanTask;
            }
            catch (YaraXPayloadTooLargeException ex)
            {
                caught = ex;
            }

            caught.Should().NotBeNull();
            caught.MaximumBytes.Should().Be(maxFileBytes);
            caught.ActualBytes.Should().Be(oversizedBytes.Length);
        }
        finally
        {
            Directory.Delete(tempDir, recursive: true);
        }
    }

    [Fact]
    public async Task ScanFileAsync_ThrowsFileNotFoundWhenDeletedWhileQueuedAsync()
    {
        var ct = TestContext.Current.CancellationToken;
        var tempDir = Path.Combine(Path.GetTempPath(), $"yarax-scanfile-deleted-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            var filePath = Path.Combine(tempDir, "target.bin");
            await File.WriteAllBytesAsync(filePath, "small"u8.ToArray(), ct);

            await using var provider = BuildSingleWorkerServiceProvider(
                tempDir,
                maxFileBytes: 64,
                maxInMemoryScanBytes: 16);
            var dispatcher = provider.GetRequiredService<IExecutionDispatcher<YaraXScannerSession>>();
            await dispatcher.InitializeAsync(ct);
            var scannerService = provider.GetRequiredService<IYaraXScannerService>();

            using var workerEntered = new ManualResetEventSlim();
            using var releaseWorker = new ManualResetEventSlim();
            var blocker = dispatcher.ExecuteValueAsync(
                (
                    _,
                    _) =>
                {
                    workerEntered.Set();
                    releaseWorker.Wait(ct);
                    return 0;
                },
                TimeSpan.FromSeconds(10),
                ct);
            workerEntered.Wait(ct);

            var scanTask = scannerService.ScanFileAsync(filePath, cancellationToken: ct);
            scanTask.IsCompleted.Should().BeFalse();

            File.Delete(filePath);

            releaseWorker.Set();
            await blocker;

            FileNotFoundException? caught = null;
            try
            {
                _ = await scanTask;
            }
            catch (FileNotFoundException ex)
            {
                caught = ex;
            }

            caught.Should().NotBeNull();
        }
        finally
        {
            Directory.Delete(tempDir, recursive: true);
        }
    }

    [Fact]
    public async Task ScanStreamAsync_SpoolPathUsesKnownSpoolLengthAndMatchesAsync()
    {
        var ct = TestContext.Current.CancellationToken;
        var tempDir = Path.Combine(Path.GetTempPath(), $"yarax-spool-scan-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            await using var provider = BuildSingleWorkerServiceProvider(
                tempDir,
                maxFileBytes: 128,
                maxInMemoryScanBytes: 8);
            var dispatcher = provider.GetRequiredService<IExecutionDispatcher<YaraXScannerSession>>();
            await dispatcher.InitializeAsync(ct);
            var scannerService = provider.GetRequiredService<IYaraXScannerService>();

            var payload = Encoding.UTF8.GetBytes("spooled-SESSION-AFFINITY-MARKER-payload");
            await using var stream = new MemoryStream(payload);

            var result = await scannerService.ScanStreamAsync(stream, cancellationToken: ct);
            result.IsMatch.Should().BeTrue();
            result.ScannedBytes.Should().Be(payload.Length);
        }
        finally
        {
            Directory.Delete(tempDir, recursive: true);
        }
    }

    private static ServiceProvider BuildSingleWorkerServiceProvider(
        string tempDir,
        long maxFileBytes,
        int maxInMemoryScanBytes)
    {
        var services = new ServiceCollection();
        services.AddYaraXInterop(config =>
        {
            config.WorkerCount = 1;
            config.TempDirectory = tempDir;
            config.MaxFileBytes = maxFileBytes;
            config.MaxInMemoryScanBytes = maxInMemoryScanBytes;
            config.RuleSources.Add(SampleRule);
        });
        return services.BuildServiceProvider();
    }
}
