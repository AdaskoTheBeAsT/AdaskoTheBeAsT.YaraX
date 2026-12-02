using System;
using System.IO;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using AdaskoTheBeAsT.YaraX.Contracts;
using AdaskoTheBeAsT.YaraX.Interop;
using AdaskoTheBeAsT.YaraX.Storage.Abstractions;
using AwesomeAssertions;
using Moq;
using Xunit;

#pragma warning disable SCS0018, SEC0112, SEC0116 // Unit tests manage isolated temp directories under Path.GetTempPath().

namespace AdaskoTheBeAsT.YaraX.Storage.FileSystem.Test;

public sealed class YaraXReferenceScannerServiceTests : IDisposable
{
    private readonly string _tempRoot;

    public YaraXReferenceScannerServiceTests()
    {
        _tempRoot = Path.Combine(Path.GetTempPath(), $"yarax-refsvc-test-{Guid.NewGuid():N}");
        Directory.CreateDirectory(_tempRoot);
    }

    public void Dispose()
    {
        if (Directory.Exists(_tempRoot))
        {
            Directory.Delete(_tempRoot, recursive: true);
        }
    }

    [Fact]
    public async Task ScanReferenceAsync_StreamToSpoolStore_StreamsIntoScannerAndReturnsEnvelopeAsync()
    {
        var payload = Encoding.UTF8.GetBytes("stream-to-spool-content");
        await File.WriteAllBytesAsync(
            Path.Combine(_tempRoot, "doc.bin"),
            payload,
            TestContext.Current.CancellationToken);

        var store = new FileSystemPayloadStore(
            new FileSystemPayloadStoreOptions
            {
                StoreName = "staging",
                RootDirectory = _tempRoot,
                ReadMode = YaraXPayloadReadMode.StreamToSpool,
            });

        byte[]? captured = null;
        var scannerMock = new Mock<IYaraXScannerService>(MockBehavior.Strict);
        scannerMock.Setup(s => s.MaximumFileBytes).Returns(1024 * 1024);
        scannerMock.Setup(s => s.GetRulesStatus())
            .Returns(
                new YaraXRulesStatus
                {
                    Version = 42,
                });
        scannerMock
            .Setup(s => s.ScanStreamAsync(
                It.IsAny<Stream>(),
                payload.LongLength,
                It.IsAny<YaraXScanOptions?>(),
                It.IsAny<CancellationToken>()))
            .Returns((
                    Stream stream,
                    long? _,
                    YaraXScanOptions? _,
                    CancellationToken ct) =>
                CaptureAndScanAsync(stream, bytes => captured = bytes, ct));

        var sut = new YaraXReferenceScannerService(
            new YaraXPayloadStoreResolver([store]),
            scannerMock.Object);

        var result = await sut.ScanReferenceAsync(
            new YaraXScanReferenceRequest
            {
                StoreName = "staging",
                ObjectKey = "doc.bin",
            },
            TestContext.Current.CancellationToken);

        captured.Should().Equal(payload);
        result.StoreName.Should().Be("staging");
        result.ObjectKey.Should().Be("doc.bin");
        result.RulesVersion.Should().Be(42);
        result.ScannedVersion.Should().NotBeNullOrWhiteSpace();
        result.ScanResult.ScannedBytes.Should().Be(payload.LongLength);
    }

    [Fact]
    public async Task ScanReferenceAsync_DirectLocalFileMmap_CallsScanFileAsyncAndDetectsMidScanMutationAsync()
    {
        var filePath = Path.Combine(_tempRoot, "direct.bin");
        await File.WriteAllBytesAsync(filePath, [1, 2, 3, 4, 5], TestContext.Current.CancellationToken);

        var store = new FileSystemPayloadStore(
            new FileSystemPayloadStoreOptions
            {
                StoreName = "sidecar",
                RootDirectory = _tempRoot,
                ReadMode = YaraXPayloadReadMode.DirectLocalFileMmap,
            });
        var initialMeta = await store.GetMetadataAsync("direct.bin", TestContext.Current.CancellationToken);

        var scannerMock = new Mock<IYaraXScannerService>(MockBehavior.Strict);
        scannerMock.Setup(s => s.MaximumFileBytes).Returns(1024);
        scannerMock.Setup(s => s.GetRulesStatus())
            .Returns(
                new YaraXRulesStatus
                {
                    Version = 99,
                });
        scannerMock
            .Setup(s => s.ScanFileAsync(
                Path.GetFullPath(filePath),
                It.IsAny<YaraXScanOptions?>(),
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(
                new YaraXScanResult
                {
                    ScannedBytes = 5,
                });

        var sut = new YaraXReferenceScannerService(
            new YaraXPayloadStoreResolver([store]),
            scannerMock.Object);

        var okResult = await sut.ScanReferenceAsync(
            new YaraXScanReferenceRequest
            {
                StoreName = "sidecar",
                ObjectKey = "direct.bin",
                ExpectedVersion = initialMeta.Version,
                ExpectedLength = 5,
            },
            TestContext.Current.CancellationToken);

        okResult.ScannedVersion.Should().Be(initialMeta.Version);
        okResult.RulesVersion.Should().Be(99);
        scannerMock.Verify(
            s => s.ScanFileAsync(Path.GetFullPath(filePath), options: null, It.IsAny<CancellationToken>()),
            Times.Once);

        // Simulate mid-scan mutation (TOCTOU) when file changes while ScanFileAsync runs.
        var mutatingScanner = new Mock<IYaraXScannerService>(MockBehavior.Strict);
        mutatingScanner.Setup(s => s.MaximumFileBytes).Returns(1024);
        mutatingScanner
            .Setup(s => s.ScanFileAsync(
                Path.GetFullPath(filePath),
                It.IsAny<YaraXScanOptions?>(),
                It.IsAny<CancellationToken>()))
            .Returns((
                string path,
                YaraXScanOptions? _,
                CancellationToken ct) => MutateAndReturnAsync(path, ct));

        var mutatingSut = new YaraXReferenceScannerService(
            new YaraXPayloadStoreResolver([store]),
            mutatingScanner.Object);

        var act = () => mutatingSut.ScanReferenceAsync(
            new YaraXScanReferenceRequest
            {
                StoreName = "sidecar",
                ObjectKey = "direct.bin",
                ExpectedVersion = initialMeta.Version,
            },
            TestContext.Current.CancellationToken);

        await act.Should().ThrowAsync<YaraXPayloadVersionMismatchException>();
    }

    [Fact]
    public async Task ScanReferenceAsync_EnforcesMaxFileBytesAndExpectedLengthAndValidationAsync()
    {
        var filePath = Path.Combine(_tempRoot, "big.bin");
        await File.WriteAllBytesAsync(filePath, new byte[64], TestContext.Current.CancellationToken);

        var store = new FileSystemPayloadStore(
            new FileSystemPayloadStoreOptions
            {
                StoreName = "staging",
                RootDirectory = _tempRoot,
            });

        var smallScanner = new Mock<IYaraXScannerService>(MockBehavior.Strict);
        smallScanner.Setup(s => s.MaximumFileBytes).Returns(32);

        var smallLimitSut = new YaraXReferenceScannerService(
            new YaraXPayloadStoreResolver([store]),
            smallScanner.Object);

        var tooLargeAct = () => smallLimitSut.ScanReferenceAsync(
            new YaraXScanReferenceRequest
            {
                StoreName = "staging",
                ObjectKey = "big.bin",
            },
            TestContext.Current.CancellationToken);
        await tooLargeAct.Should().ThrowAsync<YaraXPayloadTooLargeException>();

        var okScanner = new Mock<IYaraXScannerService>(MockBehavior.Strict);
        okScanner.Setup(s => s.MaximumFileBytes).Returns(1024);
        var okLimitSut = new YaraXReferenceScannerService(
            new YaraXPayloadStoreResolver([store]),
            okScanner.Object);

        var mismatchLenAct = () => okLimitSut.ScanReferenceAsync(
            new YaraXScanReferenceRequest
            {
                StoreName = "staging",
                ObjectKey = "big.bin",
                ExpectedLength = 10,
            },
            TestContext.Current.CancellationToken);
        await mismatchLenAct.Should().ThrowAsync<InvalidDataException>();

        var negLenAct = () => okLimitSut.ScanReferenceAsync(
            new YaraXScanReferenceRequest
            {
                StoreName = "staging",
                ObjectKey = "big.bin",
                ExpectedLength = -1,
            },
            TestContext.Current.CancellationToken);
        await negLenAct.Should().ThrowAsync<InvalidDataException>();

        var emptyStoreAct = () => okLimitSut.ScanReferenceAsync(
            new YaraXScanReferenceRequest
            {
                StoreName = string.Empty,
                ObjectKey = "big.bin",
            },
            TestContext.Current.CancellationToken);
        await emptyStoreAct.Should().ThrowAsync<YaraXStoreNotFoundException>();

        var emptyKeyAct = () => okLimitSut.ScanReferenceAsync(
            new YaraXScanReferenceRequest
            {
                StoreName = "staging",
                ObjectKey = string.Empty,
            },
            TestContext.Current.CancellationToken);
        await emptyKeyAct.Should().ThrowAsync<YaraXInvalidObjectKeyException>();
    }

    [Fact]
    public void YaraXPayloadStoreResolver_RejectsDuplicateStoreNames()
    {
        var first = new FileSystemPayloadStore(
            new FileSystemPayloadStoreOptions
            {
                StoreName = "dup",
                RootDirectory = _tempRoot,
            });
        var second = new FileSystemPayloadStore(
            new FileSystemPayloadStoreOptions
            {
                StoreName = "DUP",
                RootDirectory = _tempRoot,
            });

        var act = () => new YaraXPayloadStoreResolver([first, second]);
        act.Should().Throw<InvalidOperationException>();
    }

    private static async Task<YaraXScanResult> CaptureAndScanAsync(
        Stream stream,
        Action<byte[]> onCaptured,
        CancellationToken ct)
    {
        await using var ms = new MemoryStream();
        await stream.CopyToAsync(ms, ct);
        var data = ms.ToArray();
        onCaptured?.Invoke(data);
        return new YaraXScanResult
        {
            ScannedBytes = data.LongLength,
        };
    }

    private static async Task<YaraXScanResult> MutateAndReturnAsync(
        string path,
        CancellationToken ct)
    {
        await File.WriteAllBytesAsync(path, [9, 8, 7, 6, 5, 4, 3], ct);
        return new YaraXScanResult
        {
            ScannedBytes = 5,
        };
    }
}
