using System;
using System.Buffers;
using System.Diagnostics;
using System.Diagnostics.CodeAnalysis;
using System.Globalization;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using AdaskoTheBeAsT.Interop.Execution;
using AdaskoTheBeAsT.YaraX.Contracts;
using Microsoft.Extensions.Options;

namespace AdaskoTheBeAsT.YaraX.Interop;

public sealed class YaraXScannerService : IYaraXScannerService
{
    private const int StreamCopyBufferSize = 128 * 1024;

    private readonly IExecutionDispatcher<YaraXScannerSession> _dispatcher;
    private readonly IYaraXRulesProvider _rulesProvider;
    private readonly IOptions<YaraXConfiguration> _configuration;
    private readonly YaraXSpoolAdmissionGate _spoolGate;

    public YaraXScannerService(
        IExecutionDispatcher<YaraXScannerSession> dispatcher,
        IYaraXRulesProvider rulesProvider,
        IOptions<YaraXConfiguration> configuration)
        : this(dispatcher, rulesProvider, configuration, new YaraXSpoolAdmissionGate(configuration))
    {
    }

    internal YaraXScannerService(
        IExecutionDispatcher<YaraXScannerSession> dispatcher,
        IYaraXRulesProvider rulesProvider,
        IOptions<YaraXConfiguration> configuration,
        YaraXSpoolAdmissionGate spoolGate)
    {
        ArgumentNullException.ThrowIfNull(dispatcher);
        ArgumentNullException.ThrowIfNull(rulesProvider);
        ArgumentNullException.ThrowIfNull(configuration);
        ArgumentNullException.ThrowIfNull(spoolGate);

        _dispatcher = dispatcher;
        _rulesProvider = rulesProvider;
        _configuration = configuration;
        _spoolGate = spoolGate;
    }

    public long MaximumFileBytes => _configuration.Value.MaxFileBytes;

    public YaraXRulesInfo GetRulesInfo() => _rulesProvider.GetRulesInfo();

    public YaraXRulesStatus GetRulesStatus() => _rulesProvider.GetRulesStatus();

    public YaraXRulesStatus ReloadRules() => _rulesProvider.Reload();

    public async Task<YaraXScanResult> ScanBytesAsync(
        ReadOnlyMemory<byte> data,
        YaraXScanOptions? options = null,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var startTimestamp = Stopwatch.GetTimestamp();
        using var activity = YaraXTelemetry.StartScanActivity(
            "yarax.scan.bytes",
            _rulesProvider.CurrentVersion,
            data.Length);

        try
        {
            var config = _configuration.Value;
            if (data.Length > config.MaxFileBytes)
            {
                throw new YaraXPayloadTooLargeException(config.MaxFileBytes, data.Length);
            }

            if (options is not null)
            {
                YaraXScanner.ValidateScanOptions(options);
            }

            var result = await _dispatcher.ExecuteValueAsync(
                    (
                        session,
                        token) => session.ScanBytes(data.Span, options, token),
                    TimeSpan.FromSeconds(config.DefaultExecutionTimeoutSeconds),
                    cancellationToken)
                .ConfigureAwait(false);

            YaraXTelemetry.RecordScanSuccess(
                activity,
                result.ScannedBytes,
                Stopwatch.GetElapsedTime(startTimestamp).TotalMilliseconds,
                result.IsMatch,
                result.Matches.Count);
            return result;
        }
        catch (Exception ex)
        {
            YaraXTelemetry.RecordScanFailure(
                activity,
                ex,
                Stopwatch.GetElapsedTime(startTimestamp).TotalMilliseconds,
                data.Length);
            throw;
        }
    }

    [SuppressMessage(
        "Security",
        "SCS0018:Potential Path Traversal vulnerability",
        Justification = "Caller supplies target file path to scan explicitly.")]
    public async Task<YaraXScanResult> ScanFileAsync(
        string filePath,
        YaraXScanOptions? options = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(filePath);
        cancellationToken.ThrowIfCancellationRequested();

        var startTimestamp = Stopwatch.GetTimestamp();
        using var activity = YaraXTelemetry.StartScanActivity(
            "yarax.scan.file",
            _rulesProvider.CurrentVersion);

        long? knownLength = null;
        try
        {
            if (options is not null)
            {
                YaraXScanner.ValidateScanOptions(options);
            }

            var config = _configuration.Value;
            var fullPath = Path.GetFullPath(filePath);
            var info = new FileInfo(fullPath);
            if (!info.Exists)
            {
                throw new FileNotFoundException($"File to scan '{fullPath}' was not found.", fullPath);
            }

            var fileLength = info.Length;
            knownLength = fileLength;
            if (fileLength > config.MaxFileBytes)
            {
                throw new YaraXPayloadTooLargeException(config.MaxFileBytes, fileLength);
            }

            var result = await _dispatcher.ExecuteValueAsync(
                    (
                        session,
                        token) => session.ScanValidatedFile(fullPath, options, token),
                    TimeSpan.FromSeconds(config.DefaultExecutionTimeoutSeconds),
                    cancellationToken)
                .ConfigureAwait(false);

            YaraXTelemetry.RecordScanSuccess(
                activity,
                result.ScannedBytes,
                Stopwatch.GetElapsedTime(startTimestamp).TotalMilliseconds,
                result.IsMatch,
                result.Matches.Count);
            return result;
        }
        catch (Exception ex)
        {
            var failedLength = ex is YaraXPayloadTooLargeException tooLarge
                ? tooLarge.ActualBytes
                : knownLength;
            YaraXTelemetry.RecordScanFailure(
                activity,
                ex,
                Stopwatch.GetElapsedTime(startTimestamp).TotalMilliseconds,
                failedLength);
            throw;
        }
    }

    public async Task<YaraXScanResult> ScanStreamAsync(
        Stream source,
        long? expectedLength = null,
        YaraXScanOptions? options = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(source);
        cancellationToken.ThrowIfCancellationRequested();

        var startTimestamp = Stopwatch.GetTimestamp();
        using var activity = YaraXTelemetry.StartScanActivity(
            "yarax.scan.stream",
            _rulesProvider.CurrentVersion,
            expectedLength);

        try
        {
            if (options is not null)
            {
                YaraXScanner.ValidateScanOptions(options);
            }

            var config = _configuration.Value;
            ValidateExpectedLength(expectedLength, config.MaxFileBytes);

            if (expectedLength is 0)
            {
                return await ScanEmptyStreamAsync(source, config, options, activity, startTimestamp, cancellationToken)
                    .ConfigureAwait(false);
            }

            var reservationBytes = expectedLength ?? config.MaxFileBytes;
            using var lease = _spoolGate.Acquire(reservationBytes);

            var payload = await ReadStreamPayloadAsync(source, expectedLength, config, _spoolGate, cancellationToken)
                .ConfigureAwait(false);
            try
            {
                var result = await ExecuteScannedPayloadAsync(payload, config, options, cancellationToken)
                    .ConfigureAwait(false);
                YaraXTelemetry.RecordScanSuccess(
                    activity,
                    result.ScannedBytes,
                    Stopwatch.GetElapsedTime(startTimestamp).TotalMilliseconds,
                    result.IsMatch,
                    result.Matches.Count);
                return result;
            }
            finally
            {
                DeleteSpoolFileQuietly(payload.TempFilePath, _spoolGate);
            }
        }
        catch (Exception ex)
        {
            YaraXTelemetry.RecordScanFailure(
                activity,
                ex,
                Stopwatch.GetElapsedTime(startTimestamp).TotalMilliseconds,
                expectedLength);
            throw;
        }
    }

    internal static ReadOnlyMemory<byte> ExtractMemoryBuffer(MemoryStream memory)
    {
        if (memory.Length == 0)
        {
            return ReadOnlyMemory<byte>.Empty;
        }

        if (memory.TryGetBuffer(out var segment))
        {
            return segment.AsMemory();
        }

        return memory.ToArray();
    }

    [SuppressMessage(
        "Security",
        "SCS0018:Potential Path Traversal vulnerability",
        Justification = "Deletes only the private GUID spool file created in CreateSpoolFile.")]
    [SuppressMessage(
        "Security",
        "SEC0116:Unvalidated file paths are passed to a file write API",
        Justification = "Deletes only the private GUID spool file created in CreateSpoolFile.")]
    internal static void DeleteSpoolFileQuietly(
        string? tempFilePath,
        YaraXSpoolAdmissionGate spoolGate)
    {
        if (string.IsNullOrWhiteSpace(tempFilePath))
        {
            return;
        }

        try
        {
            if (File.Exists(tempFilePath))
            {
                File.Delete(tempFilePath);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            Trace.TraceWarning($"Failed to delete temporary YARA spool file '{tempFilePath}': {ex.Message}");
        }
        finally
        {
            spoolGate.UnregisterActiveFile(tempFilePath);
        }
    }

    private static void ValidateExpectedLength(
        long? expectedLength,
        long maxFileBytes)
    {
        if (!expectedLength.HasValue)
        {
            return;
        }

        ArgumentOutOfRangeException.ThrowIfNegative(expectedLength.Value);
        if (expectedLength.Value > maxFileBytes)
        {
            throw new YaraXPayloadTooLargeException(maxFileBytes, expectedLength.Value);
        }
    }

    private static async Task<(ReadOnlyMemory<byte> InMemoryData, string? TempFilePath, long FileLength)>
        ReadStreamPayloadAsync(
            Stream source,
            long? expectedLength,
            YaraXConfiguration config,
            YaraXSpoolAdmissionGate spoolGate,
            CancellationToken cancellationToken)
    {
        var inMemoryLimit = (int)Math.Min(config.MaxInMemoryScanBytes, config.MaxFileBytes);

        // When Content-Length is already known to exceed the in-memory cap, stream directly
        // to the temp spool file from byte 0 to avoid LOH doubling and double copying.
        if (expectedLength > inMemoryLimit)
        {
            var directPath = await ReadDirectlyToSpoolFileAsync(
                    source,
                    expectedLength.Value,
                    config,
                    spoolGate,
                    cancellationToken)
                .ConfigureAwait(false);
            return (ReadOnlyMemory<byte>.Empty, directPath, expectedLength.Value);
        }

        var initialCapacity = expectedLength.HasValue
            ? (int)expectedLength.Value
            : 0;

        var memory = new MemoryStream(initialCapacity);
        await using (memory.ConfigureAwait(false))
        {
            return await ReadIntoMemoryOrSpoolAsync(
                    source,
                    memory,
                    inMemoryLimit,
                    expectedLength,
                    config,
                    spoolGate,
                    cancellationToken)
                .ConfigureAwait(false);
        }
    }

    private static async Task<string> ReadDirectlyToSpoolFileAsync(
        Stream source,
        long expectedLength,
        YaraXConfiguration config,
        YaraXSpoolAdmissionGate spoolGate,
        CancellationToken cancellationToken)
    {
        var (tempFilePath, tempFile) = CreateSpoolFile(config.TempDirectory, spoolGate);
        var rented = ArrayPool<byte>.Shared.Rent(StreamCopyBufferSize);
        long totalRead = 0;

        try
        {
            await using (tempFile.ConfigureAwait(false))
            {
                while (true)
                {
                    var read = await source.ReadAsync(rented.AsMemory(0, StreamCopyBufferSize), cancellationToken)
                        .ConfigureAwait(false);
                    if (read == 0)
                    {
                        break;
                    }

                    totalRead += read;
                    EnsureWithinLimits(totalRead, expectedLength, config.MaxFileBytes);
                    await tempFile.WriteAsync(rented.AsMemory(0, read), cancellationToken).ConfigureAwait(false);
                }

                EnsureExactLength(totalRead, expectedLength);
                await tempFile.FlushAsync(cancellationToken).ConfigureAwait(false);
            }

            return tempFilePath;
        }
        catch
        {
            DeleteSpoolFileQuietly(tempFilePath, spoolGate);
            throw;
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(rented, clearArray: true);
        }
    }

    private static async Task<(ReadOnlyMemory<byte> InMemoryData, string? TempFilePath, long FileLength)>
        ReadIntoMemoryOrSpoolAsync(
            Stream source,
            MemoryStream memory,
            int inMemoryLimit,
            long? expectedLength,
            YaraXConfiguration config,
            YaraXSpoolAdmissionGate spoolGate,
            CancellationToken cancellationToken)
    {
        string? tempFilePath = null;
        FileStream? tempFile = null;
        var rented = ArrayPool<byte>.Shared.Rent(StreamCopyBufferSize);
        long totalRead = 0;

        try
        {
            while (true)
            {
                var read = await source.ReadAsync(rented.AsMemory(0, StreamCopyBufferSize), cancellationToken)
                    .ConfigureAwait(false);
                if (read == 0)
                {
                    break;
                }

                totalRead += read;
                EnsureWithinLimits(totalRead, expectedLength, config.MaxFileBytes);
                (tempFilePath, tempFile) = await WriteChunkAsync(
                        memory,
                        tempFilePath,
                        tempFile,
                        rented.AsMemory(0, read),
                        totalRead,
                        inMemoryLimit,
                        config.TempDirectory,
                        spoolGate,
                        cancellationToken)
                    .ConfigureAwait(false);
            }

            EnsureExactLength(totalRead, expectedLength);

            if (tempFile is not null)
            {
                await tempFile.FlushAsync(cancellationToken).ConfigureAwait(false);
                await tempFile.DisposeAsync().ConfigureAwait(false);
                tempFile = null;
                return (ReadOnlyMemory<byte>.Empty, tempFilePath, totalRead);
            }

            return (ExtractMemoryBuffer(memory), null, 0);
        }
        catch
        {
            if (tempFile is not null)
            {
                await tempFile.DisposeAsync().ConfigureAwait(false);
            }

            DeleteSpoolFileQuietly(tempFilePath, spoolGate);
            throw;
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(rented, clearArray: true);
        }
    }

#pragma warning disable S107 // Internal streaming helper passes chunk and spool state explicitly to avoid per-chunk allocations.
    private static async Task<(string? TempFilePath, FileStream? TempFile)> WriteChunkAsync(
        MemoryStream memory,
        string? tempFilePath,
        FileStream? tempFile,
        ReadOnlyMemory<byte> chunk,
        long totalRead,
        int inMemoryLimit,
        string tempDirectory,
        YaraXSpoolAdmissionGate spoolGate,
        CancellationToken cancellationToken)
    {
        if (tempFile is null)
        {
            if (totalRead <= inMemoryLimit)
            {
                await memory.WriteAsync(chunk, cancellationToken).ConfigureAwait(false);
                return (null, null);
            }

            (tempFilePath, tempFile) = await SpoolMemoryToTempFileAsync(
                    memory,
                    tempDirectory,
                    spoolGate,
                    cancellationToken)
                .ConfigureAwait(false);
        }

        await tempFile.WriteAsync(chunk, cancellationToken).ConfigureAwait(false);
        return (tempFilePath, tempFile);
    }
#pragma warning restore S107

    private static void EnsureWithinLimits(
        long totalRead,
        long? expectedLength,
        long maxFileBytes)
    {
        if (totalRead > maxFileBytes)
        {
            throw new YaraXPayloadTooLargeException(maxFileBytes, totalRead);
        }

        if (expectedLength.HasValue
            && totalRead > expectedLength.Value)
        {
            throw new InvalidDataException(
                string.Create(
                    CultureInfo.InvariantCulture,
                    $"Stream supplied more than the expected {expectedLength.Value} bytes."));
        }
    }

    private static void EnsureExactLength(
        long totalRead,
        long? expectedLength)
    {
        if (expectedLength.HasValue
            && totalRead != expectedLength.Value)
        {
            throw new InvalidDataException(
                string.Create(
                    CultureInfo.InvariantCulture,
                    $"Stream supplied {totalRead} bytes, but {expectedLength.Value} bytes were expected."));
        }
    }

    private static async Task<(string Path, FileStream Stream)> SpoolMemoryToTempFileAsync(
        MemoryStream memory,
        string tempDirectory,
        YaraXSpoolAdmissionGate spoolGate,
        CancellationToken cancellationToken)
    {
        var (tempFilePath, tempFile) = CreateSpoolFile(tempDirectory, spoolGate);
        try
        {
            if (memory.Length > 0
                && memory.TryGetBuffer(out var buffered))
            {
                await tempFile.WriteAsync(buffered.AsMemory(), cancellationToken).ConfigureAwait(false);
            }

            memory.SetLength(0);
            return (tempFilePath, tempFile);
        }
        catch
        {
            await tempFile.DisposeAsync().ConfigureAwait(false);
            DeleteSpoolFileQuietly(tempFilePath, spoolGate);
            throw;
        }
    }

    private static async Task EnsureStreamAtEndAsync(
        Stream source,
        CancellationToken cancellationToken)
    {
        var probe = new byte[1];
        var read = await source.ReadAsync(probe.AsMemory(), cancellationToken).ConfigureAwait(false);
        if (read != 0)
        {
            throw new InvalidDataException("Stream supplied data when 0 bytes were expected.");
        }
    }

    [SuppressMessage(
        "Security",
        "SCS0018:Potential Path Traversal vulnerability",
        Justification = "Temp spool directory comes from trusted YaraXConfiguration and file name is a random GUID.")]
    [SuppressMessage(
        "Security",
        "SEC0112:Unvalidated file paths are passed to a FileStream API",
        Justification = "Temp spool directory comes from trusted YaraXConfiguration and file name is a random GUID.")]
    private static (string Path, FileStream Stream) CreateSpoolFile(
        string tempDirectory,
        YaraXSpoolAdmissionGate spoolGate)
    {
        var dir = YaraXSpoolAdmissionGate.ResolveTempDirectory(tempDirectory);
        Directory.CreateDirectory(dir);
        var path = Path.Combine(dir, $"scan-{Guid.NewGuid():N}.tmp");
        spoolGate.RegisterActiveFile(path);
        try
        {
            var stream = new FileStream(
                path,
                FileMode.CreateNew,
                FileAccess.Write,
                FileShare.None,
                StreamCopyBufferSize,
                FileOptions.Asynchronous);
            return (path, stream);
        }
        catch
        {
            spoolGate.UnregisterActiveFile(path);
            throw;
        }
    }

    private async Task<YaraXScanResult> ScanEmptyStreamAsync(
        Stream source,
        YaraXConfiguration config,
        YaraXScanOptions? options,
        Activity? activity,
        long startTimestamp,
        CancellationToken cancellationToken)
    {
        await EnsureStreamAtEndAsync(source, cancellationToken).ConfigureAwait(false);
        var emptyResult = await _dispatcher.ExecuteValueAsync(
                (
                    session,
                    token) => session.ScanBytes(ReadOnlySpan<byte>.Empty, options, token),
                TimeSpan.FromSeconds(config.DefaultExecutionTimeoutSeconds),
                cancellationToken)
            .ConfigureAwait(false);
        YaraXTelemetry.RecordScanSuccess(
            activity,
            emptyResult.ScannedBytes,
            Stopwatch.GetElapsedTime(startTimestamp).TotalMilliseconds,
            emptyResult.IsMatch,
            emptyResult.Matches.Count);
        return emptyResult;
    }

    private ValueTask<YaraXScanResult> ExecuteScannedPayloadAsync(
        (ReadOnlyMemory<byte> InMemoryData, string? TempFilePath, long FileLength) payload,
        YaraXConfiguration config,
        YaraXScanOptions? options,
        CancellationToken cancellationToken)
    {
        var timeout = TimeSpan.FromSeconds(config.DefaultExecutionTimeoutSeconds);
        if (payload.TempFilePath is not null)
        {
            return _dispatcher.ExecuteValueAsync(
                (
                    session,
                    token) => session.ScanSpoolFile(payload.TempFilePath, payload.FileLength, options, token),
                timeout,
                cancellationToken);
        }

        var data = payload.InMemoryData;
        return _dispatcher.ExecuteValueAsync(
            (
                session,
                token) => session.ScanBytes(data.Span, options, token),
            timeout,
            cancellationToken);
    }
}
