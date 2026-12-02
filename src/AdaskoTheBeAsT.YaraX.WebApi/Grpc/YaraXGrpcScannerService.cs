using System;
using System.IO;
using System.IO.Pipelines;
using System.Threading;
using System.Threading.Tasks;
using AdaskoTheBeAsT.YaraX.Contracts;
using AdaskoTheBeAsT.YaraX.Grpc.Internal;
using AdaskoTheBeAsT.YaraX.Grpc.V1;
using AdaskoTheBeAsT.YaraX.Interop;
using AdaskoTheBeAsT.YaraX.Storage.Abstractions;
using AdaskoTheBeAsT.YaraX.WebApi.Endpoints;
using Grpc.Core;
using Microsoft.Extensions.Options;

namespace AdaskoTheBeAsT.YaraX.WebApi.Grpc;

internal sealed class YaraXGrpcScannerService(
    IYaraXScannerService scannerService,
    IYaraXReferenceScannerService referenceScannerService,
    IOptions<YaraXConfiguration> configOptions)
    : AdaskoTheBeAsT.YaraX.Grpc.V1.YaraXScanner.YaraXScannerBase
{
    private const long PipePauseWriterThreshold = 512 * 1024;
    private const long PipeResumeWriterThreshold = 256 * 1024;

    private readonly IYaraXScannerService _scannerService =
        scannerService ?? throw new ArgumentNullException(nameof(scannerService));

    private readonly IYaraXReferenceScannerService _referenceScannerService =
        referenceScannerService ?? throw new ArgumentNullException(nameof(referenceScannerService));

    private readonly YaraXConfiguration _config =
        (configOptions ?? throw new ArgumentNullException(nameof(configOptions))).Value;

    public override async Task<ScanResponse> ScanBytes(
        ScanBytesRequest request,
        ServerCallContext context)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(context);

        var maxBytes = Math.Min(_config.MaxInMemoryScanBytes, _config.MaxFileBytes);
        if (request.Data.Length > maxBytes)
        {
            throw new YaraXPayloadTooLargeException(maxBytes, request.Data.Length);
        }

        var options = YaraXGrpcContractMapper.FromProto(request.Options);
        ValidateOptionsOrThrow(options);

        var result = await _scannerService
            .ScanBytesAsync(request.Data.Memory, options, context.CancellationToken)
            .ConfigureAwait(false);
        return YaraXGrpcContractMapper.ToProto(result);
    }

    public override async Task<ScanResponse> ScanStream(
        IAsyncStreamReader<ScanStreamRequest> requestStream,
        ServerCallContext context)
    {
        ArgumentNullException.ThrowIfNull(requestStream);
        ArgumentNullException.ThrowIfNull(context);

        var cancellationToken = context.CancellationToken;
        var (expectedLength, options) = await ReadAndValidateHeaderAsync(requestStream, cancellationToken)
            .ConfigureAwait(false);

        var pipe = new Pipe(
            new PipeOptions(
                pauseWriterThreshold: PipePauseWriterThreshold,
                resumeWriterThreshold: PipeResumeWriterThreshold,
                useSynchronizationContext: false));

        using var pumpCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        var pumpTask = PumpChunksToPipeAsync(
            requestStream,
            pipe.Writer,
            expectedLength,
            _config.MaxFileBytes,
            pumpCts.Token);

        YaraXScanResult result;
        var readerStream = pipe.Reader.AsStream(leaveOpen: false);
        try
        {
            await using (readerStream.ConfigureAwait(false))
            {
                result = await _scannerService
                    .ScanStreamAsync(readerStream, expectedLength, options, cancellationToken)
                    .ConfigureAwait(false);
            }
        }
        catch
        {
            await pumpCts.CancelAsync().ConfigureAwait(false);
            try
            {
                await pumpTask.ConfigureAwait(false);
            }
            catch (Exception pumpEx) when (pumpEx is YaraXPayloadTooLargeException or InvalidDataException)
            {
                throw;
            }
            catch (Exception) when (pumpCts.IsCancellationRequested)
            {
                // Intentionally ignore secondary pump abort errors when ScanStreamAsync fails early.
                _ = pumpTask.Status;
            }

            throw;
        }

        await pumpTask.ConfigureAwait(false);
        return YaraXGrpcContractMapper.ToProto(result);
    }

    public override async Task<ScanReferenceResponse> ScanReference(
        ScanReferenceRequest request,
        ServerCallContext context)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(context);

        var mapped = YaraXGrpcContractMapper.FromProto(request);
        ValidateOptionsOrThrow(mapped.Options);

        var result = await _referenceScannerService
            .ScanReferenceAsync(mapped, context.CancellationToken)
            .ConfigureAwait(false);
        return YaraXGrpcContractMapper.ToProto(result);
    }

    public override Task<RulesInfoResponse> GetRulesInfo(
        GetRulesInfoRequest request,
        ServerCallContext context)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(context);
        context.CancellationToken.ThrowIfCancellationRequested();

        var info = _scannerService.GetRulesInfo();
        return Task.FromResult(YaraXGrpcContractMapper.ToProto(info));
    }

    public override Task<RulesStatusResponse> GetRulesStatus(
        GetRulesStatusRequest request,
        ServerCallContext context)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(context);
        context.CancellationToken.ThrowIfCancellationRequested();

        var status = _scannerService.GetRulesStatus();
        return Task.FromResult(YaraXGrpcContractMapper.ToProto(status));
    }

    private static async Task PumpChunksToPipeAsync(
        IAsyncStreamReader<ScanStreamRequest> requestStream,
        PipeWriter writer,
        long? expectedLength,
        long maxFileBytes,
        CancellationToken cancellationToken)
    {
        Exception? completionError = null;
        long totalBytes = 0;

        try
        {
            while (await requestStream.MoveNext(cancellationToken).ConfigureAwait(false))
            {
                var item = requestStream.Current;
                if (item.PayloadCase != ScanStreamRequest.PayloadOneofCase.Chunk)
                {
                    throw new InvalidDataException("All messages after ScanStreamHeader must be binary chunks.");
                }

                var chunk = item.Chunk.Memory;
                if (chunk.IsEmpty)
                {
                    continue;
                }

                totalBytes += chunk.Length;
                if (totalBytes > maxFileBytes)
                {
                    throw new YaraXPayloadTooLargeException(maxFileBytes, totalBytes);
                }

                if (expectedLength.HasValue
                    && totalBytes > expectedLength.Value)
                {
                    throw new InvalidDataException("Stream supplied more bytes than declared in expected_length.");
                }

                var flushResult = await writer.WriteAsync(chunk, cancellationToken).ConfigureAwait(false);
                if (flushResult.IsCompleted)
                {
                    break;
                }
            }
        }
        catch (Exception ex)
        {
            completionError = ex;
            if (ex is not OperationCanceledException)
            {
                throw;
            }
        }
        finally
        {
            await writer.CompleteAsync(completionError).ConfigureAwait(false);
        }
    }

    private async Task<(long? ExpectedLength, YaraXScanOptions? Options)> ReadAndValidateHeaderAsync(
        IAsyncStreamReader<ScanStreamRequest> requestStream,
        CancellationToken cancellationToken)
    {
        if (!await requestStream.MoveNext(cancellationToken).ConfigureAwait(false))
        {
            throw new InvalidDataException("ScanStream requires a leading header message.");
        }

        var first = requestStream.Current;
        if (first.PayloadCase != ScanStreamRequest.PayloadOneofCase.Header
            || first.Header is null)
        {
            throw new InvalidDataException("First ScanStream message must be a ScanStreamHeader.");
        }

        var header = first.Header;
        long? expectedLength = header.HasExpectedLength ? header.ExpectedLength : null;
        if (expectedLength is < 0)
        {
            throw new InvalidDataException("Declared expected_length cannot be negative.");
        }

        if (expectedLength.HasValue
            && expectedLength.Value > _config.MaxFileBytes)
        {
            throw new YaraXPayloadTooLargeException(_config.MaxFileBytes, expectedLength.Value);
        }

        var options = YaraXGrpcContractMapper.FromProto(header.Options);
        ValidateOptionsOrThrow(options);
        return (expectedLength, options);
    }

    private void ValidateOptionsOrThrow(YaraXScanOptions? options)
    {
        var error = YaraXScanOptionsValidator.Validate(options, _config);
        if (error is not null)
        {
            throw new ArgumentOutOfRangeException(nameof(options), error);
        }
    }
}
