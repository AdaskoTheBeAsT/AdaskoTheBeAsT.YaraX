using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;
using AdaskoTheBeAsT.YaraX.Contracts;
using AdaskoTheBeAsT.YaraX.Interop;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;

namespace AdaskoTheBeAsT.YaraX.Storage.Abstractions;

public sealed class YaraXScanJobProcessor : IYaraXScanJobProcessor
{
    private readonly IYaraXReferenceScannerService _referenceScanner;
    private readonly IYaraXVerdictSinkResolver _verdictSinkResolver;
    private readonly IYaraXScannerService _scannerService;
    private readonly IYaraXSpoolCapacityMonitor? _spoolCapacityMonitor;
    private readonly IReadOnlyList<IYaraXPostScanAction> _postScanActions;
    private readonly IOptions<YaraXWorkerPipelineOptions> _options;
    private readonly ILogger<YaraXScanJobProcessor> _logger;
    private readonly TimeProvider _timeProvider;

#pragma warning disable S107 // Processor coordinates explicit DI services with optional overrides for testability.
    public YaraXScanJobProcessor(
        IYaraXReferenceScannerService referenceScanner,
        IYaraXVerdictSinkResolver verdictSinkResolver,
        IYaraXScannerService scannerService,
        IOptions<YaraXWorkerPipelineOptions>? options = null,
        IYaraXSpoolCapacityMonitor? spoolCapacityMonitor = null,
        IEnumerable<IYaraXPostScanAction>? postScanActions = null,
        ILogger<YaraXScanJobProcessor>? logger = null,
        TimeProvider? timeProvider = null)
    {
        ArgumentNullException.ThrowIfNull(referenceScanner);
        ArgumentNullException.ThrowIfNull(verdictSinkResolver);
        ArgumentNullException.ThrowIfNull(scannerService);

        _referenceScanner = referenceScanner;
        _verdictSinkResolver = verdictSinkResolver;
        _scannerService = scannerService;
        _options = options ?? Options.Create(new YaraXWorkerPipelineOptions());
        _spoolCapacityMonitor = spoolCapacityMonitor;
        _postScanActions = postScanActions is null ? [] : [.. postScanActions];
        _logger = logger ?? NullLogger<YaraXScanJobProcessor>.Instance;
        _timeProvider = timeProvider ?? TimeProvider.System;
    }
#pragma warning restore S107

    public async Task<YaraXJobProcessingOutcome> ProcessAsync(
        IYaraXScanJobLease lease,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(lease);
        cancellationToken.ThrowIfCancellationRequested();

        var startTimestamp = Stopwatch.GetTimestamp();
        var job = lease.Job;
        using var activity = YaraXTelemetry.StartJobActivity(
            "yarax.worker.process_job",
            lease.TraceParent,
            lease.TraceState,
            job?.JobId,
            job?.CorrelationId,
            job?.StoreName);

        if (job is null
            || string.IsNullOrWhiteSpace(job.JobId))
        {
            var reason = string.IsNullOrWhiteSpace(lease.ParseFailureReason)
                ? "Scan job payload is missing required JobId."
                : lease.ParseFailureReason;
            return await DeadLetterInvalidMessageAsync(
                    lease,
                    nameof(YaraXJobFailureCode.InvalidJob),
                    reason,
                    activity,
                    startTimestamp,
                    cancellationToken)
                .ConfigureAwait(false);
        }

        if (!_verdictSinkResolver.TryGetSink(job.ReplySinkName, out var sink))
        {
            var requestedSink = string.IsNullOrWhiteSpace(job.ReplySinkName) ? "(default)" : job.ReplySinkName.Trim();
            return await DeadLetterInvalidMessageAsync(
                    lease,
                    nameof(YaraXJobFailureCode.ReplySinkNotFound),
                    $"Configured verdict sink '{requestedSink}' was not found in server allowlist.",
                    activity,
                    startTimestamp,
                    cancellationToken)
                .ConfigureAwait(false);
        }

        return await RunWithLockRenewalAsync(lease, job, sink, activity, startTimestamp, cancellationToken)
            .ConfigureAwait(false);
    }

    internal static TimeSpan ComputeAbandonDelay(
        int deliveryCount,
        TimeSpan baseDelay,
        TimeSpan maxDelay)
    {
        if (baseDelay <= TimeSpan.Zero)
        {
            return TimeSpan.Zero;
        }

        var clampedMax = maxDelay < baseDelay ? baseDelay : maxDelay;
        var exponent = Math.Clamp(deliveryCount - 1, 0, 10);
        var factor = 1L << exponent;
        var scaledMs = baseDelay.TotalMilliseconds * factor;
        var clampedMs = Math.Min(scaledMs, clampedMax.TotalMilliseconds);
        return TimeSpan.FromMilliseconds(clampedMs);
    }

    private static bool TryClassifyTerminalException(
        Exception exception,
        out YaraXScanVerdict verdict,
        out YaraXJobFailureCode failureCode)
    {
        (verdict, failureCode) = exception switch
        {
            YaraXPayloadTooLargeException => (YaraXScanVerdict.Incomplete, YaraXJobFailureCode.PayloadTooLarge),
            YaraXException { ResultCode: YaraXResultCode.ScanTimeout } =>
                (YaraXScanVerdict.Incomplete, YaraXJobFailureCode.ScanTimeout),
            InvalidDataException => (YaraXScanVerdict.Incomplete, YaraXJobFailureCode.LengthMismatch),
            YaraXStoreNotFoundException => (YaraXScanVerdict.Failed, YaraXJobFailureCode.StoreNotFound),
            YaraXInvalidObjectKeyException => (YaraXScanVerdict.Failed, YaraXJobFailureCode.InvalidObjectKey),
            YaraXPayloadNotFoundException => (YaraXScanVerdict.Failed, YaraXJobFailureCode.PayloadNotFound),
            YaraXPayloadVersionMismatchException => (YaraXScanVerdict.Failed, YaraXJobFailureCode.VersionMismatch),
            ArgumentOutOfRangeException => (YaraXScanVerdict.Failed, YaraXJobFailureCode.InvalidScanOptions),
            YaraXException => (YaraXScanVerdict.Failed, YaraXJobFailureCode.ScanError),
            _ => (YaraXScanVerdict.Failed, YaraXJobFailureCode.None),
        };

        return failureCode != YaraXJobFailureCode.None;
    }

    private static (YaraXJobProcessingOutcome Outcome, string TelemetryOutcome) MapVerdictOutcome(
        YaraXScanVerdict verdict) =>
        verdict switch
        {
            YaraXScanVerdict.Clean => (YaraXJobProcessingOutcome.CompletedClean, "clean"),
            YaraXScanVerdict.Infected => (YaraXJobProcessingOutcome.CompletedInfected, "infected"),
            YaraXScanVerdict.Incomplete => (YaraXJobProcessingOutcome.CompletedIncomplete, "incomplete"),
            _ => (YaraXJobProcessingOutcome.CompletedFailed, "failed"),
        };

    private static async Task<YaraXJobProcessingOutcome> CompleteJobAsync(
        IYaraXScanJobLease lease,
        YaraXScanJobResult jobResult,
        Activity? activity,
        long startTimestamp,
        CancellationToken hostCancellationToken)
    {
        await lease.CompleteAsync(hostCancellationToken).ConfigureAwait(false);
        var (outcome, telemetryOutcome) = MapVerdictOutcome(jobResult.Verdict);
        YaraXTelemetry.RecordJobOutcome(
            activity,
            telemetryOutcome,
            Stopwatch.GetElapsedTime(startTimestamp).TotalMilliseconds,
            jobResult.Verdict,
            jobResult.FailureCode);
        return outcome;
    }

    private async Task<YaraXJobProcessingOutcome> RunWithLockRenewalAsync(
        IYaraXScanJobLease lease,
        YaraXScanJob job,
        IYaraXVerdictSink sink,
        Activity? activity,
        long startTimestamp,
        CancellationToken cancellationToken)
    {
        var pipelineOptions = _options.Value;
        using var processingCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        if (pipelineOptions.MaxProcessingDuration > TimeSpan.Zero)
        {
            processingCts.CancelAfter(pipelineOptions.MaxProcessingDuration);
        }

        using var renewStopCts = CancellationTokenSource.CreateLinkedTokenSource(processingCts.Token);
        var renewTask = RunLockRenewalLoopAsync(lease, pipelineOptions, renewStopCts.Token);

        try
        {
            return await ExecuteJobLifecycleAsync(
                    lease,
                    job,
                    sink,
                    pipelineOptions,
                    activity,
                    startTimestamp,
                    processingCts.Token,
                    cancellationToken)
                .ConfigureAwait(false);
        }
        finally
        {
            await renewStopCts.CancelAsync().ConfigureAwait(false);
            await renewTask.ConfigureAwait(false);
        }
    }

#pragma warning disable S107 // Internal pipeline method receives validated job context and timing tokens explicitly.
    private async Task<YaraXJobProcessingOutcome> ExecuteJobLifecycleAsync(
        IYaraXScanJobLease lease,
        YaraXScanJob job,
        IYaraXVerdictSink sink,
        YaraXWorkerPipelineOptions pipelineOptions,
        Activity? activity,
        long startTimestamp,
        CancellationToken processingToken,
        CancellationToken hostCancellationToken)
    {
        var (result, transientFailure) = await EvaluateJobAsync(
                job,
                pipelineOptions,
                processingToken,
                hostCancellationToken)
            .ConfigureAwait(false);

        if (transientFailure is not null)
        {
            return await HandleTransientFailureAsync(
                    lease,
                    pipelineOptions,
                    transientFailure.GetType().Name,
                    activity,
                    startTimestamp,
                    hostCancellationToken)
                .ConfigureAwait(false);
        }

        var jobResult = result!;
        var postScanFailure = await TryRunPostScanActionsAsync(job, jobResult, pipelineOptions, processingToken)
            .ConfigureAwait(false);
        if (postScanFailure is not null)
        {
            return await HandleTransientFailureAsync(
                    lease,
                    pipelineOptions,
                    postScanFailure.GetType().Name,
                    activity,
                    startTimestamp,
                    hostCancellationToken)
                .ConfigureAwait(false);
        }

        var publishSucceeded = await TryPublishVerdictAsync(
                sink,
                jobResult,
                lease.TraceParent,
                lease.TraceState,
                hostCancellationToken)
            .ConfigureAwait(false);
        if (!publishSucceeded)
        {
            return await HandleTransientFailureAsync(
                    lease,
                    pipelineOptions,
                    "VerdictPublishFault",
                    activity,
                    startTimestamp,
                    hostCancellationToken)
                .ConfigureAwait(false);
        }

        return await CompleteJobAsync(lease, jobResult, activity, startTimestamp, hostCancellationToken)
            .ConfigureAwait(false);
    }
#pragma warning restore S107

    private async Task<(YaraXScanJobResult? Result, Exception? TransientFailure)> EvaluateJobAsync(
        YaraXScanJob job,
        YaraXWorkerPipelineOptions pipelineOptions,
        CancellationToken processingToken,
        CancellationToken hostCancellationToken)
    {
        try
        {
            EnsureSpoolCapacityBeforeDownload(job);
            var result = await ExecuteReferenceScanAsync(job, processingToken).ConfigureAwait(false);
            return (result, null);
        }
        catch (OperationCanceledException) when (hostCancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (OperationCanceledException) when (processingToken.IsCancellationRequested
                                                 && pipelineOptions.MaxProcessingDuration > TimeSpan.Zero)
        {
            return (
                BuildTerminalFailureResult(job, YaraXScanVerdict.Incomplete, YaraXJobFailureCode.ScanTimeout),
                null);
        }
        catch (Exception ex) when (TryClassifyTerminalException(ex, out var verdict, out var failureCode))
        {
            return (BuildTerminalFailureResult(job, verdict, failureCode), null);
        }
        catch (Exception ex) when (ex is YaraXStagingBusyException
                                       or YaraXTransientStorageException
                                       or YaraXTransientBrokerException
                                       or HttpRequestException
                                       or TimeoutException
                                       or IOException)
        {
            return (null, ex);
        }
        catch (Exception ex)
        {
            return (null, ex);
        }
    }

    private async Task<YaraXScanJobResult> ExecuteReferenceScanAsync(
        YaraXScanJob job,
        CancellationToken processingToken)
    {
        var referenceRequest = new YaraXScanReferenceRequest
        {
            StoreName = job.StoreName,
            ObjectKey = job.ObjectKey,
            ExpectedVersion = job.ExpectedVersion,
            ExpectedLength = job.ExpectedLength,
            Options = job.Options,
        };

        var scanEnvelope = await _referenceScanner
            .ScanReferenceAsync(referenceRequest, processingToken)
            .ConfigureAwait(false);

        return new YaraXScanJobResult
        {
            JobId = job.JobId,
            CorrelationId = job.CorrelationId,
            StoreName = scanEnvelope.StoreName,
            ObjectKey = scanEnvelope.ObjectKey,
            ScannedVersion = scanEnvelope.ScannedVersion,
            ScannedBytes = scanEnvelope.ScanResult.ScannedBytes,
            Verdict = scanEnvelope.IsMatch ? YaraXScanVerdict.Infected : YaraXScanVerdict.Clean,
            RulesVersion = scanEnvelope.RulesVersion,
            ScanResult = scanEnvelope.ScanResult,
            CompletedAtUtc = _timeProvider.GetUtcNow(),
        };
    }

    private void EnsureSpoolCapacityBeforeDownload(YaraXScanJob job)
    {
        if (_spoolCapacityMonitor is null)
        {
            return;
        }

        var requiredBytes = job.ExpectedLength is > 0
            ? Math.Min(job.ExpectedLength.Value, _scannerService.MaximumFileBytes)
            : 1L;
        if (!_spoolCapacityMonitor.HasCapacity(requiredBytes))
        {
            throw new YaraXStagingBusyException(
                requiredBytes,
                _spoolCapacityMonitor.AvailableSpoolBytes,
                _spoolCapacityMonitor.ActiveSpools,
                _spoolCapacityMonitor.MaxConcurrentSpools);
        }
    }

    private YaraXScanJobResult BuildTerminalFailureResult(
        YaraXScanJob job,
        YaraXScanVerdict verdict,
        YaraXJobFailureCode failureCode)
    {
        var rulesVersion = TryGetRulesVersion();

        return new YaraXScanJobResult
        {
            JobId = job.JobId,
            CorrelationId = job.CorrelationId,
            StoreName = job.StoreName,
            ObjectKey = job.ObjectKey,
            Verdict = verdict,
            RulesVersion = rulesVersion,
            FailureCode = failureCode.ToString(),
            CompletedAtUtc = _timeProvider.GetUtcNow(),
        };
    }

    private long TryGetRulesVersion()
    {
        try
        {
            return _scannerService.GetRulesStatus().Version;
        }
        catch (Exception ex) when (ex is InvalidOperationException or ObjectDisposedException or YaraXException)
        {
            return 0;
        }
    }

    private Task<Exception?> TryRunPostScanActionsAsync(
        YaraXScanJob job,
        YaraXScanJobResult result,
        YaraXWorkerPipelineOptions pipelineOptions,
        CancellationToken cancellationToken) =>
        result.Verdict is YaraXScanVerdict.Clean or YaraXScanVerdict.Infected && _postScanActions.Count > 0
            ? ExecutePostScanActionsAsync(job, result, pipelineOptions, cancellationToken)
            : Task.FromResult<Exception?>(null);

    private async Task<Exception?> ExecutePostScanActionsAsync(
        YaraXScanJob job,
        YaraXScanJobResult result,
        YaraXWorkerPipelineOptions pipelineOptions,
        CancellationToken cancellationToken)
    {
        foreach (var action in _postScanActions.Where(a => a.CanHandle(job.StoreName)))
        {
            try
            {
                await action.ExecuteAsync(job, result, cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception ex)
            {
                if (pipelineOptions.PostScanActionFailureMode == YaraXPostScanActionFailureMode.TransientRetry)
                {
                    return ex;
                }

                YaraXWorkerLogMessages.LogPostScanActionWarning(
                    _logger,
                    action.ActionName,
                    job.JobId,
                    job.StoreName,
                    ex);
            }
        }

        return null;
    }

    private async Task<bool> TryPublishVerdictAsync(
        IYaraXVerdictSink sink,
        YaraXScanJobResult result,
        string? fallbackTraceParent,
        string? fallbackTraceState,
        CancellationToken cancellationToken)
    {
        using var publishActivity = YaraXTelemetry.StartVerdictPublishActivity(
            sink.SinkName,
            result.JobId,
            result.Verdict);
        var (extractedTraceParent, extractedTraceState) = YaraXTelemetry.ExtractTraceContext(publishActivity);
        var traceParent = extractedTraceParent ?? fallbackTraceParent;
        var traceState = extractedTraceState ?? fallbackTraceState;

        try
        {
            await sink.PublishAsync(
                    result,
                    new YaraXVerdictPublishContext(traceParent, traceState),
                    cancellationToken)
                .ConfigureAwait(false);
            YaraXTelemetry.RecordVerdictPublished(publishActivity, sink.SinkName, succeeded: true);
            return true;
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            YaraXTelemetry.RecordVerdictPublished(publishActivity, sink.SinkName, succeeded: false);
            YaraXWorkerLogMessages.LogVerdictPublishFailed(_logger, result.JobId, sink.SinkName, ex);
            return false;
        }
    }

    private async Task<YaraXJobProcessingOutcome> HandleTransientFailureAsync(
        IYaraXScanJobLease lease,
        YaraXWorkerPipelineOptions pipelineOptions,
        string reason,
        Activity? activity,
        long startTimestamp,
        CancellationToken cancellationToken)
    {
        var maxDeliveries = Math.Max(1, pipelineOptions.MaxDeliveryCount);
        if (lease.DeliveryCount >= maxDeliveries)
        {
            YaraXWorkerLogMessages.LogDeadLetteringDelivery(_logger, lease.DeliveryId, reason);
            await lease.DeadLetterAsync(
                    reason,
                    string.Create(
                        CultureInfo.InvariantCulture,
                        $"Exceeded maximum delivery attempts ({maxDeliveries})."),
                    cancellationToken)
                .ConfigureAwait(false);
            YaraXTelemetry.RecordJobOutcome(
                activity,
                "dead_lettered",
                Stopwatch.GetElapsedTime(startTimestamp).TotalMilliseconds,
                failureCode: reason);
            return YaraXJobProcessingOutcome.DeadLettered;
        }

        var delay = ComputeAbandonDelay(
            lease.DeliveryCount,
            pipelineOptions.BaseAbandonDelay,
            pipelineOptions.MaxAbandonDelay);
        YaraXWorkerLogMessages.LogAbandoningDelivery(
            _logger,
            lease.DeliveryId,
            lease.DeliveryCount,
            maxDeliveries,
            delay.TotalSeconds,
            reason);

        await lease.AbandonAsync(delay, reason, cancellationToken).ConfigureAwait(false);
        YaraXTelemetry.RecordJobOutcome(
            activity,
            "retried",
            Stopwatch.GetElapsedTime(startTimestamp).TotalMilliseconds,
            failureCode: reason);
        return YaraXJobProcessingOutcome.AbandonedForRetry;
    }

    private async Task<YaraXJobProcessingOutcome> DeadLetterInvalidMessageAsync(
        IYaraXScanJobLease lease,
        string reason,
        string description,
        Activity? activity,
        long startTimestamp,
        CancellationToken cancellationToken)
    {
        YaraXWorkerLogMessages.LogDeadLetteringDelivery(_logger, lease.DeliveryId, reason);
        await lease.DeadLetterAsync(reason, description, cancellationToken).ConfigureAwait(false);
        YaraXTelemetry.RecordJobOutcome(
            activity,
            "dead_lettered",
            Stopwatch.GetElapsedTime(startTimestamp).TotalMilliseconds,
            failureCode: reason);
        return YaraXJobProcessingOutcome.DeadLettered;
    }

    private async Task RunLockRenewalLoopAsync(
        IYaraXScanJobLease lease,
        YaraXWorkerPipelineOptions pipelineOptions,
        CancellationToken cancellationToken)
    {
        var interval = lease.RecommendedRenewInterval ?? pipelineOptions.DefaultLockRenewInterval;
        if (interval <= TimeSpan.Zero)
        {
            return;
        }

        using var timer = new PeriodicTimer(interval);
        try
        {
            while (await timer.WaitForNextTickAsync(cancellationToken).ConfigureAwait(false))
            {
                await RenewLeaseSafelyAsync(lease, cancellationToken).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            Trace.WriteLine($"Lock renewal loop stopped for delivery '{lease.DeliveryId}'.");
        }
    }

    private async Task RenewLeaseSafelyAsync(
        IYaraXScanJobLease lease,
        CancellationToken cancellationToken)
    {
        try
        {
            await lease.RenewLockAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            YaraXWorkerLogMessages.LogLockRenewalFailed(_logger, lease.DeliveryId, ex);
        }
    }
}
