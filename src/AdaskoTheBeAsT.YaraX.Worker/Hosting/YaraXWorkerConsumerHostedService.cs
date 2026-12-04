using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using AdaskoTheBeAsT.YaraX.Interop;
using AdaskoTheBeAsT.YaraX.Storage.Abstractions;
using AdaskoTheBeAsT.YaraX.Worker.Options;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace AdaskoTheBeAsT.YaraX.Worker.Hosting;

/// <summary>
/// Headless multi-cloud queue consumer that bounds in-flight scan jobs to
/// <c>min(MaxConcurrency, WorkerCount, MaxConcurrentSpools)</c> and gates queue receives on
/// <see cref="IYaraXSpoolCapacityMonitor"/> availability so cloud queue visibility timeouts do not expire
/// while local spool disk budget is exhausted.
/// </summary>
public sealed class YaraXWorkerConsumerHostedService : BackgroundService
{
    private readonly IReadOnlyList<IYaraXScanJobSource> _sources;
    private readonly IYaraXScanJobProcessor _processor;
    private readonly IYaraXSpoolCapacityMonitor _spoolCapacityMonitor;
    private readonly WorkerConsumerHealthState _healthState;
    private readonly YaraXWorkerPipelineOptions _pipelineOptions;
    private readonly WorkerHostOptions _hostOptions;
    private readonly ILogger<YaraXWorkerConsumerHostedService> _logger;
    private readonly SemaphoreSlim _concurrencyGate;
    private readonly ConcurrentDictionary<long, Task> _inFlightTasks = new();
    private readonly int _effectiveConcurrency;
    private readonly long _minFreeSpoolBytes;
    private long _nextTaskId;

    public YaraXWorkerConsumerHostedService(
        IEnumerable<IYaraXScanJobSource> sources,
        IYaraXScanJobProcessor processor,
        IYaraXSpoolCapacityMonitor spoolCapacityMonitor,
        WorkerConsumerHealthState healthState,
        IOptions<YaraXConfiguration> yaraXConfiguration,
        IOptions<YaraXWorkerPipelineOptions> pipelineOptions,
        IOptions<WorkerHostOptions> hostOptions,
        ILogger<YaraXWorkerConsumerHostedService> logger)
    {
        ArgumentNullException.ThrowIfNull(sources);
        ArgumentNullException.ThrowIfNull(processor);
        ArgumentNullException.ThrowIfNull(spoolCapacityMonitor);
        ArgumentNullException.ThrowIfNull(healthState);
        ArgumentNullException.ThrowIfNull(yaraXConfiguration);
        ArgumentNullException.ThrowIfNull(pipelineOptions);
        ArgumentNullException.ThrowIfNull(hostOptions);
        ArgumentNullException.ThrowIfNull(logger);

        _sources = sources.ToArray();
        _processor = processor;
        _spoolCapacityMonitor = spoolCapacityMonitor;
        _healthState = healthState;
        var yaraXConfig = yaraXConfiguration.Value;
        _pipelineOptions = pipelineOptions.Value;
        _hostOptions = hostOptions.Value;
        _logger = logger;

        _effectiveConcurrency = ComputeEffectiveConcurrency(yaraXConfig, _pipelineOptions);
        _concurrencyGate = new SemaphoreSlim(_effectiveConcurrency, _effectiveConcurrency);
        _minFreeSpoolBytes = ComputeMinFreeSpoolBytes(yaraXConfig, _hostOptions);
    }

    internal int EffectiveConcurrency => _effectiveConcurrency;

    internal long MinFreeSpoolBytes => _minFreeSpoolBytes;

    public override void Dispose()
    {
        _concurrencyGate.Dispose();
        base.Dispose();
    }

    internal static int ComputeEffectiveConcurrency(
        YaraXConfiguration yaraXConfig,
        YaraXWorkerPipelineOptions pipelineOptions)
    {
        var nativeLimit = Math.Max(1, Math.Min(yaraXConfig.WorkerCount, yaraXConfig.MaxConcurrentSpools));
        if (pipelineOptions.MaxConcurrency is > 0)
        {
            return Math.Min(pipelineOptions.MaxConcurrency.Value, nativeLimit);
        }

        return nativeLimit;
    }

    internal static long ComputeMinFreeSpoolBytes(
        YaraXConfiguration yaraXConfig,
        WorkerHostOptions hostOptions)
    {
        if (hostOptions.MinFreeSpoolBytesToReceive > 0)
        {
            return hostOptions.MinFreeSpoolBytesToReceive;
        }

        var quarterBudget = Math.Max(1L, yaraXConfig.SpoolBudgetBytes / 4);
        return Math.Max(1L, Math.Min(yaraXConfig.MaxFileBytes, quarterBudget));
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        if (_sources.Count == 0)
        {
            WorkerLogMessages.LogNoJobSourcesConfigured(_logger);
            return;
        }

        WorkerLogMessages.LogWorkerConsumerStarting(_logger, _sources.Count, _effectiveConcurrency);

        var sourceLoops = _sources
            .Select(source => RunSourceLoopAsync(source, stoppingToken))
            .ToArray();

        await Task.WhenAll(sourceLoops).ConfigureAwait(false);
        await DrainInFlightJobsAsync().ConfigureAwait(false);
        WorkerLogMessages.LogWorkerConsumerStopped(_logger);
    }

    private async Task DelaySafelyAsync(
        TimeSpan delay,
        CancellationToken cancellationToken)
    {
        if (delay <= TimeSpan.Zero)
        {
            return;
        }

        try
        {
            await Task.Delay(delay, cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            WorkerLogMessages.LogShutdownCancellation(_logger, "BackoffDelay");
        }
    }

    private async Task RunSourceLoopAsync(
        IYaraXScanJobSource source,
        CancellationToken stoppingToken)
    {
        while (!stoppingToken.IsCancellationRequested)
        {
            var receiveLimit = ComputeReceiveLimit();
            if (receiveLimit <= 0)
            {
                await DelaySafelyAsync(_pipelineOptions.CapacityBackoffDelay, stoppingToken).ConfigureAwait(false);
                continue;
            }

            IReadOnlyList<IYaraXScanJobLease> leases;
            try
            {
                leases = await source
                    .ReceiveAsync(receiveLimit, _pipelineOptions.ReceiveWaitTime, stoppingToken)
                    .ConfigureAwait(false);
                _healthState.RecordSourceReceiveSuccess(source.SourceName);
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                break;
            }
            catch (Exception ex)
            {
                var consecutiveFailures = _healthState.RecordSourceReceiveFailure(source.SourceName);
                var backoff = ComputeErrorBackoff(consecutiveFailures);
                WorkerLogMessages.LogSourceReceiveFailed(
                    _logger,
                    source.SourceName,
                    consecutiveFailures,
                    backoff.TotalSeconds,
                    ex);
                await DelaySafelyAsync(backoff, stoppingToken).ConfigureAwait(false);
                continue;
            }

            if (leases.Count == 0)
            {
                await DelaySafelyAsync(_pipelineOptions.IdleBackoffDelay, stoppingToken).ConfigureAwait(false);
                continue;
            }

            await DispatchLeasesAsync(leases, stoppingToken).ConfigureAwait(false);
        }
    }

    private async Task DispatchLeasesAsync(
        IReadOnlyList<IYaraXScanJobLease> leases,
        CancellationToken stoppingToken)
    {
        for (var i = 0; i < leases.Count; i++)
        {
            var lease = leases[i];
            if (stoppingToken.IsCancellationRequested)
            {
                await AbandonRemainingLeasesAsync(leases, i).ConfigureAwait(false);
                return;
            }

            try
            {
                await _concurrencyGate.WaitAsync(stoppingToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                await AbandonRemainingLeasesAsync(leases, i).ConfigureAwait(false);
                return;
            }

            var taskId = Interlocked.Increment(ref _nextTaskId);
            var task = ProcessSingleLeaseAsync(taskId, lease, stoppingToken);
            _inFlightTasks[taskId] = task;
        }
    }

    private async Task ProcessSingleLeaseAsync(
        long taskId,
        IYaraXScanJobLease lease,
        CancellationToken stoppingToken)
    {
        _healthState.IncrementInFlight();
        try
        {
            await _processor.ProcessAsync(lease, stoppingToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
        {
            WorkerLogMessages.LogShutdownCancellation(_logger, lease.DeliveryId);
        }
        catch (Exception ex)
        {
            WorkerLogMessages.LogUnhandledJobProcessingException(_logger, lease.DeliveryId, ex);
        }
        finally
        {
            try
            {
#pragma warning disable IDISP007 // Worker consumer owns leases obtained from IYaraXScanJobSource.ReceiveAsync.
                await lease.DisposeAsync().ConfigureAwait(false);
#pragma warning restore IDISP007
            }
            catch (Exception ex)
            {
                WorkerLogMessages.LogLeaseDisposeFailed(_logger, lease.DeliveryId, ex);
            }

            _healthState.DecrementInFlightAndRecordProcessed();
            _inFlightTasks.TryRemove(taskId, out _);
            _concurrencyGate.Release();
        }
    }

    private async Task AbandonRemainingLeasesAsync(
        IReadOnlyList<IYaraXScanJobLease> leases,
        int startIndex)
    {
        for (var j = startIndex; j < leases.Count; j++)
        {
            var remaining = leases[j];
            try
            {
                await remaining
                    .AbandonAsync(TimeSpan.Zero, "Worker shutting down", CancellationToken.None)
                    .ConfigureAwait(false);
            }
            catch (Exception ex)
            {
                WorkerLogMessages.LogLeaseAbandonOnShutdownFailed(_logger, remaining.DeliveryId, ex);
            }
            finally
            {
                try
                {
#pragma warning disable IDISP007, IDISP016 // Worker consumer owns leases obtained from IYaraXScanJobSource.ReceiveAsync.
                    await remaining.DisposeAsync().ConfigureAwait(false);
#pragma warning restore IDISP007, IDISP016
                }
                catch (Exception ex)
                {
                    WorkerLogMessages.LogLeaseDisposeFailed(_logger, remaining.DeliveryId, ex);
                }
            }
        }
    }

    private int ComputeReceiveLimit()
    {
        var availableConcurrency = _concurrencyGate.CurrentCount;
        if (availableConcurrency <= 0)
        {
            return 0;
        }

        var availableSpoolSlots = Math.Max(
            0,
            _spoolCapacityMonitor.MaxConcurrentSpools - _spoolCapacityMonitor.ActiveSpools);
        if (availableSpoolSlots <= 0)
        {
            return 0;
        }

        if (!_spoolCapacityMonitor.HasCapacity(_minFreeSpoolBytes))
        {
            return 0;
        }

        var maxBatch = Math.Max(1, _pipelineOptions.ReceiveBatchSize);
        return Math.Min(maxBatch, Math.Min(availableConcurrency, availableSpoolSlots));
    }

    private TimeSpan ComputeErrorBackoff(int consecutiveFailures)
    {
        var initialMs = Math.Max(100.0, _hostOptions.InitialErrorBackoff.TotalMilliseconds);
        var maxMs = Math.Max(initialMs, _hostOptions.MaxErrorBackoff.TotalMilliseconds);
        var exponent = Math.Min(Math.Max(0, consecutiveFailures - 1), 10);
        var delayMs = Math.Min(maxMs, initialMs * Math.Pow(2, exponent));
        return TimeSpan.FromMilliseconds(delayMs);
    }

    private async Task DrainInFlightJobsAsync()
    {
        var pending = _inFlightTasks.Values.ToArray();
        if (pending.Length == 0)
        {
            return;
        }

        var drainTimeout = _hostOptions.ShutdownDrainTimeout > TimeSpan.Zero
            ? _hostOptions.ShutdownDrainTimeout
            : TimeSpan.FromSeconds(30);
        WorkerLogMessages.LogDrainingInFlightJobs(_logger, pending.Length, drainTimeout.TotalSeconds);

        try
        {
            await Task.WhenAll(pending).WaitAsync(drainTimeout).ConfigureAwait(false);
        }
        catch (TimeoutException)
        {
            WorkerLogMessages.LogDrainTimedOut(_logger, _inFlightTasks.Count);
        }
    }
}
