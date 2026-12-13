using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Diagnostics.Metrics;
using System.Reflection;
using System.Threading;
using AdaskoTheBeAsT.Interop.Execution;

namespace AdaskoTheBeAsT.YaraX.Interop;

/// <summary>
/// Standard <see cref="System.Diagnostics.ActivitySource"/> and <see cref="System.Diagnostics.Metrics.Meter"/>
/// instrumentation for YARA-X scanning, rule reloads, and YARA Forge syncs with zero OpenTelemetry dependency.
/// </summary>
public static class YaraXTelemetry
{
    public const string ActivitySourceName = "AdaskoTheBeAsT.YaraX";

    public const string MeterName = "AdaskoTheBeAsT.YaraX";

    private const string OutcomeTag = "outcome";
    private const string ScanBytesTag = "yarax.scan.bytes";
    private const string ErrorOutcome = "error";

    private static readonly string InstrumentVersion =
        typeof(YaraXTelemetry).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()
            ?.InformationalVersion
        ?? typeof(YaraXTelemetry).Assembly.GetName().Version?.ToString()
        ?? "1.0.0";

    internal static readonly ActivitySource ActivitySource = new(ActivitySourceName, InstrumentVersion);

    internal static readonly Meter Meter = new(MeterName, InstrumentVersion);

    internal static readonly Counter<long> ScansTotal = Meter.CreateCounter<long>(
        name: "yarax.scans.total",
        unit: "{scan}",
        description: "Total number of YARA-X scan operations by outcome.");

    internal static readonly Histogram<double> ScanDurationMilliseconds = Meter.CreateHistogram<double>(
        name: "yarax.scan.duration",
        unit: "ms",
        description: "Duration of YARA-X scan operations in milliseconds.");

    internal static readonly Histogram<long> ScanBytes = Meter.CreateHistogram<long>(
        name: ScanBytesTag,
        unit: "By",
        description: "Size of scanned payloads in bytes.");

    internal static readonly Counter<long> RulesReloadsTotal = Meter.CreateCounter<long>(
        name: "yarax.rules.reloads.total",
        unit: "{reload}",
        description: "Total number of YARA-X ruleset reload attempts by outcome.");

    internal static readonly Counter<long> ForgeSyncsTotal = Meter.CreateCounter<long>(
        name: "yarax.forge.syncs.total",
        unit: "{sync}",
        description: "Total number of YARA Forge synchronization operations by outcome.");

    internal static readonly Counter<long> JobsTotal = Meter.CreateCounter<long>(
        name: "yarax.jobs.total",
        unit: "{job}",
        description: "Total number of async YARA-X scan jobs processed by outcome.");

    internal static readonly Histogram<double> JobDurationMilliseconds = Meter.CreateHistogram<double>(
        name: "yarax.job.duration",
        unit: "ms",
        description: "End-to-end duration of async YARA-X scan jobs in milliseconds.");

    internal static readonly Counter<long> VerdictsPublishedTotal = Meter.CreateCounter<long>(
        name: "yarax.verdicts.published.total",
        unit: "{verdict}",
        description: "Total number of YARA-X job verdict publish attempts by sink and outcome.");

    private static readonly ObservableGauge<long> RulesVersionGauge = Meter.CreateObservableGauge(
        name: "yarax.rules.version",
        observeValue: ObserveRulesVersion,
        unit: "{version}",
        description: "Active loaded YARA-X ruleset version.");

    private static readonly ObservableGauge<int> RulesCountGauge = Meter.CreateObservableGauge(
        name: "yarax.rules.count",
        observeValue: ObserveRulesCount,
        unit: "{rule}",
        description: "Active loaded YARA-X compiled rule count.");

    private static readonly ObservableGauge<int> ActiveWorkersGauge = Meter.CreateObservableGauge(
        name: "yarax.workers.active",
        observeValue: ObserveActiveWorkers,
        unit: "{worker}",
        description: "Number of initialized healthy YARA-X worker sessions.");

    private static readonly ObservableGauge<int> QueueDepthGauge = Meter.CreateObservableGauge(
        name: "yarax.queue.depth",
        observeValue: ObserveQueueDepth,
        unit: "{item}",
        description: "Aggregate queued YARA-X scan operations across workers.");

    private static MetricsSource? _activeMetricsSource;

    public static Activity? StartJobActivity(
        string operationName,
        string? traceParent = null,
        string? traceState = null,
        string? jobId = null,
        string? correlationId = null,
        string? storeName = null)
    {
        var hasParent = !string.IsNullOrWhiteSpace(traceParent)
                        && ActivityContext.TryParse(traceParent.Trim(), traceState, out var parentContext);
        var activity = hasParent
            ? ActivitySource.StartActivity(operationName, ActivityKind.Consumer, parentContext)
            : ActivitySource.StartActivity(operationName, ActivityKind.Consumer);

        if (activity is null)
        {
            return null;
        }

        if (!string.IsNullOrWhiteSpace(jobId))
        {
            activity.SetTag("yarax.job.id", jobId);
        }

        if (!string.IsNullOrWhiteSpace(correlationId))
        {
            activity.SetTag("yarax.correlation.id", correlationId);
        }

        if (!string.IsNullOrWhiteSpace(storeName))
        {
            activity.SetTag("yarax.store.name", storeName);
        }

        return activity;
    }

    public static Activity? StartVerdictPublishActivity(
        string sinkName,
        string jobId,
        Contracts.YaraXScanVerdict verdict)
    {
        var activity = ActivitySource.StartActivity("yarax.verdict.publish", ActivityKind.Producer);
        if (activity is null)
        {
            return null;
        }

        activity.SetTag("yarax.sink.name", sinkName);
        activity.SetTag("yarax.job.id", jobId);
        activity.SetTag("yarax.verdict", verdict.ToString());
        return activity;
    }

    public static (string? TraceParent, string? TraceState) ExtractTraceContext(Activity? activity = null)
    {
        var current = activity ?? Activity.Current;
        if (current is null)
        {
            return (null, null);
        }

        var traceParent = !string.IsNullOrWhiteSpace(current.Id)
            ? current.Id
            : null;
        var traceState = !string.IsNullOrWhiteSpace(current.TraceStateString)
            ? current.TraceStateString
            : null;
        return (traceParent, traceState);
    }

    public static void RecordJobOutcome(
        Activity? activity,
        string jobOutcome,
        double durationMilliseconds,
        Contracts.YaraXScanVerdict? verdict = null,
        string? failureCode = null)
    {
        if (activity is not null)
        {
            if (verdict.HasValue)
            {
                activity.SetTag("yarax.verdict", verdict.Value.ToString());
            }

            if (!string.IsNullOrWhiteSpace(failureCode))
            {
                activity.SetTag("yarax.failure_code", failureCode);
            }

            var isError = string.Equals(jobOutcome, "failed", StringComparison.Ordinal)
                          || string.Equals(jobOutcome, "dead_lettered", StringComparison.Ordinal)
                          || string.Equals(jobOutcome, "retried", StringComparison.Ordinal);
            activity.SetStatus(isError ? ActivityStatusCode.Error : ActivityStatusCode.Ok, jobOutcome);
        }

        var tag = new KeyValuePair<string, object?>(OutcomeTag, jobOutcome);
        JobsTotal.Add(1, tag);
        JobDurationMilliseconds.Record(durationMilliseconds, tag);
    }

    public static void RecordVerdictPublished(
        Activity? activity,
        string sinkName,
        bool succeeded)
    {
        var publishOutcome = succeeded ? "success" : ErrorOutcome;
        activity?.SetStatus(succeeded ? ActivityStatusCode.Ok : ActivityStatusCode.Error, publishOutcome);

        VerdictsPublishedTotal.Add(
            1,
            new KeyValuePair<string, object?>("sink", sinkName),
            new KeyValuePair<string, object?>(OutcomeTag, publishOutcome));
    }

    internal static IDisposable RegisterMetricsSource(
        IYaraXRulesProvider rulesProvider,
        IExecutionWorkerPool<YaraXScannerSession>? workerPool)
    {
        _ = RulesVersionGauge;
        _ = RulesCountGauge;
        _ = ActiveWorkersGauge;
        _ = QueueDepthGauge;

        var source = new MetricsSource(rulesProvider, workerPool);
        Volatile.Write(ref _activeMetricsSource, source);
        return new MetricsSourceRegistration(source);
    }

    internal static Activity? StartScanActivity(
        string operationName,
        long rulesVersion,
        long? expectedBytes = null)
    {
        var activity = ActivitySource.StartActivity(operationName, ActivityKind.Internal);
        if (activity is null)
        {
            return null;
        }

        activity.SetTag("yarax.rules.version", rulesVersion);
        if (expectedBytes.HasValue)
        {
            activity.SetTag(ScanBytesTag, expectedBytes.Value);
        }

        return activity;
    }

    internal static void RecordScanSuccess(
        Activity? activity,
        long scannedBytes,
        double durationMilliseconds,
        bool isMatch,
        int matchCount)
    {
        var scanOutcome = isMatch ? "match" : "clean";
        if (activity is not null)
        {
            activity.SetTag(ScanBytesTag, scannedBytes);
            activity.SetTag("yarax.scan.is_match", isMatch);
            activity.SetTag("yarax.scan.match_count", matchCount);
            activity.SetTag("yarax.scan.timeout", value: false);
            activity.SetStatus(ActivityStatusCode.Ok);
        }

        var tag = new KeyValuePair<string, object?>(OutcomeTag, scanOutcome);
        ScansTotal.Add(1, tag);
        ScanDurationMilliseconds.Record(durationMilliseconds, tag);
        ScanBytes.Record(scannedBytes, tag);
    }

    internal static void RecordScanFailure(
        Activity? activity,
        Exception exception,
        double durationMilliseconds,
        long? scannedBytes = null)
    {
        var (scanOutcome, isTimeout) = exception switch
        {
            YaraXPayloadTooLargeException => ("too_large", false),
            YaraXStagingBusyException => ("busy", false),
            YaraXException { ResultCode: Contracts.YaraXResultCode.ScanTimeout } => ("timeout", true),
            TimeoutException => ("timeout", true),
            _ => (ErrorOutcome, false),
        };

        if (activity is not null)
        {
            if (scannedBytes.HasValue)
            {
                activity.SetTag(ScanBytesTag, scannedBytes.Value);
            }

            activity.SetTag("yarax.scan.timeout", isTimeout);
            activity.SetStatus(ActivityStatusCode.Error, scanOutcome);
        }

        var tag = new KeyValuePair<string, object?>(OutcomeTag, scanOutcome);
        ScansTotal.Add(1, tag);
        ScanDurationMilliseconds.Record(durationMilliseconds, tag);
    }

    internal static void RecordRulesReload(
        Activity? activity,
        bool succeeded,
        long? version = null,
        int? ruleCount = null)
    {
        var reloadOutcome = succeeded ? "success" : ErrorOutcome;
        if (activity is not null)
        {
            if (version.HasValue)
            {
                activity.SetTag("yarax.rules.version", version.Value);
            }

            if (ruleCount.HasValue)
            {
                activity.SetTag("yarax.rules.count", ruleCount.Value);
            }

            activity.SetStatus(succeeded ? ActivityStatusCode.Ok : ActivityStatusCode.Error, reloadOutcome);
        }

        RulesReloadsTotal.Add(1, new KeyValuePair<string, object?>(OutcomeTag, reloadOutcome));
    }

    internal static void RecordForgeSync(
        Activity? activity,
        string syncOutcome,
        string? releaseTag = null,
        int? ruleCount = null)
    {
        if (activity is not null)
        {
            if (!string.IsNullOrWhiteSpace(releaseTag))
            {
                activity.SetTag("yarax.forge.release_tag", releaseTag);
            }

            if (ruleCount.HasValue)
            {
                activity.SetTag("yarax.rules.count", ruleCount.Value);
            }

            var isError = string.Equals(syncOutcome, ErrorOutcome, StringComparison.Ordinal);
            activity.SetStatus(isError ? ActivityStatusCode.Error : ActivityStatusCode.Ok, syncOutcome);
        }

        ForgeSyncsTotal.Add(1, new KeyValuePair<string, object?>(OutcomeTag, syncOutcome));
    }

    private static long ObserveRulesVersion()
    {
        var source = Volatile.Read(ref _activeMetricsSource);
        if (source is null)
        {
            return 0;
        }

        try
        {
            return source.RulesProvider.CurrentVersion;
        }
        catch (ObjectDisposedException)
        {
            return 0;
        }
    }

    private static int ObserveRulesCount()
    {
        var source = Volatile.Read(ref _activeMetricsSource);
        if (source is null)
        {
            return 0;
        }

        try
        {
            return source.RulesProvider.CurrentVersion > 0
                ? source.RulesProvider.GetRulesStatus().RuleCount
                : 0;
        }
        catch (ObjectDisposedException)
        {
            return 0;
        }
    }

    private static int ObserveActiveWorkers()
    {
        var source = Volatile.Read(ref _activeMetricsSource);
        if (source?.WorkerPool is null)
        {
            return 0;
        }

        try
        {
            var snapshot = source.WorkerPool.GetSnapshot();
            return Math.Max(0, snapshot.InitializedWorkerCount - snapshot.FaultedWorkerCount);
        }
        catch (ObjectDisposedException)
        {
            return 0;
        }
    }

    private static int ObserveQueueDepth()
    {
        var source = Volatile.Read(ref _activeMetricsSource);
        if (source?.WorkerPool is null)
        {
            return 0;
        }

        try
        {
            return source.WorkerPool.GetSnapshot().QueueDepth;
        }
        catch (ObjectDisposedException)
        {
            return 0;
        }
    }

    private sealed class MetricsSource(
        IYaraXRulesProvider rulesProvider,
        IExecutionWorkerPool<YaraXScannerSession>? workerPool)
    {
        public IYaraXRulesProvider RulesProvider { get; } = rulesProvider;

        public IExecutionWorkerPool<YaraXScannerSession>? WorkerPool { get; } = workerPool;
    }

    private sealed class MetricsSourceRegistration(MetricsSource source) : IDisposable
    {
        private int _disposed;

        public void Dispose()
        {
            if (Interlocked.Exchange(ref _disposed, 1) == 0)
            {
                Interlocked.CompareExchange(ref _activeMetricsSource, value: null, comparand: source);
            }
        }
    }
}
