using System;

namespace AdaskoTheBeAsT.YaraX.Worker.Options;

public sealed class WorkerHostOptions
{
    public const string SectionName = "YaraXWorkerHost";

    /// <summary>
    /// When <c>true</c>, <c>/health/ready</c> reports <c>Unhealthy</c> if zero <c>IYaraXScanJobSource</c>
    /// instances are registered. Keep <c>false</c> for local container smoke tests without queue credentials,
    /// and enable in production clusters so misconfigured deployments fail readiness probes.
    /// </summary>
    public bool RequireJobSourcesForReadiness { get; set; }

    /// <summary>
    /// Number of consecutive broker receive failures on a job source before <c>/health/ready</c> reports degraded/unhealthy.
    /// </summary>
    public int UnhealthyBrokerFailureThreshold { get; set; } = 5;

    /// <summary>
    /// Maximum time to wait for in-flight scan jobs to finish publishing verdicts and completing leases during shutdown.
    /// </summary>
    public TimeSpan ShutdownDrainTimeout { get; set; } = TimeSpan.FromSeconds(30);

    /// <summary>
    /// Initial backoff delay after a transient broker receive failure.
    /// </summary>
    public TimeSpan InitialErrorBackoff { get; set; } = TimeSpan.FromSeconds(1);

    /// <summary>
    /// Maximum exponential backoff delay between broker receive retries.
    /// </summary>
    public TimeSpan MaxErrorBackoff { get; set; } = TimeSpan.FromSeconds(30);

    /// <summary>
    /// Minimum free spool bytes required before pulling new messages from cloud queues.
    /// When <c>0</c>, defaults to <c>min(MaxFileBytes, SpoolBudgetBytes / 4)</c>.
    /// </summary>
    public long MinFreeSpoolBytesToReceive { get; set; }
}
