using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using AdaskoTheBeAsT.YaraX.Interop;
using AdaskoTheBeAsT.YaraX.Storage.Abstractions;
using AdaskoTheBeAsT.YaraX.Worker.Options;
using Microsoft.Extensions.Diagnostics.HealthChecks;
using Microsoft.Extensions.Options;

namespace AdaskoTheBeAsT.YaraX.Worker.Hosting;

public sealed class WorkerReadinessHealthCheck(
    IEnumerable<IYaraXScanJobSource> jobSources,
    IEnumerable<IYaraXPayloadStore> payloadStores,
    IEnumerable<IYaraXVerdictSink> verdictSinks,
    IYaraXSpoolCapacityMonitor spoolCapacityMonitor,
    WorkerConsumerHealthState healthState,
    IOptions<WorkerHostOptions> hostOptions)
    : IHealthCheck
{
    private readonly int _sourceCount = jobSources.Count();
    private readonly int _storeCount = payloadStores.Count();
    private readonly int _sinkCount = verdictSinks.Count();
    private readonly IYaraXSpoolCapacityMonitor _spoolCapacityMonitor = spoolCapacityMonitor;
    private readonly WorkerConsumerHealthState _healthState = healthState;
    private readonly WorkerHostOptions _hostOptions = hostOptions.Value;

    public Task<HealthCheckResult> CheckHealthAsync(
        HealthCheckContext context,
        CancellationToken cancellationToken = default)
    {
        var data = new Dictionary<string, object>(StringComparer.Ordinal)
        {
            [nameof(jobSources)] = _sourceCount,
            [nameof(payloadStores)] = _storeCount,
            [nameof(verdictSinks)] = _sinkCount,
            ["inFlightJobs"] = _healthState.InFlightJobs,
            ["processedJobs"] = _healthState.ProcessedJobs,
            ["activeSpools"] = _spoolCapacityMonitor.ActiveSpools,
            ["availableSpoolBytes"] = _spoolCapacityMonitor.AvailableSpoolBytes,
        };

        if (_hostOptions.RequireJobSourcesForReadiness
            && _sourceCount == 0)
        {
            return Task.FromResult(
                HealthCheckResult.Unhealthy(
                    "No IYaraXScanJobSource is configured while RequireJobSourcesForReadiness is enabled.",
                    data: data));
        }

        var unhealthySources = _healthState.GetUnhealthySources(_hostOptions.UnhealthyBrokerFailureThreshold);
        if (unhealthySources.Count > 0)
        {
            data[nameof(unhealthySources)] = string.Join(", ", unhealthySources);
            return Task.FromResult(
                HealthCheckResult.Unhealthy(
                    $"One or more job sources exceeded the broker failure threshold: {string.Join(", ", unhealthySources)}.",
                    data: data));
        }

        return Task.FromResult(
            HealthCheckResult.Healthy(
                "YARA-X async worker consumer is ready.",
                data: data));
    }
}
