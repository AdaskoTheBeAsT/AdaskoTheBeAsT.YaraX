using System;
using System.Threading;
using System.Threading.Tasks;
using AdaskoTheBeAsT.Interop.Execution;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;

namespace AdaskoTheBeAsT.YaraX.Interop;

internal sealed class YaraXSpoolAndMetricsHostedService
    : IHostedService,
        IDisposable
{
    private readonly YaraXSpoolAdmissionGate _spoolGate;
    private readonly IYaraXRulesProvider _rulesProvider;
    private readonly IExecutionWorkerPool<YaraXScannerSession>? _workerPool;
    private readonly IOptions<YaraXConfiguration> _configuration;
    private readonly ILogger<YaraXSpoolAndMetricsHostedService> _logger;
    private IDisposable? _metricsRegistration;
    private int _disposed;

    public YaraXSpoolAndMetricsHostedService(
        YaraXSpoolAdmissionGate spoolGate,
        IYaraXRulesProvider rulesProvider,
        IOptions<YaraXConfiguration> configuration,
        ILogger<YaraXSpoolAndMetricsHostedService>? logger = null,
        IExecutionWorkerPool<YaraXScannerSession>? workerPool = null)
    {
        ArgumentNullException.ThrowIfNull(spoolGate);
        ArgumentNullException.ThrowIfNull(rulesProvider);
        ArgumentNullException.ThrowIfNull(configuration);

        _spoolGate = spoolGate;
        _rulesProvider = rulesProvider;
        _workerPool = workerPool;
        _configuration = configuration;
        _logger = logger ?? NullLogger<YaraXSpoolAndMetricsHostedService>.Instance;
    }

    public Task StartAsync(CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();

        if (_configuration.Value.CleanupAbandonedSpoolFilesOnStartup)
        {
            var removed = _spoolGate.CleanupAbandonedSpoolFiles();
            if (removed > 0)
            {
                YaraXLogMessages.LogAbandonedSpoolFilesCleaned(_logger, removed, _configuration.Value.TempDirectory);
            }
        }

        _metricsRegistration?.Dispose();
        _metricsRegistration = YaraXTelemetry.RegisterMetricsSource(_rulesProvider, _workerPool);
        return Task.CompletedTask;
    }

    public Task StopAsync(CancellationToken cancellationToken)
    {
        ReleaseMetricsRegistration();
        return Task.CompletedTask;
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        _metricsRegistration?.Dispose();
        _metricsRegistration = null;
    }

    private void ReleaseMetricsRegistration() => Interlocked.Exchange(ref _metricsRegistration, value: null)?.Dispose();
}
