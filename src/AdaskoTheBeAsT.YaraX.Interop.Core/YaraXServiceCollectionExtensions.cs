using System;
using AdaskoTheBeAsT.Interop.Execution;
using AdaskoTheBeAsT.Interop.Execution.Hosting;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;

namespace AdaskoTheBeAsT.YaraX.Interop;

public static class YaraXServiceCollectionExtensions
{
    public static IServiceCollection AddYaraXInterop(
        this IServiceCollection services,
        Action<YaraXConfiguration>? configure = null)
    {
        ArgumentNullException.ThrowIfNull(services);

        var options = services.AddOptions<YaraXConfiguration>()
            .Validate(
                IsValidConfiguration,
                "Invalid YaraXConfiguration: WorkerCount must be 1-64; QueueCapacity, MaxFileBytes (<= 2 GiB), MaxInMemoryScanBytes, SpoolBudgetBytes, MaxConcurrentSpools, DefaultExecutionTimeoutSeconds, HotReload.PollInterval, YaraForge.UpdateInterval, YaraForge.HttpTimeout, and YaraForge.MaxDownloadBytes must be positive; MaxJsonScanBytes (when set) must be positive and <= MaxInMemoryScanBytes; ScanTimeoutSeconds, MaxMatchesPerPattern, and HotReload.DebounceDelay must be non-negative; YaraForge.Package must be Core, Extended, or Full; and at least one rule source must be configured unless AllowEmptyRules is true.")
            .ValidateOnStart();

        if (configure is not null)
        {
            options.Configure(configure);
        }

        services.TryAddSingleton<YaraXSpoolAdmissionGate>();
        services.TryAddSingleton<IYaraXSpoolCapacityMonitor>(static sp =>
            sp.GetRequiredService<YaraXSpoolAdmissionGate>());
        services.TryAddSingleton<IYaraXRulesProvider, YaraXRulesProvider>();
        services.TryAddSingleton<IYaraForgeRuleSyncService, YaraForgeRuleSyncService>();

        // Register the optional YARA Forge startup/periodic updater BEFORE the worker pool so
        // an empty mounted folder can perform its initial download+compile before workers start.
        services.AddHostedService<YaraForgeRuleUpdaterHostedService>();

        services.AddExecutionWorkerPoolHostedService<YaraXScannerSession>(
            (
                sp,
                _,
                cancellationToken) =>
            {
                cancellationToken.ThrowIfCancellationRequested();
                var rulesProvider = sp.GetRequiredService<IYaraXRulesProvider>();
                var configuration = sp.GetRequiredService<IOptions<YaraXConfiguration>>().Value;
                return new YaraXScannerSession(rulesProvider, configuration);
            },
            (
                sp,
                poolOptions) =>
            {
                var configuration = sp.GetRequiredService<IOptions<YaraXConfiguration>>().Value;
                poolOptions.Name = "YaraXWorkerPool";
                poolOptions.WorkerCount = configuration.WorkerCount;
                poolOptions.QueueCapacity = configuration.QueueCapacity;
                poolOptions.MaxOperationsPerSession = configuration.MaxOperationsPerSession;
                poolOptions.UseStaThread = false;
                poolOptions.DisposeTimeout = TimeSpan.FromSeconds(10);
                poolOptions.SchedulingStrategy = SchedulingStrategy.LeastQueued;
                poolOptions.ShutdownMode = ExecutionShutdownMode.Drain;
            });

        services.AddHostedService<YaraXSpoolAndMetricsHostedService>();
        services.AddHostedService<YaraXRulesMonitorHostedService>();
        services.TryAddSingleton<IYaraXScannerService>(sp => new YaraXScannerService(
            sp.GetRequiredService<IExecutionDispatcher<YaraXScannerSession>>(),
            sp.GetRequiredService<IYaraXRulesProvider>(),
            sp.GetRequiredService<IOptions<YaraXConfiguration>>(),
            sp.GetRequiredService<YaraXSpoolAdmissionGate>()));
        return services;
    }

    private static bool IsValidConfiguration(YaraXConfiguration config) =>
        ExecutionPoolConfiguration.IsValid(
            config.WorkerCount,
            config.QueueCapacity,
            config.DefaultExecutionTimeoutSeconds,
            maximumWorkers: 64,
            maxOperationsPerSession: config.MaxOperationsPerSession)
        && config.ScanTimeoutSeconds is >= 0 and <= ExecutionPoolConfiguration.MaximumTimeoutSeconds
        && config.MaxFileBytes is > 0 and <= YaraXConfiguration.MaximumSupportedFileBytes
        && config.MaxInMemoryScanBytes > 0
        && (!config.MaxJsonScanBytes.HasValue
            || (config.MaxJsonScanBytes.Value > 0
                && config.MaxJsonScanBytes.Value <= config.MaxInMemoryScanBytes))
        && config.SpoolBudgetBytes > 0
        && config.MaxConcurrentSpools > 0
        && config.MaxMatchesPerPattern >= 0
        && config.HotReload.PollInterval > TimeSpan.Zero
        && config.HotReload.DebounceDelay >= TimeSpan.Zero
        && Enum.IsDefined(config.YaraForge.Package)
        && config.YaraForge.UpdateInterval > TimeSpan.Zero
        && config.YaraForge.HttpTimeout > TimeSpan.Zero
        && config.YaraForge.MaxDownloadBytes > 0
        && (config.AllowEmptyRules || config.HasRuleSourceConfigured());
}
