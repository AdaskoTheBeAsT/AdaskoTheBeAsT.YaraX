using System;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;

namespace AdaskoTheBeAsT.YaraX.Interop;

/// <summary>
/// Optional background service that synchronizes YARA Forge rules into the configured
/// mounted directory on startup (blocking only if no cached package rules exist yet)
/// and periodically thereafter.
/// </summary>
internal sealed class YaraForgeRuleUpdaterHostedService(
    IYaraForgeRuleSyncService syncService,
    IYaraXRulesProvider rulesProvider,
    IOptions<YaraXConfiguration> options,
    ILogger<YaraForgeRuleUpdaterHostedService>? logger = null)
    : BackgroundService
{
    private readonly ILogger<YaraForgeRuleUpdaterHostedService> _logger =
        logger ?? NullLogger<YaraForgeRuleUpdaterHostedService>.Instance;

    private bool _runImmediateBackgroundCheck;

    public override async Task StartAsync(CancellationToken cancellationToken)
    {
        var forge = options.Value.YaraForge;
        if (!forge.AutoUpdate)
        {
            return;
        }

        var ranStartupSync = false;
        if (forge.SyncOnStartup
            && !HasCachedConfiguredPackage(rulesProvider))
        {
            ranStartupSync = true;
            try
            {
                _ = await syncService.SyncAsync(
                        new YaraForgeSyncRequest
                        {
                            ReloadProvider = true,
                        },
                        cancellationToken)
                    .ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                YaraXLogMessages.LogStartupSyncFailed(_logger, ex);
            }
        }

        _runImmediateBackgroundCheck = forge.SyncOnStartup && !ranStartupSync;
        await base.StartAsync(cancellationToken).ConfigureAwait(false);
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        var forge = options.Value.YaraForge;
        if (!forge.AutoUpdate)
        {
            return;
        }

        if (_runImmediateBackgroundCheck)
        {
            await TrySyncOnceAsync(stoppingToken).ConfigureAwait(false);
        }

        using var timer = new PeriodicTimer(forge.UpdateInterval);
        try
        {
            while (await timer.WaitForNextTickAsync(stoppingToken).ConfigureAwait(false))
            {
                await TrySyncOnceAsync(stoppingToken).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException ex) when (stoppingToken.IsCancellationRequested)
        {
            _ = ex;
        }
    }

    private static bool HasCachedConfiguredPackage(IYaraXRulesProvider provider) =>
        provider is YaraXRulesProvider concreteProvider
        && concreteProvider.HasCachedYaraForgeRulesForConfiguredPackage();

    private async Task TrySyncOnceAsync(CancellationToken cancellationToken)
    {
        try
        {
            _ = await syncService.SyncAsync(
                    new YaraForgeSyncRequest
                    {
                        ReloadProvider = true,
                    },
                    cancellationToken)
                .ConfigureAwait(false);
        }
        catch (OperationCanceledException ex) when (cancellationToken.IsCancellationRequested)
        {
            _ = ex;
        }
        catch (Exception ex)
        {
            YaraXLogMessages.LogScheduledSyncFailed(_logger, ex);
        }
    }
}
