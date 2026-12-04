using System;
using AdaskoTheBeAsT.Interop.Execution.Hosting;
using AdaskoTheBeAsT.YaraX.Interop;
using AdaskoTheBeAsT.YaraX.Storage.Abstractions;
using AdaskoTheBeAsT.YaraX.Storage.FileSystem;
using AdaskoTheBeAsT.YaraX.Worker.Extensions;
using AdaskoTheBeAsT.YaraX.Worker.Hosting;
using AdaskoTheBeAsT.YaraX.Worker.Options;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

namespace AdaskoTheBeAsT.YaraX.Worker;

public class Program
{
    protected Program()
    {
    }

    public static void Main(string[] args)
    {
        var builder = WebApplication.CreateBuilder(args);

        builder.WebHost.ConfigureKestrel(static options =>
        {
            options.AddServerHeader = false;
            options.Limits.MaxRequestBodySize = 16 * 1024;
            options.Limits.MaxConcurrentConnections = 128;
        });

        var otelInfo = builder.AddOptionalYaraXOpenTelemetry();

        builder.Services.AddOptions<YaraXConfiguration>()
            .BindConfiguration(nameof(YaraXConfiguration));

        builder.Services.AddOptions<YaraXWorkerPipelineOptions>()
            .BindConfiguration(YaraXWorkerPipelineOptions.SectionName);

        builder.Services.AddOptions<WorkerHostOptions>()
            .BindConfiguration(WorkerHostOptions.SectionName)
            .Validate(
                static o => o.UnhealthyBrokerFailureThreshold > 0
                            && o.ShutdownDrainTimeout > TimeSpan.Zero
                            && o.InitialErrorBackoff >= TimeSpan.Zero
                            && o.MaxErrorBackoff >= o.InitialErrorBackoff
                            && o.MinFreeSpoolBytesToReceive >= 0,
                "YaraXWorkerHost configuration contains invalid threshold or timeout values.")
            .ValidateOnStart();

        builder.AddResilientYaraForgeHttpClient();
        builder.Services.AddYaraXInterop();
        builder.Services.AddYaraXWorkerPipeline();
        builder.Services.AddYaraXFileSystemPayloadStores(builder.Configuration);
        builder.Services.AddConfiguredCloudProviders(builder.Configuration);

        builder.Services.AddSingleton<WorkerConsumerHealthState>();
        builder.Services.AddHostedService<YaraXWorkerConsumerHostedService>();

        builder.Services.AddHealthChecks()
            .AddExecutionWorkerPoolHealthCheck<YaraXScannerSession>("yarax_workers", tags: ["ready"])
            .AddCheck<WorkerReadinessHealthCheck>("yarax_worker_consumer", tags: ["ready"]);

        var app = builder.Build();

        var startupLogger = app.Services.GetRequiredService<ILoggerFactory>().CreateLogger<Program>();
        otelInfo.LogIfEnabled(startupLogger);

        app.MapWorkerHealthProbes();

        app.Run();
    }
}
