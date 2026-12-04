using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using AdaskoTheBeAsT.YaraX.Contracts;
using AdaskoTheBeAsT.YaraX.Interop;
using AdaskoTheBeAsT.YaraX.Storage.Abstractions;
using AdaskoTheBeAsT.YaraX.Storage.FileSystem;
using AdaskoTheBeAsT.YaraX.Worker.Hosting;
using AdaskoTheBeAsT.YaraX.Worker.Options;
using Alba;
using AwesomeAssertions;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Diagnostics.HealthChecks;
using Microsoft.Extensions.Logging.Abstractions;
using Moq;
using Xunit;
using MsOptions = Microsoft.Extensions.Options.Options;

#pragma warning disable SCS0018, SEC0116 // Unit tests manage isolated temp directories under Path.GetTempPath().

namespace AdaskoTheBeAsT.YaraX.Worker.Test;

public sealed class WorkerEndToEndAndBackpressureTests
{
    [Fact]
    public async Task WorkerConsumerShouldScanCleanAndMarkerFilesEndToEndWithNativeYaraXAsync()
    {
        var tempRoot = Path.Combine(Path.GetTempPath(), $"yarax-worker-e2e-{Guid.NewGuid():N}");
        var rulesDir = Path.Combine(tempRoot, "rules");
        var storeDir = Path.Combine(tempRoot, "quarantine");
        var spoolDir = Path.Combine(tempRoot, "spool");
        Directory.CreateDirectory(rulesDir);
        Directory.CreateDirectory(storeDir);
        Directory.CreateDirectory(spoolDir);

        try
        {
            await File.WriteAllTextAsync(
                Path.Combine(rulesDir, "smoke.yar"),
                """
                rule AdaskoTheBeAsT_Worker_Smoke
                {
                    strings:
                        $m = "ADASKOTHEBEAST-YARAX-TEST-MARKER-7F9A3C"
                    condition:
                        $m
                }
                """,
                TestContext.Current.CancellationToken);

            await File.WriteAllTextAsync(
                Path.Combine(storeDir, "clean.txt"),
                "completely benign payload",
                Encoding.UTF8,
                TestContext.Current.CancellationToken);

            await File.WriteAllTextAsync(
                Path.Combine(storeDir, "infected.txt"),
                "contains ADASKOTHEBEAST-YARAX-TEST-MARKER-7F9A3C marker",
                Encoding.UTF8,
                TestContext.Current.CancellationToken);

            var cleanJob = new YaraXScanJob
            {
                JobId = "job-clean",
                StoreName = "local-q",
                ObjectKey = "clean.txt",
                ReplySinkName = "capture",
            };
            var infectedJob = new YaraXScanJob
            {
                JobId = "job-infected",
                StoreName = "local-q",
                ObjectKey = "infected.txt",
                ReplySinkName = "capture",
            };

            var source = new InMemoryScanJobSource("mem-source", [cleanJob, infectedJob]);
            var sink = new CapturingVerdictSink("capture");

            var services = new ServiceCollection();
            services.AddLogging();
            services.Configure<YaraXConfiguration>(o =>
            {
                o.RulesDirectory = rulesDir;
                o.TempDirectory = spoolDir;
                o.WorkerCount = 2;
                o.MaxConcurrentSpools = 4;
                o.HotReload.Enabled = false;
            });
            services.AddYaraXInterop();
            services.AddYaraXWorkerPipeline(o =>
            {
                o.DefaultLockRenewInterval = TimeSpan.Zero;
                o.ReceiveWaitTime = TimeSpan.FromMilliseconds(50);
                o.IdleBackoffDelay = TimeSpan.FromMilliseconds(20);
            });
            services.AddSingleton<IYaraXPayloadStore>(
                new FileSystemPayloadStore(
                    new FileSystemPayloadStoreOptions
                    {
                        StoreName = "local-q",
                        RootDirectory = storeDir,
                        ReadMode = YaraXPayloadReadMode.StreamToSpool,
                    }));
            services.AddSingleton<IYaraXScanJobSource>(source);
            services.AddSingleton<IYaraXVerdictSink>(sink);
            services.AddSingleton<WorkerConsumerHealthState>();
            services.AddSingleton(MsOptions.Create(new WorkerHostOptions()));
            services.AddSingleton<YaraXWorkerConsumerHostedService>();

            await using var provider = services.BuildServiceProvider();
            var hostedServices = provider.GetServices<Microsoft.Extensions.Hosting.IHostedService>();
            foreach (var hs in hostedServices)
            {
                await hs.StartAsync(TestContext.Current.CancellationToken);
            }

            var consumer = provider.GetRequiredService<YaraXWorkerConsumerHostedService>();
            await consumer.StartAsync(TestContext.Current.CancellationToken);

            var deadline = DateTimeOffset.UtcNow.AddSeconds(15);
            while (sink.Results.Count < 2
                   && DateTimeOffset.UtcNow < deadline)
            {
                await Task.Delay(50, TestContext.Current.CancellationToken);
            }

            await consumer.StopAsync(TestContext.Current.CancellationToken);
            foreach (var hs in hostedServices)
            {
                await hs.StopAsync(TestContext.Current.CancellationToken);
            }

            sink.Results.Should().HaveCount(2);
            sink.Results["job-clean"].Verdict.Should().Be(YaraXScanVerdict.Clean);
            sink.Results["job-infected"].Verdict.Should().Be(YaraXScanVerdict.Infected);
            sink.Results["job-infected"].ScanResult!.Matches
                .Should()
                .ContainSingle(m => m.Identifier == "AdaskoTheBeAsT_Worker_Smoke");
            source.CompletedDeliveryIds.Should().HaveCount(2);
        }
        finally
        {
            if (Directory.Exists(tempRoot))
            {
                Directory.Delete(tempRoot, recursive: true);
            }
        }
    }

    [Fact]
    public async Task WorkerConsumerShouldNotReceiveMessagesWhenSpoolCapacityIsExhaustedAsync()
    {
        var source = new Mock<IYaraXScanJobSource>(MockBehavior.Strict);
        source.SetupGet(s => s.SourceName).Returns("throttled");
        var receiveCalls = 0;
        source
            .Setup(s => s.ReceiveAsync(It.IsAny<int>(), It.IsAny<TimeSpan>(), It.IsAny<CancellationToken>()))
            .Callback(() => Interlocked.Increment(ref receiveCalls))
            .ReturnsAsync([]);

        var capacityMonitor = new Mock<IYaraXSpoolCapacityMonitor>(MockBehavior.Strict);
        capacityMonitor.SetupGet(m => m.MaxConcurrentSpools).Returns(4);
        capacityMonitor.SetupGet(m => m.ActiveSpools).Returns(0);
        capacityMonitor.Setup(m => m.HasCapacity(It.IsAny<long>())).Returns(value: false);

        using var consumer = new YaraXWorkerConsumerHostedService(
            [source.Object],
            new Mock<IYaraXScanJobProcessor>(MockBehavior.Strict).Object,
            capacityMonitor.Object,
            new WorkerConsumerHealthState(),
            MsOptions.Create(
                new YaraXConfiguration
                {
                    WorkerCount = 4,
                    MaxConcurrentSpools = 4,
                    SpoolBudgetBytes = 1024 * 1024,
                }),
            MsOptions.Create(
                new YaraXWorkerPipelineOptions
                {
                    MaxConcurrency = 2,
                    CapacityBackoffDelay = TimeSpan.FromMilliseconds(20),
                }),
            MsOptions.Create(new WorkerHostOptions()),
            NullLogger<YaraXWorkerConsumerHostedService>.Instance);

        consumer.EffectiveConcurrency.Should().Be(2);

        await consumer.StartAsync(TestContext.Current.CancellationToken);
        await Task.Delay(120, TestContext.Current.CancellationToken);
        await consumer.StopAsync(TestContext.Current.CancellationToken);

        receiveCalls.Should().Be(0);
    }

    [Fact]
    public async Task WorkerReadinessHealthCheckShouldReflectSourceRequirementAndBrokerFailuresAsync()
    {
        var monitor = new Mock<IYaraXSpoolCapacityMonitor>(MockBehavior.Strict);
        monitor.SetupGet(m => m.ActiveSpools).Returns(0);
        monitor.SetupGet(m => m.AvailableSpoolBytes).Returns(1024);

        var healthState = new WorkerConsumerHealthState();
        var strictCheck = new WorkerReadinessHealthCheck(
            [],
            [],
            [],
            monitor.Object,
            healthState,
            MsOptions.Create(
                new WorkerHostOptions
                {
                    RequireJobSourcesForReadiness = true,
                }));

        var strictResult = await strictCheck.CheckHealthAsync(
            new HealthCheckContext(),
            TestContext.Current.CancellationToken);
        strictResult.Status.Should().Be(HealthStatus.Unhealthy);

        healthState.RecordSourceReceiveFailure("src-a");
        healthState.RecordSourceReceiveFailure("src-a");
        var sourceMock = new Mock<IYaraXScanJobSource>(MockBehavior.Strict);
        var failingCheck = new WorkerReadinessHealthCheck(
            [sourceMock.Object],
            [],
            [],
            monitor.Object,
            healthState,
            MsOptions.Create(
                new WorkerHostOptions
                {
                    UnhealthyBrokerFailureThreshold = 2,
                }));

        var failingResult = await failingCheck.CheckHealthAsync(
            new HealthCheckContext(),
            TestContext.Current.CancellationToken);
        failingResult.Status.Should().Be(HealthStatus.Unhealthy);
    }

    [Fact]
    public async Task HeadlessWorkerHostShouldExposeOnlyHealthProbesAndNotPublicScanIngressAsync()
    {
        await using var host = await AlbaHost.For<Program>();

        await host.Scenario(s =>
        {
            s.Get.Url("/health/live");
            s.StatusCodeShouldBeOk();
        });

        await host.Scenario(s =>
        {
            s.Get.Url("/health/ready");
            s.StatusCodeShouldBeOk();
        });

        await host.Scenario(s =>
        {
            s.Post.Url("/api/v1/scan");
            s.StatusCodeShouldBe(HttpStatusCode.NotFound);
        });
    }

    private sealed class CapturingVerdictSink(string sinkName) : IYaraXVerdictSink
    {
        public string SinkName { get; } = sinkName;

        public ConcurrentDictionary<string, YaraXScanJobResult> Results { get; } = new(StringComparer.Ordinal);

        public Task PublishAsync(
            YaraXScanJobResult result,
            YaraXVerdictPublishContext? context = null,
            CancellationToken cancellationToken = default)
        {
            Results[result.JobId] = result;
            return Task.CompletedTask;
        }
    }

    private sealed class InMemoryScanJobSource(
        string sourceName,
        IEnumerable<YaraXScanJob> jobs)
        : IYaraXScanJobSource
    {
        private readonly ConcurrentQueue<YaraXScanJob> _queue = new(jobs);

        public string SourceName { get; } = sourceName;

        public ConcurrentBag<string> CompletedDeliveryIds { get; } = [];

        public Task<IReadOnlyList<IYaraXScanJobLease>> ReceiveAsync(
            int maxMessages,
            TimeSpan maxWaitTime,
            CancellationToken cancellationToken = default)
        {
            var batch = new List<IYaraXScanJobLease>();
            while (batch.Count < maxMessages
                   && _queue.TryDequeue(out var job))
            {
                batch.Add(new InMemoryLease(job, CompletedDeliveryIds));
            }

            return Task.FromResult<IReadOnlyList<IYaraXScanJobLease>>(batch);
        }

        private sealed class InMemoryLease(
            YaraXScanJob job,
            ConcurrentBag<string> completed)
            : IYaraXScanJobLease
        {
            public string DeliveryId { get; } = $"dlv-{job.JobId}";

            public int DeliveryCount => 1;

            public YaraXScanJob Job { get; } = job;

            public string? ParseFailureReason => null;

            public string? TraceParent => null;

            public string? TraceState => null;

            public TimeSpan? RecommendedRenewInterval => null;

            public Task RenewLockAsync(CancellationToken cancellationToken = default) => Task.CompletedTask;

            public Task CompleteAsync(CancellationToken cancellationToken = default)
            {
                completed.Add(DeliveryId);
                return Task.CompletedTask;
            }

            public Task AbandonAsync(
                TimeSpan? visibilityDelay = null,
                string? reason = null,
                CancellationToken cancellationToken = default) =>
                Task.CompletedTask;

            public Task DeadLetterAsync(
                string reason,
                string? description = null,
                CancellationToken cancellationToken = default) =>
                Task.CompletedTask;

            public ValueTask DisposeAsync() => ValueTask.CompletedTask;
        }
    }
}
