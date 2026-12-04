using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using AdaskoTheBeAsT.YaraX.Contracts;
using AdaskoTheBeAsT.YaraX.Interop;
using AwesomeAssertions;
using Microsoft.Extensions.Options;
using Moq;
using Xunit;

namespace AdaskoTheBeAsT.YaraX.Storage.Abstractions.Test;

public sealed class YaraXScanJobProcessorTests
{
    [Fact]
    public async Task ProcessAsyncShouldPublishCleanVerdictBeforeCompletingLeaseAsync()
    {
        var order = new List<string>();
        var job = CreateJob();
        var lease = CreateLeaseMock(job, order);
        var refScanner = new Mock<IYaraXReferenceScannerService>(MockBehavior.Strict);
        refScanner
            .Setup(s => s.ScanReferenceAsync(
                It.IsAny<YaraXScanReferenceRequest>(),
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(
                new YaraXReferenceScanResult
                {
                    StoreName = job.StoreName,
                    ObjectKey = job.ObjectKey,
                    ScannedVersion = "etag-1",
                    RulesVersion = 7,
                    ScanResult = new YaraXScanResult
                    {
                        Matches = [],
                        DurationMilliseconds = 1.2,
                        ScannedBytes = 128,
                    },
                });

        var sink = new Mock<IYaraXVerdictSink>(MockBehavior.Strict);
        sink.SetupGet(s => s.SinkName).Returns("verdicts");
        YaraXScanJobResult? published = null;
        YaraXVerdictPublishContext? publishContext = null;
        sink
            .Setup(s => s.PublishAsync(
                It.IsAny<YaraXScanJobResult>(),
                It.IsAny<YaraXVerdictPublishContext?>(),
                It.IsAny<CancellationToken>()))
            .Callback<YaraXScanJobResult, YaraXVerdictPublishContext?, CancellationToken>((
                r,
                ctx,
                _) =>
            {
                order.Add("publish");
                published = r;
                publishContext = ctx;
            })
            .Returns(Task.CompletedTask);

        var scannerService = CreateScannerServiceMock(7);
        var processor = new YaraXScanJobProcessor(
            refScanner.Object,
            new YaraXVerdictSinkResolver([sink.Object]),
            scannerService.Object,
            Options.Create(
                new YaraXWorkerPipelineOptions
                {
                    DefaultLockRenewInterval = TimeSpan.Zero,
                }));

        var outcome = await processor.ProcessAsync(lease.Object, TestContext.Current.CancellationToken);

        outcome.Should().Be(YaraXJobProcessingOutcome.CompletedClean);
        order.Should().ContainInOrder("publish", "complete");
        published.Should().NotBeNull();
        published.Verdict.Should().Be(YaraXScanVerdict.Clean);
        published.RulesVersion.Should().Be(7);
        publishContext.Should().NotBeNull();
        publishContext.TraceParent.Should().NotBeNullOrWhiteSpace();
    }

    [Fact]
    public async Task ProcessAsyncShouldPublishInfectedVerdictWhenRulesMatchAsync()
    {
        var job = CreateJob();
        var lease = CreateLeaseMock(job);
        var refScanner = new Mock<IYaraXReferenceScannerService>(MockBehavior.Strict);
        refScanner
            .Setup(s => s.ScanReferenceAsync(
                It.IsAny<YaraXScanReferenceRequest>(),
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(
                new YaraXReferenceScanResult
                {
                    StoreName = job.StoreName,
                    ObjectKey = job.ObjectKey,
                    ScannedVersion = "etag-1",
                    RulesVersion = 9,
                    ScanResult = new YaraXScanResult
                    {
                        Matches =
                        [
                            new YaraXRuleMatch
                            {
                                Identifier = "Test_Malware_Rule",
                                Namespace = "default",
                                Tags = ["test"],
                                Metadata = [],
                                Patterns = [],
                            },
                        ],
                        DurationMilliseconds = 2.5,
                        ScannedBytes = 512,
                    },
                });

        var sink = new Mock<IYaraXVerdictSink>(MockBehavior.Strict);
        sink.SetupGet(s => s.SinkName).Returns("verdicts");
        YaraXScanJobResult? published = null;
        sink
            .Setup(s => s.PublishAsync(
                It.IsAny<YaraXScanJobResult>(),
                It.IsAny<YaraXVerdictPublishContext?>(),
                It.IsAny<CancellationToken>()))
            .Callback<YaraXScanJobResult, YaraXVerdictPublishContext?, CancellationToken>((
                r,
                _,
                _) => published = r)
            .Returns(Task.CompletedTask);

        var scannerService = CreateScannerServiceMock(9);
        var processor = new YaraXScanJobProcessor(
            refScanner.Object,
            new YaraXVerdictSinkResolver([sink.Object]),
            scannerService.Object,
            Options.Create(
                new YaraXWorkerPipelineOptions
                {
                    DefaultLockRenewInterval = TimeSpan.Zero,
                }));

        var outcome = await processor.ProcessAsync(lease.Object, TestContext.Current.CancellationToken);

        outcome.Should().Be(YaraXJobProcessingOutcome.CompletedInfected);
        published.Should().NotBeNull();
        published.Verdict.Should().Be(YaraXScanVerdict.Infected);
        published.ScanResult!.Matches.Should().ContainSingle(m => m.Identifier == "Test_Malware_Rule");
    }

    [Fact]
    public async Task ProcessAsyncShouldDeadLetterPoisonMessageAsync()
    {
        var lease = new Mock<IYaraXScanJobLease>(MockBehavior.Strict);
        lease.SetupGet(l => l.DeliveryId).Returns("dlv-bad");
        lease.SetupGet(l => l.DeliveryCount).Returns(1);
        lease.SetupGet(l => l.Job).Returns((YaraXScanJob?)null);
        lease.SetupGet(l => l.ParseFailureReason).Returns("Malformed JSON");
        lease.SetupGet(l => l.TraceParent).Returns((string?)null);
        lease.SetupGet(l => l.TraceState).Returns((string?)null);
        lease.SetupGet(l => l.RecommendedRenewInterval).Returns((TimeSpan?)null);
        lease
            .Setup(l => l.DeadLetterAsync(
                nameof(YaraXJobFailureCode.InvalidJob),
                "Malformed JSON",
                It.IsAny<CancellationToken>()))
            .Returns(Task.CompletedTask);

        var processor = new YaraXScanJobProcessor(
            new Mock<IYaraXReferenceScannerService>(MockBehavior.Strict).Object,
            new YaraXVerdictSinkResolver([]),
            new Mock<IYaraXScannerService>(MockBehavior.Strict).Object);

        var outcome = await processor.ProcessAsync(lease.Object, TestContext.Current.CancellationToken);

        outcome.Should().Be(YaraXJobProcessingOutcome.DeadLettered);
        lease.Verify(
            l => l.DeadLetterAsync(
                nameof(YaraXJobFailureCode.InvalidJob),
                "Malformed JSON",
                It.IsAny<CancellationToken>()),
            Times.Once);
    }

    [Fact]
    public async Task ProcessAsyncShouldPublishTerminalFailureForMissingObjectAsync()
    {
        var job = CreateJob();
        var lease = CreateLeaseMock(job);
        var refScanner = new Mock<IYaraXReferenceScannerService>(MockBehavior.Strict);
        refScanner
            .Setup(s => s.ScanReferenceAsync(
                It.IsAny<YaraXScanReferenceRequest>(),
                It.IsAny<CancellationToken>()))
            .ThrowsAsync(new YaraXPayloadNotFoundException(job.StoreName, job.ObjectKey));

        var sink = new Mock<IYaraXVerdictSink>(MockBehavior.Strict);
        sink.SetupGet(s => s.SinkName).Returns("verdicts");
        YaraXScanJobResult? published = null;
        sink
            .Setup(s => s.PublishAsync(
                It.IsAny<YaraXScanJobResult>(),
                It.IsAny<YaraXVerdictPublishContext?>(),
                It.IsAny<CancellationToken>()))
            .Callback<YaraXScanJobResult, YaraXVerdictPublishContext?, CancellationToken>((
                r,
                _,
                _) => published = r)
            .Returns(Task.CompletedTask);

        var scannerService = CreateScannerServiceMock(3);
        var processor = new YaraXScanJobProcessor(
            refScanner.Object,
            new YaraXVerdictSinkResolver([sink.Object]),
            scannerService.Object,
            Options.Create(
                new YaraXWorkerPipelineOptions
                {
                    DefaultLockRenewInterval = TimeSpan.Zero,
                }));

        var outcome = await processor.ProcessAsync(lease.Object, TestContext.Current.CancellationToken);

        outcome.Should().Be(YaraXJobProcessingOutcome.CompletedFailed);
        published.Should().NotBeNull();
        published.Verdict.Should().Be(YaraXScanVerdict.Failed);
        published.FailureCode.Should().Be(nameof(YaraXJobFailureCode.PayloadNotFound));
    }

    [Fact]
    public async Task ProcessAsyncShouldAbandonOnTransientStorageErrorUntilMaxDeliveriesAsync()
    {
        var job = CreateJob();
        var lease = new Mock<IYaraXScanJobLease>(MockBehavior.Strict);
        lease.SetupGet(l => l.DeliveryId).Returns("dlv-1");
        lease.SetupGet(l => l.DeliveryCount).Returns(2);
        lease.SetupGet(l => l.Job).Returns(job);
        lease.SetupGet(l => l.ParseFailureReason).Returns((string?)null);
        lease.SetupGet(l => l.TraceParent).Returns((string?)null);
        lease.SetupGet(l => l.TraceState).Returns((string?)null);
        lease.SetupGet(l => l.RecommendedRenewInterval).Returns((TimeSpan?)null);
        lease
            .Setup(l => l.AbandonAsync(
                It.Is<TimeSpan?>(d => d.HasValue && d.Value >= TimeSpan.FromSeconds(5)),
                It.IsAny<string?>(),
                It.IsAny<CancellationToken>()))
            .Returns(Task.CompletedTask);

        var refScanner = new Mock<IYaraXReferenceScannerService>(MockBehavior.Strict);
        refScanner
            .Setup(s => s.ScanReferenceAsync(
                It.IsAny<YaraXScanReferenceRequest>(),
                It.IsAny<CancellationToken>()))
            .ThrowsAsync(new YaraXTransientStorageException(job.StoreName, job.ObjectKey, "HTTP 503"));

        var sink = new Mock<IYaraXVerdictSink>(MockBehavior.Strict);
        sink.SetupGet(s => s.SinkName).Returns("verdicts");

        var scannerService = CreateScannerServiceMock(1);
        var processor = new YaraXScanJobProcessor(
            refScanner.Object,
            new YaraXVerdictSinkResolver([sink.Object]),
            scannerService.Object,
            Options.Create(
                new YaraXWorkerPipelineOptions
                {
                    MaxDeliveryCount = 5,
                    BaseAbandonDelay = TimeSpan.FromSeconds(5),
                    DefaultLockRenewInterval = TimeSpan.Zero,
                }));

        var outcome = await processor.ProcessAsync(lease.Object, TestContext.Current.CancellationToken);

        outcome.Should().Be(YaraXJobProcessingOutcome.AbandonedForRetry);
        lease.Verify(
            l => l.AbandonAsync(
                It.IsAny<TimeSpan?>(),
                It.IsAny<string?>(),
                It.IsAny<CancellationToken>()),
            Times.Once);
    }

    [Fact]
    public async Task ProcessAsyncShouldAbandonAndNeverCompleteWhenVerdictPublishFailsTransientlyAsync()
    {
        var job = CreateJob();
        var lease = new Mock<IYaraXScanJobLease>(MockBehavior.Strict);
        lease.SetupGet(l => l.DeliveryId).Returns("dlv-2");
        lease.SetupGet(l => l.DeliveryCount).Returns(1);
        lease.SetupGet(l => l.Job).Returns(job);
        lease.SetupGet(l => l.ParseFailureReason).Returns((string?)null);
        lease.SetupGet(l => l.TraceParent).Returns((string?)null);
        lease.SetupGet(l => l.TraceState).Returns((string?)null);
        lease.SetupGet(l => l.RecommendedRenewInterval).Returns((TimeSpan?)null);
        lease
            .Setup(l => l.AbandonAsync(
                It.IsAny<TimeSpan?>(),
                It.IsAny<string?>(),
                It.IsAny<CancellationToken>()))
            .Returns(Task.CompletedTask);

        var refScanner = new Mock<IYaraXReferenceScannerService>(MockBehavior.Strict);
        refScanner
            .Setup(s => s.ScanReferenceAsync(
                It.IsAny<YaraXScanReferenceRequest>(),
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(
                new YaraXReferenceScanResult
                {
                    StoreName = job.StoreName,
                    ObjectKey = job.ObjectKey,
                    RulesVersion = 1,
                    ScanResult = new YaraXScanResult
                    {
                        Matches = [],
                        ScannedBytes = 10,
                    },
                });

        var sink = new Mock<IYaraXVerdictSink>(MockBehavior.Strict);
        sink.SetupGet(s => s.SinkName).Returns("verdicts");
        sink
            .Setup(s => s.PublishAsync(
                It.IsAny<YaraXScanJobResult>(),
                It.IsAny<YaraXVerdictPublishContext?>(),
                It.IsAny<CancellationToken>()))
            .ThrowsAsync(new YaraXTransientBrokerException("verdicts", "Broker busy"));

        var scannerService = CreateScannerServiceMock(1);
        var processor = new YaraXScanJobProcessor(
            refScanner.Object,
            new YaraXVerdictSinkResolver([sink.Object]),
            scannerService.Object,
            Options.Create(
                new YaraXWorkerPipelineOptions
                {
                    DefaultLockRenewInterval = TimeSpan.Zero,
                }));

        var outcome = await processor.ProcessAsync(lease.Object, TestContext.Current.CancellationToken);

        outcome.Should().Be(YaraXJobProcessingOutcome.AbandonedForRetry);
        lease.Verify(l => l.CompleteAsync(It.IsAny<CancellationToken>()), Times.Never);
    }

    [Fact]
    public async Task ProcessAsyncShouldContinueOnPostScanActionFailureWhenLogWarningModeAsync()
    {
        var job = CreateJob();
        var lease = CreateLeaseMock(job);
        var refScanner = new Mock<IYaraXReferenceScannerService>(MockBehavior.Strict);
        refScanner
            .Setup(s => s.ScanReferenceAsync(
                It.IsAny<YaraXScanReferenceRequest>(),
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(
                new YaraXReferenceScanResult
                {
                    StoreName = job.StoreName,
                    ObjectKey = job.ObjectKey,
                    RulesVersion = 1,
                    ScanResult = new YaraXScanResult
                    {
                        Matches = [],
                        ScannedBytes = 10,
                    },
                });

        var sink = new Mock<IYaraXVerdictSink>(MockBehavior.Strict);
        sink.SetupGet(s => s.SinkName).Returns("verdicts");
        sink
            .Setup(s => s.PublishAsync(
                It.IsAny<YaraXScanJobResult>(),
                It.IsAny<YaraXVerdictPublishContext?>(),
                It.IsAny<CancellationToken>()))
            .Returns(Task.CompletedTask);

        var action = new Mock<IYaraXPostScanAction>(MockBehavior.Strict);
        action.SetupGet(a => a.ActionName).Returns("tagger");
        action.Setup(a => a.CanHandle("quarantine")).Returns(value: true);
        action
            .Setup(a => a.ExecuteAsync(job, It.IsAny<YaraXScanJobResult>(), It.IsAny<CancellationToken>()))
            .ThrowsAsync(new InvalidOperationException("Tag write denied"));

        var scannerService = CreateScannerServiceMock(1);
        var processor = new YaraXScanJobProcessor(
            refScanner.Object,
            new YaraXVerdictSinkResolver([sink.Object]),
            scannerService.Object,
            Options.Create(
                new YaraXWorkerPipelineOptions
                {
                    PostScanActionFailureMode = YaraXPostScanActionFailureMode.LogWarning,
                    DefaultLockRenewInterval = TimeSpan.Zero,
                }),
            postScanActions: [action.Object]);

        var outcome = await processor.ProcessAsync(lease.Object, TestContext.Current.CancellationToken);

        outcome.Should().Be(YaraXJobProcessingOutcome.CompletedClean);
        sink.Verify(
            s => s.PublishAsync(
                It.IsAny<YaraXScanJobResult>(),
                It.IsAny<YaraXVerdictPublishContext?>(),
                It.IsAny<CancellationToken>()),
            Times.Once);
    }

    private static Mock<IYaraXScannerService> CreateScannerServiceMock(long version)
    {
        var mock = new Mock<IYaraXScannerService>(MockBehavior.Strict);
        mock.Setup(s => s.GetRulesStatus())
            .Returns(
                new YaraXRulesStatus
                {
                    Version = version,
                });
        return mock;
    }

    private static YaraXScanJob CreateJob() =>
        new()
        {
            JobId = "job-001",
            CorrelationId = "corr-001",
            StoreName = "quarantine",
            ObjectKey = "uploads/sample.bin",
            ExpectedVersion = "etag-1",
            ReplySinkName = "verdicts",
        };

    private static Mock<IYaraXScanJobLease> CreateLeaseMock(
        YaraXScanJob job,
        List<string>? order = null)
    {
        var lease = new Mock<IYaraXScanJobLease>(MockBehavior.Strict);
        lease.SetupGet(l => l.DeliveryId).Returns("dlv-001");
        lease.SetupGet(l => l.DeliveryCount).Returns(1);
        lease.SetupGet(l => l.Job).Returns(job);
        lease.SetupGet(l => l.ParseFailureReason).Returns((string?)null);
        lease.SetupGet(l => l.TraceParent).Returns("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01");
        lease.SetupGet(l => l.TraceState).Returns("vendor=value");
        lease.SetupGet(l => l.RecommendedRenewInterval).Returns((TimeSpan?)null);
        lease
            .Setup(l => l.CompleteAsync(It.IsAny<CancellationToken>()))
            .Callback(() => order?.Add("complete"))
            .Returns(Task.CompletedTask);
        return lease;
    }
}
