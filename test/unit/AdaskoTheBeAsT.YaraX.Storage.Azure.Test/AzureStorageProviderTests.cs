using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using AdaskoTheBeAsT.YaraX.Contracts;
using AdaskoTheBeAsT.YaraX.Storage.Abstractions;
using AwesomeAssertions;
using Azure;
using Azure.Messaging.ServiceBus;
using Azure.Storage.Blobs;
using Azure.Storage.Blobs.Models;
using Moq;
using Xunit;

namespace AdaskoTheBeAsT.YaraX.Storage.Azure.Test;

public sealed class AzureStorageProviderTests
{
    [Fact]
    public void ParserShouldParseEventGridBlobCreatedEventAndMapContainer()
    {
        const string payload = """
                               {
                                 "id": "eg-123",
                                 "eventType": "Microsoft.Storage.BlobCreated",
                                 "subject": "/blobServices/default/containers/quarantine-in/blobs/folder/my%20file.bin",
                                 "data": {
                                   "eTag": "0x8D1234",
                                   "contentLength": 2048,
                                   "url": "https://acct.blob.core.windows.net/quarantine-in/folder/my%20file.bin"
                                 }
                               }
                               """;

        var mappings = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            ["quarantine-in"] = "azure-quarantine",
        };

        var parsed = AzureScanJobPayloadParser.TryParse(
            payload,
            AzureJobMessageFormat.Auto,
            defaultStoreName: null,
            mappings,
            defaultReplySinkName: "azure-verdicts",
            out var job,
            out var error);

        parsed.Should().BeTrue();
        error.Should().BeNull();
        job.Should().NotBeNull();
        job.JobId.Should().Be("eg-123");
        job.StoreName.Should().Be("azure-quarantine");
        job.ObjectKey.Should().Be("folder/my file.bin");
        job.ExpectedVersion.Should().Be("0x8D1234");
        job.ExpectedLength.Should().Be(2048);
        job.ReplySinkName.Should().Be("azure-verdicts");
    }

    [Fact]
    public void ParserShouldRejectUnmappedContainerWhenNoDefaultStoreConfigured()
    {
        const string payload = """
                               {
                                 "id": "eg-999",
                                 "eventType": "Microsoft.Storage.BlobCreated",
                                 "subject": "/blobServices/default/containers/unknown-bucket/blobs/a.bin",
                                 "data": {
                                   "eTag": "0x1",
                                   "contentLength": 10,
                                   "url": "https://acct.blob.core.windows.net/unknown-bucket/a.bin"
                                 }
                               }
                               """;

        var parsed = AzureScanJobPayloadParser.TryParse(
            payload,
            AzureJobMessageFormat.EventGridBlobCreated,
            defaultStoreName: null,
            containerStoreMappings: new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase),
            defaultReplySinkName: null,
            out var job,
            out var error);

        parsed.Should().BeFalse();
        job.Should().BeNull();
        error.Should().Contain("unknown-bucket");
    }

    [Fact]
    public async Task AzureBlobPayloadStoreShouldMap404And412And503CorrectlyAsync()
    {
        var container = new Mock<BlobContainerClient>(MockBehavior.Strict);
        var notFoundBlob = new Mock<BlobClient>(MockBehavior.Strict);
        notFoundBlob
            .Setup(b => b.GetPropertiesAsync(It.IsAny<BlobRequestConditions?>(), It.IsAny<CancellationToken>()))
            .ThrowsAsync(new RequestFailedException(404, "Not found", "BlobNotFound", innerException: null));
        container.Setup(c => c.GetBlobClient("missing.bin")).Returns(notFoundBlob.Object);

        var conflictBlob = new Mock<BlobClient>(MockBehavior.Strict);
        conflictBlob
            .Setup(b => b.DownloadStreamingAsync(It.IsAny<BlobDownloadOptions>(), It.IsAny<CancellationToken>()))
            .ThrowsAsync(
                new RequestFailedException(412, "Precondition failed", "ConditionNotMet", innerException: null));
        container.Setup(c => c.GetBlobClient("changed.bin")).Returns(conflictBlob.Object);

        var transientBlob = new Mock<BlobClient>(MockBehavior.Strict);
        transientBlob
            .Setup(b => b.GetPropertiesAsync(It.IsAny<BlobRequestConditions?>(), It.IsAny<CancellationToken>()))
            .ThrowsAsync(new RequestFailedException(503, "Busy", "ServerBusy", innerException: null));
        container.Setup(c => c.GetBlobClient("busy.bin")).Returns(transientBlob.Object);

        var store = new AzureBlobPayloadStore("azure-q", container.Object);
        store.ReadMode.Should().Be(YaraXPayloadReadMode.StreamToSpool);
        store.TryResolveTrustedLocalPath("missing.bin", out _).Should().BeFalse();

        var ct = TestContext.Current.CancellationToken;
        Func<Task> actNotFound = async () => _ = await store.GetMetadataAsync("missing.bin", ct);
        Func<Task> actMismatch = async () =>
        {
            var (stream, _) = await store.OpenReadAsync("changed.bin", "\"0x1\"", ct);
            await stream.DisposeAsync();
        };
        Func<Task> actTransient = async () => _ = await store.GetMetadataAsync("busy.bin", ct);

        await actNotFound.Should().ThrowAsync<YaraXPayloadNotFoundException>();
        await actMismatch.Should().ThrowAsync<YaraXPayloadVersionMismatchException>();
        await actTransient.Should().ThrowAsync<YaraXTransientStorageException>();
    }

    [Fact]
    public async Task AzureServiceBusVerdictSinkShouldPublishMessageWithRoutingPropertiesAsync()
    {
        var sender = new Mock<ServiceBusSender>(MockBehavior.Strict);
        ServiceBusMessage? sent = null;
        sender
            .Setup(s => s.SendMessageAsync(It.IsAny<ServiceBusMessage>(), It.IsAny<CancellationToken>()))
            .Callback<ServiceBusMessage, CancellationToken>((
                m,
                _) => sent = m)
            .Returns(Task.CompletedTask);

        await using var sink = new AzureServiceBusVerdictSink("az-verdicts", sender.Object);
        var result = new YaraXScanJobResult
        {
            JobId = "job-42",
            CorrelationId = "corr-42",
            StoreName = "azure-q",
            ObjectKey = "test.bin",
            Verdict = YaraXScanVerdict.Infected,
            RulesVersion = 5,
            CompletedAtUtc = DateTimeOffset.UtcNow,
        };

        await sink.PublishAsync(
            result,
            new YaraXVerdictPublishContext("00-abc-def-01", "state=1"),
            TestContext.Current.CancellationToken);

        sent.Should().NotBeNull();
        sent.MessageId.Should().Be("job-42");
        sent.CorrelationId.Should().Be("corr-42");
        sent.ApplicationProperties[YaraXBrokerHeaderNames.Verdict].Should().Be("Infected");
        sent.ApplicationProperties[YaraXBrokerHeaderNames.StoreName].Should().Be("azure-q");
        sent.ApplicationProperties[YaraXBrokerHeaderNames.TraceParent].Should().Be("00-abc-def-01");
    }

    [Fact]
    public async Task AzureBlobTagPostScanActionShouldWriteIndexTagsAsync()
    {
        var container = new Mock<BlobContainerClient>(MockBehavior.Strict);
        var blob = new Mock<BlobClient>(MockBehavior.Strict);
        IDictionary<string, string>? writtenTags = null;
        var mockResponse = new Mock<Response>(MockBehavior.Strict);
        mockResponse.Setup(r => r.Dispose());
        blob
            .Setup(b => b.SetTagsAsync(
                It.IsAny<IDictionary<string, string>>(),
                It.IsAny<BlobRequestConditions?>(),
                It.IsAny<CancellationToken>()))
            .Callback<IDictionary<string, string>, BlobRequestConditions?, CancellationToken>((
                t,
                _,
                _) => writtenTags = t)
            .ReturnsAsync(mockResponse.Object);
        container.Setup(c => c.GetBlobClient("docs/file.pdf")).Returns(blob.Object);

        var action = new AzureBlobTagPostScanAction("azure-q", container.Object);
        action.CanHandle("azure-q").Should().BeTrue();
        action.CanHandle("other").Should().BeFalse();

        var job = new YaraXScanJob
        {
            JobId = "j1",
            StoreName = "azure-q",
            ObjectKey = "docs/file.pdf",
        };
        var result = new YaraXScanJobResult
        {
            JobId = "j1",
            StoreName = "azure-q",
            ObjectKey = "docs/file.pdf",
            Verdict = YaraXScanVerdict.Clean,
            RulesVersion = 12,
            CompletedAtUtc = new DateTimeOffset(2026, 4, 17, 15, 30, 0, TimeSpan.Zero),
        };

        await action.ExecuteAsync(job, result, TestContext.Current.CancellationToken);

        writtenTags.Should().NotBeNull();
        writtenTags[YaraXBrokerHeaderNames.Verdict].Should().Be("clean");
        writtenTags[YaraXBrokerHeaderNames.RulesVersion].Should().Be("12");
        writtenTags[YaraXBrokerHeaderNames.ScannedAtUtc].Should().Be("2026-04-17T15:30:00Z");
    }
}
