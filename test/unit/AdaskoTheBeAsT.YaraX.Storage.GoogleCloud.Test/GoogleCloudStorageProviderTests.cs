using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using AdaskoTheBeAsT.YaraX.Contracts;
using AdaskoTheBeAsT.YaraX.Storage.Abstractions;
using AwesomeAssertions;
using Google;
using Google.Api.Gax.Grpc;
using Google.Cloud.PubSub.V1;
using Google.Cloud.Storage.V1;
using Google.Protobuf;
using Grpc.Core;
using Moq;
using Xunit;
using GcsObject = Google.Apis.Storage.v1.Data.Object;

namespace AdaskoTheBeAsT.YaraX.Storage.GoogleCloud.Test;

public sealed class GoogleCloudStorageProviderTests
{
    [Fact]
    public void ParserShouldParseGcsObjectFinalizeNotification()
    {
        const string payload = """
                               {
                                 "bucket": "gcp-quarantine-bucket",
                                 "name": "uploads/doc.pdf",
                                 "generation": "1713360000123456",
                                 "size": "8192",
                                 "id": "notif-77"
                               }
                               """;

        var attributes = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["eventType"] = "OBJECT_FINALIZE",
            ["bucketId"] = "gcp-quarantine-bucket",
            ["objectId"] = "uploads/doc.pdf",
            ["objectGeneration"] = "1713360000123456",
        };
        var mappings = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            ["gcp-quarantine-bucket"] = "gcp-q",
        };

        var parsed = GoogleCloudScanJobPayloadParser.TryParse(
            payload,
            attributes,
            GoogleCloudJobMessageFormat.Auto,
            defaultStoreName: null,
            mappings,
            defaultReplySinkName: "gcp-verdicts",
            out var job,
            out var error);

        parsed.Should().BeTrue();
        error.Should().BeNull();
        job.Should().NotBeNull();
        job.StoreName.Should().Be("gcp-q");
        job.ObjectKey.Should().Be("uploads/doc.pdf");
        job.ExpectedVersion.Should().Be("1713360000123456");
        job.ExpectedLength.Should().Be(8192);
        job.ReplySinkName.Should().Be("gcp-verdicts");
    }

    [Fact]
    public void ParserShouldRejectNonFinalizeGcsEvent()
    {
        var attributes = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["eventType"] = "OBJECT_DELETE",
            ["bucketId"] = "gcp-quarantine-bucket",
            ["objectId"] = "a.bin",
        };

        var parsed = GoogleCloudScanJobPayloadParser.TryParse(
            string.Empty,
            attributes,
            GoogleCloudJobMessageFormat.GcsNotification,
            defaultStoreName: "gcp-q",
            bucketStoreMappings: null,
            defaultReplySinkName: null,
            out var job,
            out var error);

        parsed.Should().BeFalse();
        job.Should().BeNull();
        error.Should().Contain("OBJECT_DELETE");
    }

    [Fact]
    public async Task GcsPayloadStoreShouldPinGenerationStreamBytesAndMapErrorsAsync()
    {
        var storage = new Mock<StorageClient>(MockBehavior.Strict);
        storage
            .Setup(c => c.GetObjectAsync(
                "my-bucket",
                "files/report.txt",
                It.Is<GetObjectOptions?>(o => o != null && o.IfGenerationMatch == 42),
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(
                new GcsObject
                {
                    Bucket = "my-bucket",
                    Name = "files/report.txt",
                    Size = 9,
                    Generation = 42,
                });

        static async Task<GcsObject> SimulateDownloadAsync(
            string bucket,
            string objectName,
            Stream destination,
            DownloadObjectOptions? options,
            CancellationToken ct,
            IProgress<Google.Apis.Download.IDownloadProgress>? progress)
        {
            if (progress is not null)
            {
                throw new InvalidOperationException("Unexpected progress reporter.");
            }

            await destination.WriteAsync(System.Text.Encoding.UTF8.GetBytes("hello-gcs"), ct);
            return new GcsObject
            {
                Bucket = bucket,
                Name = objectName,
                Size = 9,
                Generation = options?.IfGenerationMatch ?? 42,
            };
        }

        storage
            .Setup(c => c.DownloadObjectAsync(
                "my-bucket",
                "files/report.txt",
                It.IsAny<Stream>(),
                It.Is<DownloadObjectOptions?>(o => o != null && o.IfGenerationMatch == 42),
                It.IsAny<CancellationToken>(),
                It.IsAny<IProgress<Google.Apis.Download.IDownloadProgress>?>()))
            .Returns(SimulateDownloadAsync);

        storage
            .Setup(c => c.GetObjectAsync(
                "my-bucket",
                "missing.txt",
                It.IsAny<GetObjectOptions?>(),
                It.IsAny<CancellationToken>()))
            .ThrowsAsync(
                new GoogleApiException("gcs", "Not found")
                {
                    HttpStatusCode = HttpStatusCode.NotFound,
                });

        using var store = new GoogleCloudStoragePayloadStore("gcp-q", "my-bucket", storage.Object);
        var (stream, metadata) = await store.OpenReadAsync(
            "files/report.txt",
            "42",
            TestContext.Current.CancellationToken);
        await using (stream)
        {
            metadata.Length.Should().Be(9);
            metadata.Version.Should().Be("42");

            await using var buffer = new MemoryStream();
            await stream.CopyToAsync(buffer, TestContext.Current.CancellationToken);
            System.Text.Encoding.UTF8.GetString(buffer.ToArray()).Should().Be("hello-gcs");
        }

        Func<Task> actNotFound = async () =>
            _ = await store.GetMetadataAsync("missing.txt", TestContext.Current.CancellationToken);
        await actNotFound.Should().ThrowAsync<YaraXPayloadNotFoundException>();

        Func<Task> actBadGen = async () =>
        {
            var (badStream, _) = await store.OpenReadAsync(
                "files/report.txt",
                "not-a-number",
                TestContext.Current.CancellationToken);
            await badStream.DisposeAsync();
        };
        await actBadGen.Should().ThrowAsync<YaraXPayloadVersionMismatchException>();
    }

    [Fact]
    public async Task PubSubSourceSinkAndGcsMetadataActionShouldWorkCorrectlyAsync()
    {
        var subName = SubscriptionName.FromProjectSubscription("my-proj", "scan-sub");
        var topicName = TopicName.FromProjectTopic("my-proj", "verdict-topic");
        var jobJson = YaraXScanJobSerializer.SerializeJob(
            new YaraXScanJob
            {
                JobId = "job-gcp-1",
                StoreName = "gcp-q",
                ObjectKey = "item.bin",
            });

        var subscriber = new Mock<SubscriberServiceApiClient>(MockBehavior.Strict);
        var pubsubMsg = new PubsubMessage
        {
            MessageId = "pm-1",
            Data = ByteString.CopyFromUtf8(jobJson),
        };
        pubsubMsg.Attributes[YaraXBrokerHeaderNames.TraceParent] = "00-123-456-01";

        subscriber
            .Setup(s => s.PullAsync(It.IsAny<PullRequest>(), It.IsAny<CallSettings>()))
            .ReturnsAsync(
                new PullResponse
                {
                    ReceivedMessages =
                    {
                        new ReceivedMessage
                        {
                            AckId = "ack-1",
                            DeliveryAttempt = 3,
                            Message = pubsubMsg,
                        },
                    },
                });
        subscriber
            .Setup(s => s.ModifyAckDeadlineAsync(
                subName,
                It.IsAny<IEnumerable<string>>(),
                50,
                It.IsAny<CancellationToken>()))
            .Returns(Task.CompletedTask);
        subscriber
            .Setup(s => s.AcknowledgeAsync(subName, It.IsAny<IEnumerable<string>>(), It.IsAny<CancellationToken>()))
            .Returns(Task.CompletedTask);

        var source = new GoogleCloudPubSubScanJobSource("gcp-sub", subName, subscriber.Object, 50);
        var leases = await source.ReceiveAsync(2, TimeSpan.FromSeconds(5), TestContext.Current.CancellationToken);
        leases.Should().ContainSingle();
        leases[0].DeliveryId.Should().Be("pm-1");
        leases[0].DeliveryCount.Should().Be(3);
        leases[0].TraceParent.Should().Be("00-123-456-01");
        await leases[0].RenewLockAsync(TestContext.Current.CancellationToken);
        await leases[0].CompleteAsync(TestContext.Current.CancellationToken);

        var publisher = new Mock<PublisherServiceApiClient>(MockBehavior.Strict);
        publisher
            .Setup(p => p.PublishAsync(
                topicName,
                It.IsAny<IEnumerable<PubsubMessage>>(),
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(
                new PublishResponse
                {
                    MessageIds =
                    {
                        "out-1",
                    },
                });

        var sink = new GoogleCloudPubSubVerdictSink("gcp-out", topicName, publisher.Object, "ord-1");
        var result = new YaraXScanJobResult
        {
            JobId = "job-gcp-1",
            StoreName = "gcp-q",
            ObjectKey = "item.bin",
            ScannedVersion = "99",
            Verdict = YaraXScanVerdict.Clean,
            RulesVersion = 20,
            CompletedAtUtc = new DateTimeOffset(2026, 4, 17, 17, 0, 0, TimeSpan.Zero),
        };
        await sink.PublishAsync(
            result,
            new YaraXVerdictPublishContext("00-123-456-01", TraceState: null),
            TestContext.Current.CancellationToken);
        publisher.Verify(
            p => p.PublishAsync(topicName, It.IsAny<IEnumerable<PubsubMessage>>(), It.IsAny<CancellationToken>()),
            Times.Once);

        var storage = new Mock<StorageClient>(MockBehavior.Strict);
        storage
            .Setup(c => c.PatchObjectAsync(
                It.Is<GcsObject>(o =>
                    o.Bucket == "my-bucket" && o.Name == "item.bin" && o.Metadata["yarax-verdict"] == "Clean"),
                It.Is<PatchObjectOptions?>(o => o != null && o.IfGenerationMatch == 99),
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(new GcsObject());

        using var metaAction = new GoogleCloudStorageMetadataPostScanAction("gcp-q", "my-bucket", storage.Object);
        await metaAction.ExecuteAsync(
            new YaraXScanJob
            {
                JobId = "job-gcp-1",
                StoreName = "gcp-q",
                ObjectKey = "item.bin",
            },
            result,
            TestContext.Current.CancellationToken);
        storage.Verify(
            c => c.PatchObjectAsync(
                It.IsAny<GcsObject>(),
                It.IsAny<PatchObjectOptions?>(),
                It.IsAny<CancellationToken>()),
            Times.Once);
    }
}
