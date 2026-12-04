using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using AdaskoTheBeAsT.YaraX.Contracts;
using AdaskoTheBeAsT.YaraX.Storage.Abstractions;
using Amazon.EventBridge;
using Amazon.EventBridge.Model;
using Amazon.S3;
using Amazon.S3.Model;
using Amazon.SimpleNotificationService;
using Amazon.SimpleNotificationService.Model;
using Amazon.SQS;
using Amazon.SQS.Model;
using AwesomeAssertions;
using Moq;
using Xunit;

namespace AdaskoTheBeAsT.YaraX.Storage.Aws.Test;

public sealed class AwsStorageProviderTests
{
    [Fact]
    public void ParserShouldParseSnsWrappedS3EventNotificationAndDecodeKey()
    {
        const string innerS3 = """
                               {
                                 "Records": [
                                   {
                                     "eventName": "ObjectCreated:Put",
                                     "s3": {
                                       "bucket": { "name": "aws-quarantine-bucket" },
                                       "object": {
                                         "key": "uploads/hello+world%20file.bin",
                                         "size": 4096,
                                         "eTag": "abc123",
                                         "versionId": "ver-99",
                                         "sequencer": "seq-1"
                                       }
                                     }
                                   }
                                 ]
                               }
                               """;
        var snsEnvelope = $$"""
                            {
                              "Type": "Notification",
                              "Message": {{System.Text.Json.JsonSerializer.Serialize(innerS3)}}
                            }
                            """;

        var mappings = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            ["aws-quarantine-bucket"] = "aws-q",
        };

        var parsed = AwsScanJobPayloadParser.TryParse(
            snsEnvelope,
            AwsJobMessageFormat.Auto,
            defaultStoreName: null,
            mappings,
            defaultReplySinkName: "aws-verdicts",
            out var job,
            out var error);

        parsed.Should().BeTrue();
        error.Should().BeNull();
        job.Should().NotBeNull();
        job.StoreName.Should().Be("aws-q");
        job.ObjectKey.Should().Be("uploads/hello world file.bin");
        job.ExpectedVersion.Should().Be("ver-99");
        job.ExpectedLength.Should().Be(4096);
        job.ReplySinkName.Should().Be("aws-verdicts");
    }

    [Fact]
    public void ParserShouldParseEventBridgeS3ObjectCreatedEvent()
    {
        const string payload = """
                               {
                                 "id": "eb-100",
                                 "detail-type": "Object Created",
                                 "detail": {
                                   "bucket": { "name": "aws-q-bucket" },
                                   "object": { "key": "a/b.pdf", "size": 512, "version-id": "v2", "etag": "e2" }
                                 }
                               }
                               """;

        var parsed = AwsScanJobPayloadParser.TryParse(
            payload,
            AwsJobMessageFormat.S3EventNotification,
            defaultStoreName: "aws-q",
            bucketStoreMappings: null,
            defaultReplySinkName: "eb-sink",
            out var job,
            out var error);

        parsed.Should().BeTrue();
        error.Should().BeNull();
        job.Should().NotBeNull();
        job.JobId.Should().Be("eb-100");
        job.ObjectKey.Should().Be("a/b.pdf");
        job.ExpectedVersion.Should().Be("v2");
    }

    [Fact]
    public async Task AwsS3PayloadStoreShouldPinVersionIdAndMapErrorsAsync()
    {
        var s3 = new Mock<IAmazonS3>(MockBehavior.Strict);
        GetObjectRequest? captured = null;
        s3
            .Setup(c => c.GetObjectAsync(It.IsAny<GetObjectRequest>(), It.IsAny<CancellationToken>()))
            .Callback<GetObjectRequest, CancellationToken>((
                r,
                _) => captured = r)
            .ReturnsAsync(() => new GetObjectResponse
            {
                ResponseStream = new MemoryStream(Encoding.UTF8.GetBytes("hello-s3")),
                ContentLength = 8,
                VersionId = "ver-1",
                ETag = "\"etag-1\"",
            });

        s3
            .Setup(c => c.GetObjectMetadataAsync(It.IsAny<GetObjectMetadataRequest>(), It.IsAny<CancellationToken>()))
            .ThrowsAsync(
                new AmazonS3Exception("Not Found")
                {
                    StatusCode = HttpStatusCode.NotFound,
                    ErrorCode = "NoSuchKey",
                });

        using var store = new AwsS3PayloadStore("aws-q", "my-bucket", s3.Object);
        var (stream, metadata) = await store.OpenReadAsync(
            "folder/a.bin",
            "ver-1",
            TestContext.Current.CancellationToken);
        await using (stream)
        {
            metadata.Length.Should().Be(8);
            metadata.Version.Should().Be("ver-1");
            captured.Should().NotBeNull();
            captured.VersionId.Should().Be("ver-1");
            captured.EtagToMatch.Should().BeNull();
        }

        Func<Task> actNotFound = async () =>
            _ = await store.GetMetadataAsync("missing.bin", TestContext.Current.CancellationToken);
        await actNotFound.Should().ThrowAsync<YaraXPayloadNotFoundException>();
    }

    [Fact]
    public async Task AwsSqsScanJobSourceShouldReceiveRenewCompleteAndDeadLetterAsync()
    {
        var sqs = new Mock<IAmazonSQS>(MockBehavior.Strict);
        var jobJson = YaraXScanJobSerializer.SerializeJob(
            new YaraXScanJob
            {
                JobId = "j-sqs-1",
                StoreName = "aws-q",
                ObjectKey = "item.bin",
            });

        sqs
            .Setup(c => c.ReceiveMessageAsync(It.IsAny<ReceiveMessageRequest>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync(
                new ReceiveMessageResponse
                {
                    Messages =
                    [
                        new Message
                        {
                            MessageId = "msg-1",
                            ReceiptHandle = "rh-1",
                            Body = jobJson,
                            Attributes = new Dictionary<string, string>(StringComparer.Ordinal)
                            {
                                ["ApproximateReceiveCount"] = "2",
                            },
                            MessageAttributes =
                                new Dictionary<string, Amazon.SQS.Model.MessageAttributeValue>(StringComparer.Ordinal)
                                {
                                    [YaraXBrokerHeaderNames.TraceParent] = new()
                                    {
                                        DataType = "String",
                                        StringValue = "00-111-222-01",
                                    },
                                },
                        },
                    ],
                });

        sqs
            .Setup(c => c.ChangeMessageVisibilityAsync(
                It.IsAny<ChangeMessageVisibilityRequest>(),
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(new ChangeMessageVisibilityResponse());
        sqs
            .Setup(c => c.DeleteMessageAsync(It.IsAny<DeleteMessageRequest>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync(new DeleteMessageResponse());

        using var source = new AwsSqsScanJobSource(
            "aws-sqs",
            "https://sqs.us-east-1.amazonaws.com/1/q",
            sqs.Object,
            45);
        var leases = await source.ReceiveAsync(2, TimeSpan.FromSeconds(5), TestContext.Current.CancellationToken);

        leases.Should().ContainSingle();
        var lease = leases[0];
        lease.DeliveryId.Should().Be("msg-1");
        lease.DeliveryCount.Should().Be(2);
        lease.TraceParent.Should().Be("00-111-222-01");
        lease.Job!.JobId.Should().Be("j-sqs-1");

        await lease.RenewLockAsync(TestContext.Current.CancellationToken);
        await lease.CompleteAsync(TestContext.Current.CancellationToken);

        sqs.Verify(
            c => c.ChangeMessageVisibilityAsync(
                It.Is<ChangeMessageVisibilityRequest>(r => r.ReceiptHandle == "rh-1" && r.VisibilityTimeout == 45),
                It.IsAny<CancellationToken>()),
            Times.Once);
        sqs.Verify(
            c => c.DeleteMessageAsync(
                It.Is<DeleteMessageRequest>(r => r.ReceiptHandle == "rh-1"),
                It.IsAny<CancellationToken>()),
            Times.Once);
    }

    [Fact]
    public async Task AwsVerdictSinksAndS3TagActionShouldPublishAndTagCorrectlyAsync()
    {
        var result = new YaraXScanJobResult
        {
            JobId = "job-aws-1",
            CorrelationId = "corr-aws-1",
            StoreName = "aws-q",
            ObjectKey = "test.bin",
            ScannedVersion = "ver-5",
            Verdict = YaraXScanVerdict.Clean,
            RulesVersion = 15,
            CompletedAtUtc = new DateTimeOffset(2026, 4, 17, 16, 0, 0, TimeSpan.Zero),
        };
        var ctx = new YaraXVerdictPublishContext("00-aaa-bbb-01", TraceState: null);

        var sqs = new Mock<IAmazonSQS>(MockBehavior.Strict);
        sqs
            .Setup(c => c.SendMessageAsync(It.IsAny<SendMessageRequest>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync(new SendMessageResponse());
        using (var sqsSink = new AwsSqsVerdictSink("sqs-out", "https://sqs/out.fifo", sqs.Object, "group-1"))
        {
            await sqsSink.PublishAsync(result, ctx, TestContext.Current.CancellationToken);
        }

        sqs.Verify(
            c => c.SendMessageAsync(
                It.Is<SendMessageRequest>(r =>
                    r.MessageGroupId == "group-1"
                    && r.MessageDeduplicationId == "job-aws-1"
                    && r.MessageAttributes[YaraXBrokerHeaderNames.Verdict].StringValue == "Clean"),
                It.IsAny<CancellationToken>()),
            Times.Once);

        var sns = new Mock<IAmazonSimpleNotificationService>(MockBehavior.Strict);
        sns
            .Setup(c => c.PublishAsync(It.IsAny<PublishRequest>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync(new PublishResponse());
        using (var snsSink = new AwsSnsVerdictSink("sns-out", "arn:aws:sns:us-east-1:1:verdicts", sns.Object))
        {
            await snsSink.PublishAsync(result, ctx, TestContext.Current.CancellationToken);
        }

        sns.Verify(c => c.PublishAsync(It.IsAny<PublishRequest>(), It.IsAny<CancellationToken>()), Times.Once);

        var eb = new Mock<IAmazonEventBridge>(MockBehavior.Strict);
        eb
            .Setup(c => c.PutEventsAsync(It.IsAny<PutEventsRequest>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync(
                new PutEventsResponse
                {
                    FailedEntryCount = 1,
                    Entries =
                    [
                        new PutEventsResultEntry
                        {
                            ErrorCode = "ThrottlingException",
                            ErrorMessage = "Slow down",
                        },
                    ],
                });
        using (var ebSink = new AwsEventBridgeVerdictSink("eb-out", "default", eb.Object))
        {
            Func<Task> actEb = async () =>
                await ebSink.PublishAsync(result, ctx, TestContext.Current.CancellationToken);
            await actEb.Should().ThrowAsync<YaraXTransientBrokerException>();
        }

        var s3 = new Mock<IAmazonS3>(MockBehavior.Strict);
        s3
            .Setup(c => c.PutObjectTaggingAsync(It.IsAny<PutObjectTaggingRequest>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync(new PutObjectTaggingResponse());
        using (var tagAction = new AwsS3TagPostScanAction("aws-q", "my-bucket", s3.Object))
        {
            var job = new YaraXScanJob
            {
                JobId = "job-aws-1",
                StoreName = "aws-q",
                ObjectKey = "test.bin",
            };
            await tagAction.ExecuteAsync(job, result, TestContext.Current.CancellationToken);
        }

        s3.Verify(
            c => c.PutObjectTaggingAsync(
                It.Is<PutObjectTaggingRequest>(r => r.VersionId == "ver-5" && r.Tagging.TagSet.Count == 3),
                It.IsAny<CancellationToken>()),
            Times.Once);
    }
}
