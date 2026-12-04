using AdaskoTheBeAsT.YaraX.Contracts;
using AwesomeAssertions;
using Xunit;

namespace AdaskoTheBeAsT.YaraX.Storage.Abstractions.Test;

public sealed class YaraXScanJobSerializerTests
{
    [Fact]
    public void SerializeAndDeserializeJobShouldRoundTrip()
    {
        var job = new YaraXScanJob
        {
            JobId = "job-123",
            CorrelationId = "corr-456",
            StoreName = "quarantine",
            ObjectKey = "tenant/a/file.bin",
            ExpectedVersion = "v1",
            ExpectedLength = 1024,
            ReplySinkName = "verdicts",
        };

        var json = YaraXScanJobSerializer.SerializeJob(job);
        var parsed = YaraXScanJobSerializer.TryDeserializeJob(json, out var roundTripped, out var error);

        parsed.Should().BeTrue();
        error.Should().BeNull();
        roundTripped.Should().NotBeNull();
        roundTripped.JobId.Should().Be("job-123");
        roundTripped.CorrelationId.Should().Be("corr-456");
        roundTripped.StoreName.Should().Be("quarantine");
        roundTripped.ObjectKey.Should().Be("tenant/a/file.bin");
        roundTripped.ExpectedVersion.Should().Be("v1");
        roundTripped.ExpectedLength.Should().Be(1024);
        roundTripped.ReplySinkName.Should().Be("verdicts");
    }

    [Fact]
    public void TryDeserializeJobShouldRejectUnknownProperties()
    {
        const string json = """
                            {"jobId":"j1","storeName":"s1","objectKey":"a.bin","unexpectedProperty":"evil"}
                            """;

        var parsed = YaraXScanJobSerializer.TryDeserializeJob(json, out var job, out var error);

        parsed.Should().BeFalse();
        job.Should().BeNull();
        error.Should().NotBeNullOrWhiteSpace();
    }

    [Fact]
    public void SerializeResultShouldEmitStringEnumVerdict()
    {
        var result = new YaraXScanJobResult
        {
            JobId = "job-1",
            StoreName = "quarantine",
            ObjectKey = "test.bin",
            Verdict = YaraXScanVerdict.Infected,
            RulesVersion = 42,
            ScannedBytes = 256,
            CompletedAtUtc = new System.DateTimeOffset(2026, 4, 17, 12, 0, 0, System.TimeSpan.Zero),
        };

        var json = YaraXScanJobSerializer.SerializeResult(result);

        json.Should().Contain("\"verdict\":\"Infected\"");
        json.Should().Contain("\"rulesVersion\":42");
    }

    [Theory]
    [InlineData("../secret.txt")]
    [InlineData("a/../../b")]
    [InlineData("/leading/slash")]
    [InlineData("bad\0null")]
    [InlineData("")]
    public void ObjectKeyValidatorShouldRejectTraversalAndMalformedKeys(string invalidKey)
    {
        var act = () => YaraXObjectKeyValidator.ValidateAndNormalize("store", invalidKey);

        act.Should().Throw<YaraXInvalidObjectKeyException>();
    }

    [Fact]
    public void ObjectKeyValidatorShouldNormalizeValidNestedKey()
    {
        var normalized = YaraXObjectKeyValidator.ValidateAndNormalize("store", "folder/sub/file.bin");

        normalized.Should().Be("folder/sub/file.bin");
    }
}
