using System;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;
using AdaskoTheBeAsT.YaraX.Contracts;
using AdaskoTheBeAsT.YaraX.Storage.Abstractions;
using AwesomeAssertions;
using Moq;
using Xunit;

namespace AdaskoTheBeAsT.YaraX.Verdict.Webhook.Test;

public sealed class WebhookVerdictSinkTests
{
    [Fact]
    public void HmacSignerShouldSignAndVerifyDeterministically()
    {
        const string secret = "super-secret-signing-key";
        const string payload = "{\"jobId\":\"j1\",\"verdict\":\"Clean\"}";
        var timestampUtc = new DateTimeOffset(2026, 4, 17, 18, 0, 0, TimeSpan.Zero);

        var (ts, sig) = WebhookHmacSigner.Sign(secret, payload, timestampUtc);

        ts.Should().Be("1776448800");
        sig.Should().StartWith("sha256=");
        WebhookHmacSigner.Verify(secret, ts, payload, sig).Should().BeTrue();
        WebhookHmacSigner.Verify(secret, ts, payload + "x", sig).Should().BeFalse();
        WebhookHmacSigner.Verify("wrong-secret", ts, payload, sig).Should().BeFalse();
    }

    [Theory]
    [InlineData("http://example.com/hook")]
    [InlineData("https://user:pass@example.com/hook")]
    [InlineData("https://127.0.0.1/hook")]
    [InlineData("https://10.0.0.5/hook")]
    [InlineData("https://169.254.169.254/latest/meta-data")]
    public async Task OutboundValidationHandlerShouldBlockInsecureOrSsrfTargetsAsync(string url)
    {
        using var inner = new StubHttpMessageHandler((
            _,
            _) => Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)));
        using var validator = new WebhookOutboundValidationHandler(
            allowPrivateNetworkTargets: false,
            allowInsecureHttpForTesting: false)
        {
            InnerHandler = inner,
        };
        using var client = new HttpClient(validator);
        using var req = new HttpRequestMessage(HttpMethod.Post, url);

        Func<Task> act = async () =>
        {
            using var response = await client.SendAsync(req, TestContext.Current.CancellationToken);
        };

        await act.Should().ThrowAsync<InvalidOperationException>();
    }

    [Fact]
    public async Task WebhookVerdictSinkShouldSendSignedRequestAndClassifyStatusCodesAsync()
    {
        HttpRequestMessage? capturedReq = null;
        string? capturedBody = null;
        var statusToReturn = HttpStatusCode.OK;

        using var handler = new StubHttpMessageHandler(async (
            req,
            ct) =>
        {
            capturedReq = req;
            capturedBody = req.Content is null ? null : await req.Content.ReadAsStringAsync(ct);
            return new HttpResponseMessage(statusToReturn);
        });
        using var httpClient = new HttpClient(handler);
        var factory = new Mock<IHttpClientFactory>(MockBehavior.Strict);
        factory.Setup(f => f.CreateClient("wh-test")).Returns(httpClient);

        var options = new WebhookVerdictSinkOptions
        {
            SinkName = "callback",
            EndpointUri = "https://verdicts.example.com/api/callback",
            AuthMode = WebhookAuthMode.HmacSha256,
            HmacSecret = "test-hmac-secret",
        };
        var sink = new WebhookVerdictSink(options, factory.Object, "wh-test");
        var result = new YaraXScanJobResult
        {
            JobId = "job-wh-1",
            StoreName = "azure-q",
            ObjectKey = "test.bin",
            Verdict = YaraXScanVerdict.Infected,
            RulesVersion = 3,
            CompletedAtUtc = DateTimeOffset.UtcNow,
        };

        await sink.PublishAsync(
            result,
            new YaraXVerdictPublishContext("00-abc-def-01", TraceState: null),
            TestContext.Current.CancellationToken);

        capturedReq.Should().NotBeNull();
        capturedBody.Should().NotBeNullOrWhiteSpace();
        capturedReq.Headers.GetValues("X-YaraX-Job-Id").Single().Should().Be("job-wh-1");
        capturedReq.Headers.GetValues("X-YaraX-Verdict").Single().Should().Be("Infected");
        capturedReq.Headers.GetValues(YaraXBrokerHeaderNames.TraceParent).Single().Should().Be("00-abc-def-01");
        var ts = capturedReq.Headers.GetValues(WebhookHmacSigner.TimestampHeaderName).Single();
        var sig = capturedReq.Headers.GetValues(WebhookHmacSigner.SignatureHeaderName).Single();
        WebhookHmacSigner.Verify("test-hmac-secret", ts, capturedBody, sig).Should().BeTrue();

        statusToReturn = HttpStatusCode.ServiceUnavailable;
        Func<Task> actTransient = async () =>
            await sink.PublishAsync(result, context: null, TestContext.Current.CancellationToken);
        await actTransient.Should().ThrowAsync<YaraXTransientBrokerException>();

        statusToReturn = HttpStatusCode.BadRequest;
        Func<Task> actPermanent = async () =>
            await sink.PublishAsync(result, context: null, TestContext.Current.CancellationToken);
        await actPermanent.Should().ThrowAsync<InvalidOperationException>();
    }

    private sealed class StubHttpMessageHandler(
        Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> responder)
        : HttpMessageHandler
    {
        private readonly Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> _responder = responder;

        protected override Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request,
            CancellationToken cancellationToken) =>
            _responder(request, cancellationToken);
    }
}
