using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.Diagnostics.Metrics;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using AdaskoTheBeAsT.YaraX.Contracts;
using AwesomeAssertions;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;
using Xunit;

#pragma warning disable SCS0018, SEC0116 // Unit tests create isolated temporary spool directories under Path.GetTempPath().

namespace AdaskoTheBeAsT.YaraX.Interop.Test;

public sealed class YaraXSpoolAndTelemetryTests
{
    [Fact]
    public void SpoolAdmissionGate_EnforcesBudgetAndConcurrencyAndReleasesOnDispose()
    {
        var config = new YaraXConfiguration
        {
            SpoolBudgetBytes = 1024,
            MaxConcurrentSpools = 2,
        };
        var gate = new YaraXSpoolAdmissionGate(Microsoft.Extensions.Options.Options.Create(config));

        using (var first = gate.Acquire(600))
        {
            gate.ActiveSpools.Should().Be(1);
            gate.ReservedBytes.Should().Be(600);

            // Exceeds remaining byte budget (600 + 500 > 1024)
            Action byteBusy = () => gate.Acquire(500).Dispose();
            byteBusy.Should().Throw<YaraXStagingBusyException>();

            using (var second = gate.Acquire(400))
            {
                gate.ActiveSpools.Should().Be(2);
                gate.ReservedBytes.Should().Be(1000);

                // Exceeds MaxConcurrentSpools (2)
                Action concurrencyBusy = () => gate.Acquire(1).Dispose();
                concurrencyBusy.Should().Throw<YaraXStagingBusyException>();
            }

            gate.ActiveSpools.Should().Be(1);
            gate.ReservedBytes.Should().Be(600);
        }

        gate.ActiveSpools.Should().Be(0);
        gate.ReservedBytes.Should().Be(0);
    }

    [Fact]
    public void SpoolAdmissionGate_CleanupAbandonedSpoolFiles_DeletesStaleAndSkipsActiveAndUnrelated()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), $"yarax-spool-test-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            var staleFile = Path.Combine(tempDir, $"scan-{Guid.NewGuid():N}.tmp");
            var activeFile = Path.Combine(tempDir, $"scan-{Guid.NewGuid():N}.tmp");
            var unrelatedFile = Path.Combine(tempDir, "keep-me.txt");

            File.WriteAllBytes(staleFile, [1, 2, 3]);
            File.WriteAllBytes(activeFile, [4, 5, 6]);
            File.WriteAllBytes(unrelatedFile, [7, 8, 9]);

            var config = new YaraXConfiguration
            {
                TempDirectory = tempDir,
            };
            var gate = new YaraXSpoolAdmissionGate(Microsoft.Extensions.Options.Options.Create(config));
            gate.RegisterActiveFile(activeFile);

            var deleted = gate.CleanupAbandonedSpoolFiles();

            deleted.Should().Be(1);
            File.Exists(staleFile).Should().BeFalse();
            File.Exists(activeFile).Should().BeTrue();
            File.Exists(unrelatedFile).Should().BeTrue();

            gate.UnregisterActiveFile(activeFile);
        }
        finally
        {
            Directory.Delete(tempDir, recursive: true);
        }
    }

    [Theory]
    [InlineData("20261129", true)]
    [InlineData("v1.2.3-rc_1", true)]
    [InlineData("../etc/passwd", false)]
    [InlineData("..", false)]
    [InlineData(".", false)]
    [InlineData("tag/with/slash", false)]
    [InlineData("tag with space", false)]
    [InlineData("tag\r\ninjection", false)]
    [InlineData("", false)]
    public void IsValidReleaseTag_EnforcesStrictAllowlist(
        string releaseTag,
        bool expectedValid)
    {
        YaraForgeRuleSyncService.IsValidReleaseTag(releaseTag).Should().Be(expectedValid);
    }

    [Theory]
    [InlineData("127.0.0.1", true)]
    [InlineData("10.0.0.5", true)]
    [InlineData("172.16.4.1", true)]
    [InlineData("192.168.1.10", true)]
    [InlineData("169.254.169.254", true)]
    [InlineData("::1", true)]
    [InlineData("fe80::1", true)]
    [InlineData("fc00::1", true)]
    [InlineData("::ffff:127.0.0.1", true)]
    [InlineData("140.82.121.6", false)]
    public void OutboundValidationHandler_BlocksPrivateLoopbackAndImdsIps(
        string ipText,
        bool expectedBlocked)
    {
        var ip = IPAddress.Parse(ipText);
        YaraForgeOutboundValidationHandler.IsBlockedIpAddress(ip).Should().Be(expectedBlocked);
    }

    [Fact]
    public async Task OutboundValidationHandler_EnforcesHttpsHostAllowlistDnsAndSafeRedirectsAsync()
    {
        var dnsMap = new Dictionary<string, IPAddress[]>(StringComparer.OrdinalIgnoreCase)
        {
            ["api.github.com"] = [IPAddress.Parse("140.82.121.6")],
            ["objects.githubusercontent.com"] = [IPAddress.Parse("185.199.108.133")],
            ["evil.internal"] = [IPAddress.Parse("169.254.169.254")],
        };

        string? redirectedAuthHeader = null;
        using var inner = new StubHttpHandler((
            request,
            _) =>
        {
            if (string.Equals(request.RequestUri?.Host, "api.github.com", StringComparison.OrdinalIgnoreCase))
            {
                var redirect = new HttpResponseMessage(HttpStatusCode.Found);
                redirect.Headers.Location = new Uri("https://objects.githubusercontent.com/release/rules.zip");
                return Task.FromResult(redirect);
            }

            redirectedAuthHeader = request.Headers.Authorization?.ToString();
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK));
        });

        using var validator = new YaraForgeOutboundValidationHandler(
            ["api.github.com", "objects.githubusercontent.com", "evil.internal"],
            inner,
            (
                host,
                _) => Task.FromResult(dnsMap[host]));
#pragma warning disable IDISP014 // Unit test constructs an isolated HttpClient wrapping the test validation handler.
        using var client = new HttpClient(validator);
#pragma warning restore IDISP014

        // 1. Plain HTTP rejected
        Func<Task> httpAct = async () =>
        {
            using var response = await client.GetAsync(
                new Uri("http://api.github.com/repos"),
                TestContext.Current.CancellationToken);
        };
        await httpAct.Should().ThrowAsync<InvalidOperationException>().WithMessage("*HTTPS*");

        // 2. Non-allowlisted host rejected
        Func<Task> unapprovedHostAct = async () =>
        {
            using var response = await client.GetAsync(
                new Uri("https://untrusted.example.com/file.zip"),
                TestContext.Current.CancellationToken);
        };
        await unapprovedHostAct.Should().ThrowAsync<InvalidOperationException>().WithMessage("*allowlist*");

        // 3. DNS resolving to cloud IMDS (169.254.169.254) rejected
        Func<Task> imdsAct = async () =>
        {
            using var response = await client.GetAsync(
                new Uri("https://evil.internal/latest/meta-data"),
                TestContext.Current.CancellationToken);
        };
        await imdsAct.Should().ThrowAsync<InvalidOperationException>().WithMessage("*blocked*");

        // 4. Allowed cross-origin redirect strips Authorization header
        using var authRequest = new HttpRequestMessage(HttpMethod.Get, new Uri("https://api.github.com/repos/test"));
        authRequest.Headers.Authorization = new AuthenticationHeaderValue("Bearer", "secret-github-token");
        using var okResponse = await client.SendAsync(authRequest, TestContext.Current.CancellationToken);
        okResponse.StatusCode.Should().Be(HttpStatusCode.OK);
        redirectedAuthHeader.Should().BeNull();
    }

    [Fact]
    public async Task ScannerService_DirectToSpoolCleansUpTempFilesAndEmitsTelemetryWithoutLeakingPayloadAsync()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), $"yarax-direct-spool-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);

        var recordedActivities = new ConcurrentBag<Activity>();
        var scanOutcomes = new ConcurrentBag<string?>();

        using var activityListener = new ActivityListener
        {
            ShouldListenTo =
                source => string.Equals(source.Name, YaraXTelemetry.ActivitySourceName, StringComparison.Ordinal),
            Sample = (ref ActivityCreationOptions<ActivityContext> _) => ActivitySamplingResult.AllDataAndRecorded,
            ActivityStopped = activity => recordedActivities.Add(activity),
        };
        ActivitySource.AddActivityListener(activityListener);

        using var meterListener = new MeterListener
        {
            InstrumentPublished = (
                instrument,
                listener) =>
            {
                if (string.Equals(instrument.Meter.Name, YaraXTelemetry.MeterName, StringComparison.Ordinal))
                {
                    listener.EnableMeasurementEvents(instrument);
                }
            },
        };
        meterListener.SetMeasurementEventCallback<long>((
            instrument,
            _,
            tags,
            _) =>
        {
            if (string.Equals(instrument.Name, "yarax.scans.total", StringComparison.Ordinal))
            {
                foreach (var tag in tags)
                {
                    if (string.Equals(tag.Key, "outcome", StringComparison.Ordinal))
                    {
                        scanOutcomes.Add(tag.Value?.ToString());
                    }
                }
            }
        });
        meterListener.Start();

        var services = new ServiceCollection();
        services.AddYaraXInterop(cfg =>
        {
            cfg.RuleSources.Add("""rule direct_spool_marker { strings: $m = "DIRECT-SPOOL-HIT" condition: $m }""");
            cfg.TempDirectory = tempDir;
            cfg.MaxInMemoryScanBytes = 64;
            cfg.MaxFileBytes = 4096;
            cfg.SpoolBudgetBytes = 8192;
            cfg.MaxConcurrentSpools = 2;
            cfg.HotReload.Enabled = false;
        });

        await using var provider = services.BuildServiceProvider();
        var hostedServices = provider.GetServices<IHostedService>();
        foreach (var hs in hostedServices)
        {
            await hs.StartAsync(TestContext.Current.CancellationToken);
        }

        try
        {
            var scanner = provider.GetRequiredService<IYaraXScannerService>();
            var secretPayload =
                Encoding.UTF8.GetBytes(new string('A', 200) + "DIRECT-SPOOL-HIT" + new string('B', 200));

            await using var stream = new MemoryStream(secretPayload);
            var result = await scanner.ScanStreamAsync(
                stream,
                expectedLength: secretPayload.Length,
                cancellationToken: TestContext.Current.CancellationToken);

            result.IsMatch.Should().BeTrue();
            result.ScannedBytes.Should().Be(secretPayload.Length);

            // Temp spool file was cleaned up immediately
            Directory.GetFiles(tempDir, "scan-*.tmp").Should().BeEmpty();

            // Telemetry captured scan activity without payload bytes
            var scanActivity = recordedActivities
                .Should()
                .Contain(a => string.Equals(a.OperationName, "yarax.scan.stream", StringComparison.Ordinal))
                .Subject;
            scanActivity.GetTagItem("yarax.scan.is_match").Should().BeOfType<bool>().Which.Should().BeTrue();
            scanActivity.GetTagItem("yarax.scan.bytes").Should().Be((long)secretPayload.Length);
            foreach (var tag in scanActivity.TagObjects)
            {
                (tag.Value?.ToString() ?? string.Empty).Should().NotContain("DIRECT-SPOOL-HIT");
            }

            scanOutcomes.Should().Contain("match");
        }
        finally
        {
            foreach (var hs in hostedServices)
            {
                await hs.StopAsync(TestContext.Current.CancellationToken);
            }

            if (Directory.Exists(tempDir))
            {
                Directory.Delete(tempDir, recursive: true);
            }
        }
    }

    private sealed class StubHttpHandler : HttpMessageHandler
    {
        private readonly Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> _handler;

        public StubHttpHandler(Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> handler)
        {
            ArgumentNullException.ThrowIfNull(handler);
            _handler = handler;
        }

        protected override Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request,
            CancellationToken cancellationToken) =>
            _handler(request, cancellationToken);
    }
}
