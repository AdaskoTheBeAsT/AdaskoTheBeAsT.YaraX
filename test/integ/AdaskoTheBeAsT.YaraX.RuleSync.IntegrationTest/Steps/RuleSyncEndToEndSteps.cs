using System;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using AdaskoTheBeAsT.YaraX.Contracts;
using AdaskoTheBeAsT.YaraX.Interop;
using AwesomeAssertions;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Reqnroll;
using Xunit;

#pragma warning disable IDISP003, IDISP006, IDISP013, SCS0018, SEC0116 // Reqnroll scenario manages Kestrel server and temp directory across steps.

namespace AdaskoTheBeAsT.YaraX.RuleSync.IntegrationTest.Steps;

[Binding]
[Scope(Feature = "RuleSyncEndToEnd")]
public sealed class RuleSyncEndToEndSteps : IAsyncDisposable
{
    private const string ReleaseTag = "20261207";
    private const string MarkerToken = "RULESYNC-INTEGRATION-MARKER-7741";

    private const string SampleRule = $$"""
                                        rule rulesync_integration_marker : rulesync
                                        {
                                            strings:
                                                $m = "{{MarkerToken}}"
                                            condition:
                                                $m
                                        }
                                        """;

    private WebApplication? _kestrelApp;
    private string _baseUrl = string.Empty;
    private string _outputDir = string.Empty;
    private int _releaseRequests;
    private int _downloadRequests;
    private int _notifyRequests;

    private int _firstExitCode;
    private int _secondExitCode;
    private int _thirdExitCode;
    private string _stdout = string.Empty;
    private string _tamperedStderr = string.Empty;
    private string _ssrfStderr = string.Empty;
    private int _requestsBeforeSsrf;
    private int _requestsAfterSsrf;

    [Given("a real Kestrel mock YARA Forge and reload server serving a valid Core release")]
    public Task GivenValidMockForgeServerAsync() => StartMockForgeServerAsync(tamperDigest: false);

    [Given("a real Kestrel mock YARA Forge server serving a release with a tampered SHA-256 digest")]
    public Task GivenTamperedMockForgeServerAsync() => StartMockForgeServerAsync(tamperDigest: true);

    [When("I execute RuleSync CLI with keep-source and notify-url enabled")]
    public async Task WhenIExecuteRuleSyncWithKeepSourceAndNotifyAsync()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var stdout = new StringWriter();
        await using var stderr = new StringWriter();

        _firstExitCode = await Program.RunAsync(
            [
                "--package",
                "Core",
                "--output",
                _outputDir,
                "--api-base-url",
                _baseUrl,
                "--keep-source",
                "--notify-url",
                $"{_baseUrl}/api/v1/yarax/rules/reload",
            ],
            stdout,
            stderr,
            enforceOutboundUrlValidation: false,
            ct);

        _stdout = stdout.ToString();
        stderr.ToString().Should().BeEmpty();
    }

    [When("I execute RuleSync CLI initially, run it again without force, and then run it with force")]
    public async Task WhenIExecuteRuleSyncIdempotentAndForceAsync()
    {
        var ct = TestContext.Current.CancellationToken;
        var baseArgs = new[]
        {
            "--package",
            "Core",
            "--output",
            _outputDir,
            "--api-base-url",
            _baseUrl,
            "--notify-url",
            $"{_baseUrl}/api/v1/yarax/rules/reload",
        };

        await using var out1 = new StringWriter();
        await using var err1 = new StringWriter();
        _firstExitCode = await Program.RunAsync(baseArgs, out1, err1, enforceOutboundUrlValidation: false, ct);

        await using var out2 = new StringWriter();
        await using var err2 = new StringWriter();
        _secondExitCode = await Program.RunAsync(baseArgs, out2, err2, enforceOutboundUrlValidation: false, ct);

        await using var out3 = new StringWriter();
        await using var err3 = new StringWriter();
        _thirdExitCode = await Program.RunAsync(
            [.. baseArgs, "--force"],
            out3,
            err3,
            enforceOutboundUrlValidation: false,
            ct);
    }

    [When("I execute RuleSync CLI against the tampered release and also with default outbound URL validation")]
    public async Task WhenIExecuteRuleSyncAgainstTamperedAndSsrfAsync()
    {
        var ct = TestContext.Current.CancellationToken;
        var args = new[]
        {
            "--package",
            "Core",
            "--output",
            _outputDir,
            "--api-base-url",
            _baseUrl,
        };

        await using var out1 = new StringWriter();
        await using var err1 = new StringWriter();
        _firstExitCode = await Program.RunAsync(args, out1, err1, enforceOutboundUrlValidation: false, ct);
        _tamperedStderr = err1.ToString();

        _requestsBeforeSsrf = Volatile.Read(ref _releaseRequests) + Volatile.Read(ref _downloadRequests);

        await using var out2 = new StringWriter();
        await using var err2 = new StringWriter();
        _secondExitCode = await Program.RunAsync(args, out2, err2, enforceOutboundUrlValidation: true, ct);
        _ssrfStderr = err2.ToString();

        _requestsAfterSsrf = Volatile.Read(ref _releaseRequests) + Volatile.Read(ref _downloadRequests);
    }

    [Then(
        "RuleSync exits with zero, writes valid compiled rules and manifest, notifies reload once, and the compiled bundle detects the marker")]
    public async Task ThenRuleSyncWritesValidBundleAndNotifiesAsync()
    {
        var ct = TestContext.Current.CancellationToken;
        _firstExitCode.Should().Be(0);
        _stdout.Should().Contain("Core");
        _stdout.Should().Contain(ReleaseTag);
        _stdout.Should().Contain("Notified WebApi reload endpoint");
        Volatile.Read(ref _notifyRequests).Should().Be(1);

        var manifestPath = Path.Combine(_outputDir, YaraForgeOptions.ManifestFileName);
        File.Exists(manifestPath).Should().BeTrue();
        var manifestJson = await File.ReadAllTextAsync(manifestPath, ct);
        var manifest = JsonSerializer.Deserialize(manifestJson, YaraXJsonSerializerContext.Default.YaraForgeManifest);
        manifest.Should().NotBeNull();
        manifest.Package.Should().Be(YaraForgePackage.Core);
        manifest.ReleaseTag.Should().Be(ReleaseTag);
        manifest.RuleCount.Should().Be(1);
        manifest.SourceFileName.Should().NotBeNullOrWhiteSpace();

        var compiledPath = Path.Combine(_outputDir, manifest.CompiledFileName);
        var sourcePath = Path.Combine(_outputDir, manifest.SourceFileName);
        File.Exists(compiledPath).Should().BeTrue();
        File.Exists(sourcePath).Should().BeTrue();

        var compiledBytes = await File.ReadAllBytesAsync(compiledPath, ct);
        using var rules = YaraXRules.Deserialize(compiledBytes);
        using var scanner = rules.CreateScanner();

        var cleanResult = scanner.Scan("benign content"u8);
        cleanResult.IsMatch.Should().BeFalse();

        var matchResult = scanner.Scan(Encoding.UTF8.GetBytes($"prefix-{MarkerToken}-suffix"));
        matchResult.IsMatch.Should().BeTrue();
        matchResult.Matches.Should().ContainSingle(m => m.Identifier == "rulesync_integration_marker");
    }

    [Then("the archive is downloaded twice and the reload endpoint is notified twice")]
    public void ThenArchiveDownloadedTwiceAndNotifiedTwice()
    {
        _firstExitCode.Should().Be(0);
        _secondExitCode.Should().Be(0);
        _thirdExitCode.Should().Be(0);

        Volatile.Read(ref _releaseRequests).Should().Be(3);
        Volatile.Read(ref _downloadRequests).Should().Be(2);
        Volatile.Read(ref _notifyRequests).Should().Be(2);
    }

    [Then(
        "both invocations exit non-zero, no compiled bundle is written, and default outbound validation blocks requests before hitting Kestrel")]
    public void ThenTamperedAndSsrfInvocationsFailCleanly()
    {
        _firstExitCode.Should().NotBe(0);
        _tamperedStderr.Should().Contain("SHA-256");

        _secondExitCode.Should().NotBe(0);
        _ssrfStderr.Should().Contain("HTTPS");
        _requestsAfterSsrf.Should().Be(_requestsBeforeSsrf);

        var manifestPath = Path.Combine(_outputDir, YaraForgeOptions.ManifestFileName);
        File.Exists(manifestPath).Should().BeFalse();
        Directory.GetFiles(_outputDir, "*.yrxc").Should().BeEmpty();
    }

    public async ValueTask DisposeAsync()
    {
        if (_kestrelApp is not null)
        {
            await _kestrelApp.StopAsync(CancellationToken.None);
            await _kestrelApp.DisposeAsync();
            _kestrelApp = null;
        }

        if (!string.IsNullOrEmpty(_outputDir)
            && Directory.Exists(_outputDir))
        {
            try
            {
                Directory.Delete(_outputDir, recursive: true);
            }
            catch (IOException ex)
            {
                System.Diagnostics.Debug.WriteLine(ex.Message);
            }
        }
    }

    private static byte[] CreateForgeZipBytes()
    {
        using var ms = new MemoryStream();
        using (var archive = new ZipArchive(ms, ZipArchiveMode.Create, leaveOpen: true))
        {
            var entry = archive.CreateEntry("packages/core/yara-rules-core.yar");
            using var writer = new StreamWriter(
                entry.Open(),
                new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
            writer.Write(SampleRule);
        }

        return ms.ToArray();
    }

    private async Task StartMockForgeServerAsync(bool tamperDigest)
    {
        var ct = TestContext.Current.CancellationToken;
        _outputDir = Path.Combine(Path.GetTempPath(), $"yarax-rulesync-integ-{Guid.NewGuid():N}");
        Directory.CreateDirectory(_outputDir);

        var zipBytes = CreateForgeZipBytes();
        var assetName = YaraForgeRuleSyncService.GetAssetFileName(YaraForgePackage.Core);
        var digest = tamperDigest
            ? "sha256:0000000000000000000000000000000000000000000000000000000000000000"
            : $"sha256:{Convert.ToHexStringLower(SHA256.HashData(zipBytes))}";

        var builder = WebApplication.CreateBuilder();
        builder.Logging.ClearProviders();
        builder.WebHost.UseUrls("http://127.0.0.1:0");

        _kestrelApp = builder.Build();
        _kestrelApp.MapGet(
            "/repos/YARAHQ/yara-forge/releases/latest",
            () =>
            {
                Interlocked.Increment(ref _releaseRequests);
                var payload = JsonSerializer.Serialize(
                    new
                    {
                        tag_name = ReleaseTag,
                        name = $"YARA Forge {ReleaseTag}",
                        assets = new[]
                        {
                            new
                            {
                                name = assetName,
                                browser_download_url = $"{_baseUrl}/download/{assetName}",
                                digest,
                                size = zipBytes.LongLength,
                            },
                        },
                    });
                return Results.Text(payload, "application/json", Encoding.UTF8);
            });

        _kestrelApp.MapGet(
            $"/download/{assetName}",
            () =>
            {
                Interlocked.Increment(ref _downloadRequests);
                return Results.Bytes(zipBytes, "application/zip");
            });

        _kestrelApp.MapPost(
            "/api/v1/yarax/rules/reload",
            () =>
            {
                Interlocked.Increment(ref _notifyRequests);
                return Results.Ok(
                    new
                    {
                        reloaded = true,
                    });
            });

        await _kestrelApp.StartAsync(ct);

        var addresses = _kestrelApp.Services.GetRequiredService<IServer>()
            .Features.Get<IServerAddressesFeature>()!
            .Addresses;
        _baseUrl = addresses.First().TrimEnd('/');
    }
}
