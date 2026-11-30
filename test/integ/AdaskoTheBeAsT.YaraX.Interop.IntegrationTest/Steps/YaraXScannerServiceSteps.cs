using System;
using System.IO;
using System.Linq;
using System.Text;
using System.Threading.Tasks;
using AdaskoTheBeAsT.YaraX.Contracts;
using AwesomeAssertions;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;
using Reqnroll;
using Xunit;

#pragma warning disable IDISP003, IDISP013, SCS0018, SEC0116 // Integration test manages host and temp files across scenario steps.

namespace AdaskoTheBeAsT.YaraX.Interop.IntegrationTest.Steps;

[Binding]
[Scope(Feature = nameof(YaraXScannerService))]
public sealed class YaraXScannerServiceSteps : IAsyncDisposable
{
    private const string SampleRule = """
                                      rule hosted_service_rule : hosted
                                      {
                                          strings:
                                              $marker = "HOSTED-SERVICE-MARKER"
                                          condition:
                                              $marker
                                      }
                                      """;

    private IHost? _host;
    private bool _hostStarted;
    private string? _tempSpoolDir;
    private string? _tempScanFile;
    private YaraXScanResult? _bytesResult;
    private YaraXScanResult? _fileResult;
    private YaraXScanResult? _smallStreamResult;
    private bool _smallStreamCanRead;
    private YaraXScanResult? _largeStreamResult;
    private long _largePayloadLength;
    private bool _largeStreamCanRead;
    private YaraXScanResult[]? _concurrentResults;
    private YaraXScanResult? _emptyStreamResult;
    private Exception? _shortStreamException;
    private Exception? _longStreamException;
    private Exception? _oversizedStreamException;
    private Exception? _oversizedBytesException;
    private Exception? _startupException;

    [Given("a hosted YaraX scanner service with inline rule and 64 byte in-memory limit")]
    public async Task GivenHostedScannerServiceWithInlineRuleAsync()
    {
        _tempSpoolDir = Path.Combine(Path.GetTempPath(), $"yarax-spool-{Guid.NewGuid():N}");
        _tempScanFile = Path.Combine(Path.GetTempPath(), $"yarax-input-{Guid.NewGuid():N}.bin");

        _host = Host.CreateDefaultBuilder()
            .ConfigureServices(services => services.AddYaraXInterop(cfg =>
            {
                cfg.RuleSources.Add(SampleRule);
                cfg.WorkerCount = 2;
                cfg.QueueCapacity = 32;
                cfg.MaxFileBytes = 1024 * 1024;
                cfg.MaxInMemoryScanBytes = 64;
                cfg.TempDirectory = _tempSpoolDir;
            }))
            .Build();

        await _host.StartAsync(TestContext.Current.CancellationToken);
        _hostStarted = true;
    }

    [Given("a hosted YaraX scanner service with a 32 byte maximum file limit")]
    public async Task GivenHostedScannerServiceWithSmallMaxFileLimitAsync()
    {
        _host = Host.CreateDefaultBuilder()
            .ConfigureServices(services => services.AddYaraXInterop(cfg =>
            {
                cfg.RuleSources.Add(SampleRule);
                cfg.MaxFileBytes = 32;
                cfg.MaxInMemoryScanBytes = 16;
            }))
            .Build();

        await _host.StartAsync(TestContext.Current.CancellationToken);
        _hostStarted = true;
    }

    [Given("a hosted YaraX scanner service configured without any rule sources")]
    public void GivenHostedScannerServiceWithoutRuleSources()
    {
        _host = Host.CreateDefaultBuilder()
            .ConfigureServices(services => services.AddYaraXInterop(cfg =>
            {
                cfg.WorkerCount = 1;
            }))
            .Build();
    }

    [When(
        "I scan matching bytes, a matching disk file, a small stream, a spooled large stream, and 20 concurrent payloads")]
    public async Task WhenIScanAllPayloadKindsConcurrentlyAsync()
    {
        var scanner = _host!.Services.GetRequiredService<IYaraXScannerService>();
        scanner.MaximumFileBytes.Should().Be(1024 * 1024);
        scanner.GetRulesInfo().RuleCount.Should().Be(1);

        _bytesResult = await scanner.ScanBytesAsync(
            Encoding.UTF8.GetBytes("prefix HOSTED-SERVICE-MARKER suffix"),
            cancellationToken: TestContext.Current.CancellationToken);

        await File.WriteAllTextAsync(
            _tempScanFile!,
            "file HOSTED-SERVICE-MARKER end",
            TestContext.Current.CancellationToken);
        _fileResult = await scanner.ScanFileAsync(
            _tempScanFile!,
            cancellationToken: TestContext.Current.CancellationToken);

        await using (var smallStream = new MemoryStream(Encoding.UTF8.GetBytes("HOSTED-SERVICE-MARKER")))
        {
            _smallStreamResult = await scanner.ScanStreamAsync(
                smallStream,
                expectedLength: smallStream.Length,
                cancellationToken: TestContext.Current.CancellationToken);
            _smallStreamCanRead = smallStream.CanRead;
        }

        var largeBytes = Encoding.UTF8.GetBytes(
            new string('A', 200) + "HOSTED-SERVICE-MARKER" + new string('B', 200));
        _largePayloadLength = largeBytes.Length;
        await using (var largeStream = new MemoryStream(largeBytes))
        {
            _largeStreamResult = await scanner.ScanStreamAsync(
                largeStream,
                expectedLength: largeBytes.Length,
                cancellationToken: TestContext.Current.CancellationToken);
            _largeStreamCanRead = largeStream.CanRead;
        }

        var concurrentTasks = Enumerable.Range(0, 20)
            .Select(i => scanner.ScanBytesAsync(
                Encoding.UTF8.GetBytes(i % 2 == 0 ? "HOSTED-SERVICE-MARKER" : "clean-payload"),
                cancellationToken: TestContext.Current.CancellationToken))
            .ToArray();
        _concurrentResults = await Task.WhenAll(concurrentTasks);
    }

    [Then("all expected matches succeed, caller streams remain open, and the temp spool directory is clean")]
    public void ThenAllExpectedMatchesSucceedAndSpoolDirectoryIsClean()
    {
        _bytesResult!.IsMatch.Should().BeTrue();
        _fileResult!.IsMatch.Should().BeTrue();
        _smallStreamResult!.IsMatch.Should().BeTrue();
        _smallStreamCanRead.Should().BeTrue();
        _largeStreamResult!.IsMatch.Should().BeTrue();
        _largeStreamResult.ScannedBytes.Should().Be(_largePayloadLength);
        _largeStreamCanRead.Should().BeTrue();

        if (_tempSpoolDir is not null
            && Directory.Exists(_tempSpoolDir))
        {
            Directory.GetFiles(_tempSpoolDir).Should().BeEmpty();
        }

        _concurrentResults.Should().NotBeNull();
        for (var i = 0; i < _concurrentResults.Length; i++)
        {
            _concurrentResults[i].IsMatch.Should().Be(i % 2 == 0);
        }
    }

    [When("I exercise stream length mismatches and oversized payloads")]
    public async Task WhenIExerciseStreamLengthMismatchesAndOversizedPayloadsAsync()
    {
        var scanner = _host!.Services.GetRequiredService<IYaraXScannerService>();

        await using (var emptyStream = new MemoryStream())
        {
            _emptyStreamResult = await scanner.ScanStreamAsync(
                emptyStream,
                expectedLength: 0,
                cancellationToken: TestContext.Current.CancellationToken);
        }

        await using (var shortStream = new MemoryStream("abc"u8.ToArray()))
        {
            _shortStreamException = await CaptureExceptionAsync<YaraXScanResult>(() => scanner.ScanStreamAsync(
                shortStream,
                expectedLength: 10,
                cancellationToken: TestContext.Current.CancellationToken));
        }

        await using (var longStream = new MemoryStream("0123456789"u8.ToArray()))
        {
            _longStreamException = await CaptureExceptionAsync<YaraXScanResult>(() => scanner.ScanStreamAsync(
                longStream,
                expectedLength: 4,
                cancellationToken: TestContext.Current.CancellationToken));
        }

        await using (var oversizedStream = new MemoryStream(new byte[64]))
        {
            _oversizedStreamException = await CaptureExceptionAsync<YaraXScanResult>(() => scanner.ScanStreamAsync(
                oversizedStream,
                cancellationToken: TestContext.Current.CancellationToken));
        }

        _oversizedBytesException = await CaptureExceptionAsync<YaraXScanResult>(() => scanner.ScanBytesAsync(
            new byte[64],
            cancellationToken: TestContext.Current.CancellationToken));
    }

    [Then(
        "empty streams succeed while mismatched lengths throw InvalidDataException and oversized payloads throw YaraXPayloadTooLargeException")]
    public void ThenLengthAndSizeValidationsBehaveAsExpected()
    {
        _emptyStreamResult!.IsMatch.Should().BeFalse();
        _emptyStreamResult.ScannedBytes.Should().Be(0);
        _shortStreamException.Should().BeOfType<InvalidDataException>();
        _longStreamException.Should().BeOfType<InvalidDataException>();
        _oversizedStreamException.Should().BeOfType<YaraXPayloadTooLargeException>();
        _oversizedBytesException.Should().BeOfType<YaraXPayloadTooLargeException>();
    }

    [When("I attempt to start the host")]
    public async Task WhenIAttemptToStartTheHostAsync()
    {
        _startupException = await CaptureExceptionAsync(() => _host!.StartAsync(TestContext.Current.CancellationToken));
    }

    [Then("startup fails with OptionsValidationException")]
    public void ThenStartupFailsWithOptionsValidationException()
    {
        var validationException = _startupException switch
        {
            OptionsValidationException direct => direct,
            AggregateException aggregate => aggregate.Flatten()
                .InnerExceptions
                .OfType<OptionsValidationException>()
                .FirstOrDefault(),
            _ => null,
        };

        validationException.Should().NotBeNull();
    }

    [AfterScenario]
    public async Task CleanupScenarioAsync()
    {
        await DisposeAsync();
    }

    public async ValueTask DisposeAsync()
    {
        try
        {
            if (_host is not null)
            {
                if (_hostStarted)
                {
                    await _host.StopAsync(TestContext.Current.CancellationToken);
                    _hostStarted = false;
                }

                _host.Dispose();
                _host = null;
            }
        }
        finally
        {
            if (_tempScanFile is not null
                && File.Exists(_tempScanFile))
            {
                File.Delete(_tempScanFile);
            }

            if (_tempSpoolDir is not null
                && Directory.Exists(_tempSpoolDir))
            {
                Directory.Delete(_tempSpoolDir, recursive: true);
            }
        }
    }

    private static async Task<Exception?> CaptureExceptionAsync(Func<Task> action)
    {
        ArgumentNullException.ThrowIfNull(action);

        try
        {
            await action();
            return null;
        }
        catch (Exception ex)
        {
            return ex;
        }
    }

    private static async Task<Exception?> CaptureExceptionAsync<T>(Func<Task<T>> action)
    {
        ArgumentNullException.ThrowIfNull(action);

        try
        {
            _ = await action();
            return null;
        }
        catch (Exception ex)
        {
            return ex;
        }
    }
}
