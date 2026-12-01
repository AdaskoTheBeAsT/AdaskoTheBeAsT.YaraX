using System;
using System.IO;
using System.Linq;
using System.Threading.Tasks;
using AdaskoTheBeAsT.YaraX.Contracts;
using AwesomeAssertions;
using Xunit;

namespace AdaskoTheBeAsT.YaraX.RuleSync.Test;

public sealed class RuleSyncCliOptionsTests
{
    [Fact]
    public void TryParse_AllSupportedOptions_PopulatesOptionsRecord()
    {
        var args = new[]
        {
            "--package",
            "Extended",
            "--output",
            "custom-rules",
            "--tag",
            "20261129",
            "--token",
            "ghp_test_token",
            "--api-base-url",
            "https://mock.github.local",
            "--notify-url",
            "http://localhost:8080/api/v1/yarax/rules/reload",
            "--force",
            "--keep-source",
            "--relaxed-regex",
            "--ignore-module",
            "cuckoo",
            "--ignore-module",
            "magic",
        };

        var parsed = RuleSyncCliOptions.TryParse(args, out var options, out var error);

        parsed.Should().BeTrue();
        error.Should().BeNull();
        options.Package.Should().Be(YaraForgePackage.Extended);
        options.OutputDirectory.Should().Be("custom-rules");
        options.ReleaseTag.Should().Be("20261129");
        options.GitHubToken.Should().Be("ghp_test_token");
        options.ApiBaseUrl.Should().Be("https://mock.github.local");
        options.NotifyUrl.Should().Be("http://localhost:8080/api/v1/yarax/rules/reload");
        options.Force.Should().BeTrue();
        options.KeepSourceRuleFile.Should().BeTrue();
        options.RelaxedRegex.Should().BeTrue();
        options.ShowHelp.Should().BeFalse();
        options.IgnoredModules.Should().Equal("cuckoo", "magic");
    }

    [Theory]
    [InlineData("-h")]
    [InlineData("--help")]
    [InlineData("-?")]
    public void TryParse_HelpFlags_SetsShowHelp(string flag)
    {
        var parsed = RuleSyncCliOptions.TryParse([flag], out var options, out var error);

        parsed.Should().BeTrue();
        error.Should().BeNull();
        options.ShowHelp.Should().BeTrue();
    }

    [Theory]
    [InlineData("-p", "core", YaraForgePackage.Core)]
    [InlineData("-p", "EXTENDED", YaraForgePackage.Extended)]
    [InlineData("--package", "Full", YaraForgePackage.Full)]
    public void TryParse_PackageShortAndLongFlags_ParseCaseInsensitively(
        string flag,
        string value,
        YaraForgePackage expected)
    {
        var parsed = RuleSyncCliOptions.TryParse([flag, value], out var options, out var error);

        parsed.Should().BeTrue();
        error.Should().BeNull();
        options.Package.Should().Be(expected);
    }

    [Fact]
    public void TryParse_InvalidPackage_ReturnsFalseWithError()
    {
        var parsed = RuleSyncCliOptions.TryParse(["--package", "Enterprise"], out _, out var error);

        parsed.Should().BeFalse();
        error.Should().Contain("Invalid package");
    }

    [Theory]
    [InlineData("--tag", "../etc/passwd")]
    [InlineData("--notify-url", "not-a-valid-url")]
    [InlineData("--notify-url", "ftp://internal.local/reload")]
    [InlineData("--api-base-url", "file:///etc/passwd")]
    public void TryParse_InvalidOptionValues_ReturnsFalseWithValidationError(
        string option,
        string invalidValue)
    {
        var parsed = RuleSyncCliOptions.TryParse([option, invalidValue], out _, out var error);

        parsed.Should().BeFalse();
        error.Should().NotBeNullOrWhiteSpace();
    }

    [Theory]
    [InlineData("--unknown-flag")]
    [InlineData("--package")]
    [InlineData("--output")]
    [InlineData("--ignore-module")]
    public void TryParse_UnknownOrIncompleteArguments_ReturnsFalseWithError(string arg)
    {
        var parsed = RuleSyncCliOptions.TryParse([arg], out _, out var error);

        parsed.Should().BeFalse();
        error.Should().NotBeNullOrWhiteSpace();
    }

    [Fact]
    public void RootCommand_ProvidesPackageCompletions()
    {
        var rootCommand = RuleSyncCliOptions.CreateRootCommand();
        var parseResult = rootCommand.Parse("--package ");

        var completions = parseResult.GetCompletions().Select(static c => c.Label).ToArray();

        completions.Should().Contain(["Core", "Extended", "Full"]);
    }

    [Fact]
    public async Task RunAsync_HelpAndVersion_PrintOutputAndReturnZeroAsync()
    {
        await using var helpOut = new StringWriter();
        await using var helpErr = new StringWriter();
        var helpExit = await Program.RunAsync(["--help"], helpOut, helpErr, TestContext.Current.CancellationToken);

        helpExit.Should().Be(0);
        helpErr.ToString().Should().BeEmpty();
        var helpText = helpOut.ToString();
        helpText.Should().Contain("--package");
        helpText.Should().Contain("--output");
        helpText.Should().Contain("--tag");
        helpText.Should().Contain("--ignore-module");
        helpText.Should().Contain("--notify-url");

        await using var versionOut = new StringWriter();
        await using var versionErr = new StringWriter();
        var versionExit = await Program.RunAsync(
            ["--version"],
            versionOut,
            versionErr,
            TestContext.Current.CancellationToken);

        versionExit.Should().Be(0);
        versionErr.ToString().Should().BeEmpty();
        versionOut.ToString().Should().NotBeNullOrWhiteSpace();
    }

    [Fact]
    public async Task RunAsync_InvalidArguments_WritesErrorAndReturnsNonZeroAsync()
    {
        await using var stdout = new StringWriter();
        await using var stderr = new StringWriter();

        var exitCode = await Program.RunAsync(
            ["--unknown-flag"],
            stdout,
            stderr,
            TestContext.Current.CancellationToken);

        exitCode.Should().NotBe(0);
        stderr.ToString().Should().Contain("--unknown-flag");
    }

    [Fact]
    public void TryParse_DefaultPackageFromEnvironmentVariable_UsesConfiguredEnum()
    {
        var original = Environment.GetEnvironmentVariable("YARA_FORGE_PACKAGE");
        try
        {
            Environment.SetEnvironmentVariable("YARA_FORGE_PACKAGE", "Full");

            var parsed = RuleSyncCliOptions.TryParse([], out var options, out var error);

            parsed.Should().BeTrue();
            error.Should().BeNull();
            options.Package.Should().Be(YaraForgePackage.Full);
        }
        finally
        {
            Environment.SetEnvironmentVariable("YARA_FORGE_PACKAGE", original);
        }
    }

    [Fact]
    public async Task Main_WriteLineAsync_AndNotifyWebApiAsync_InvokeEntryPointAndNotifyEndpointAsync()
    {
        var exitCode = await Program.Main(["--version"]);
        exitCode.Should().Be(0);

        await using var writer = new StringWriter();
        await Program.WriteLineAsync(writer, "sync-line", TestContext.Current.CancellationToken);
        writer.ToString().TrimEnd().Should().Be("sync-line");

        using var listener = new System.Net.Sockets.TcpListener(System.Net.IPAddress.Loopback, 0);
        listener.Start();
        var port = ((System.Net.IPEndPoint)listener.LocalEndpoint).Port;
        var serverTask = Task.Run(
            async () =>
            {
                using var client = await listener.AcceptTcpClientAsync(TestContext.Current.CancellationToken);
                await using var stream = client.GetStream();
                var buffer = new byte[1024];
                _ = await stream.ReadAsync(buffer, TestContext.Current.CancellationToken);
                var response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK"u8.ToArray();
                await stream.WriteAsync(response, TestContext.Current.CancellationToken);
                await stream.FlushAsync(TestContext.Current.CancellationToken);
            },
            TestContext.Current.CancellationToken);

        await using var notifyWriter = new StringWriter();
        await Program.NotifyWebApiAsync(
            notifyWriter,
            string.Create(
                System.Globalization.CultureInfo.InvariantCulture,
                $"http://127.0.0.1:{port}/api/v1/yarax/rules/reload"),
            TestContext.Current.CancellationToken);
        await serverTask;

        notifyWriter.ToString().Should().Contain("200");
    }
}
