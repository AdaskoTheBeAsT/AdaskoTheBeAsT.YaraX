using System;
using System.CommandLine;
using System.Globalization;
using System.IO;
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;
using AdaskoTheBeAsT.YaraX.Contracts;
using AdaskoTheBeAsT.YaraX.Interop;

namespace AdaskoTheBeAsT.YaraX.RuleSync;

internal static class Program
{
    private static readonly HttpClient NotifyHttpClient = new()
    {
        Timeout = TimeSpan.FromSeconds(30),
    };

#pragma warning disable CC0061 // C# application entry point must be named Main.
    public static Task<int> Main(string[] args) => RunAsync(args);
#pragma warning restore CC0061

    internal static Task<int> RunAsync(
        string[] args,
        TextWriter? output = null,
        TextWriter? error = null,
        CancellationToken cancellationToken = default) =>
        RunAsync(args, output, error, enforceOutboundUrlValidation: true, cancellationToken);

    internal static async Task<int> RunAsync(
        string[] args,
        TextWriter? output,
        TextWriter? error,
        bool enforceOutboundUrlValidation,
        CancellationToken cancellationToken = default)
    {
        var rootCommand = RuleSyncCliOptions.CreateRootCommand((
            cliOptions,
            parseResult,
            ct) => ExecuteAsync(cliOptions, parseResult, enforceOutboundUrlValidation, ct));
        var parseResult = rootCommand.Parse(args);
        var invocationConfiguration = new InvocationConfiguration
        {
            EnableDefaultExceptionHandler = false,
            Output = output ?? Console.Out,
            Error = error ?? Console.Error,
        };

        try
        {
            return await parseResult.InvokeAsync(invocationConfiguration, cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            await invocationConfiguration.Error
                .WriteLineAsync("Rule sync cancelled.".AsMemory(), CancellationToken.None)
                .ConfigureAwait(false);
            return 1;
        }
        catch (Exception ex) when (ex is IOException or HttpRequestException or YaraXException
                                       or InvalidOperationException or InvalidDataException or ArgumentException)
        {
            await invocationConfiguration.Error
                .WriteLineAsync($"Rule sync failed: {ex.Message}".AsMemory(), CancellationToken.None)
                .ConfigureAwait(false);
            return 1;
        }
    }

    internal static Task WriteLineAsync(
        TextWriter output,
        string message,
        CancellationToken cancellationToken) =>
        output.WriteLineAsync(message.AsMemory(), cancellationToken);

    internal static async Task NotifyWebApiAsync(
        TextWriter output,
        string notifyUrl,
        CancellationToken cancellationToken)
    {
        using var request = new HttpRequestMessage(HttpMethod.Post, new Uri(notifyUrl, UriKind.Absolute));
        using var response = await NotifyHttpClient.SendAsync(request, cancellationToken).ConfigureAwait(false);
        response.EnsureSuccessStatusCode();
        await WriteLineAsync(
                output,
                string.Create(
                    CultureInfo.InvariantCulture,
                    $"Notified WebApi reload endpoint '{notifyUrl}' ({(int)response.StatusCode})."),
                cancellationToken)
            .ConfigureAwait(false);
    }

    private static async Task<int> ExecuteAsync(
        RuleSyncCliOptions cliOptions,
        ParseResult parseResult,
        bool enforceOutboundUrlValidation,
        CancellationToken cancellationToken)
    {
        var stdout = parseResult.InvocationConfiguration.Output;

        var config = new YaraXConfiguration
        {
            RulesDirectory = cliOptions.OutputDirectory,
            CompilerFlags = cliOptions.RelaxedRegex
                ? YaraXCompilerFlags.RelaxedRegexSyntax
                : YaraXCompilerFlags.None,
        };
        foreach (var module in cliOptions.IgnoredModules)
        {
            config.IgnoredModules.Add(module);
        }

        config.YaraForge.Package = cliOptions.Package;
        config.YaraForge.TargetDirectory = cliOptions.OutputDirectory;
        config.YaraForge.ReleaseTag = cliOptions.ReleaseTag;
        config.YaraForge.GitHubToken = cliOptions.GitHubToken;
        config.YaraForge.KeepSourceRuleFile = cliOptions.KeepSourceRuleFile;
        config.YaraForge.EnforceOutboundUrlValidation = enforceOutboundUrlValidation;
        if (!string.IsNullOrWhiteSpace(cliOptions.ApiBaseUrl))
        {
            config.YaraForge.ApiBaseUrl = cliOptions.ApiBaseUrl;
        }

        using var syncService = new YaraForgeRuleSyncService(config);
        var result = await syncService.SyncAsync(
                new YaraForgeSyncRequest
                {
                    Package = cliOptions.Package,
                    TargetDirectory = cliOptions.OutputDirectory,
                    ReleaseTag = cliOptions.ReleaseTag,
                    Force = cliOptions.Force,
                    KeepSourceRuleFile = cliOptions.KeepSourceRuleFile,
                    ReloadProvider = false,
                },
                cancellationToken)
            .ConfigureAwait(false);

        await WriteLineAsync(stdout, result.Message, cancellationToken).ConfigureAwait(false);
        await WriteLineAsync(stdout, $"  Package:  {result.Package}", cancellationToken).ConfigureAwait(false);
        await WriteLineAsync(stdout, $"  Release:  {result.ReleaseTag}", cancellationToken).ConfigureAwait(false);
        await WriteLineAsync(
                stdout,
                string.Create(CultureInfo.InvariantCulture, $"  Rules:    {result.RuleCount}"),
                cancellationToken)
            .ConfigureAwait(false);
        await WriteLineAsync(stdout, $"  Compiled: {result.CompiledFilePath}", cancellationToken).ConfigureAwait(false);
        await WriteLineAsync(stdout, $"  SHA-256:  {result.CompiledFileSha256}", cancellationToken)
            .ConfigureAwait(false);

        if (result.Updated
            && !string.IsNullOrWhiteSpace(cliOptions.NotifyUrl))
        {
            await NotifyWebApiAsync(stdout, cliOptions.NotifyUrl, cancellationToken).ConfigureAwait(false);
        }

        return 0;
    }
}
