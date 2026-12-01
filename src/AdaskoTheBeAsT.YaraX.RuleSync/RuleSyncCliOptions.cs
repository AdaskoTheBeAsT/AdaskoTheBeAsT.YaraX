using System;
using System.Collections.Generic;
using System.CommandLine;
using System.CommandLine.Help;
using System.CommandLine.Parsing;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using AdaskoTheBeAsT.YaraX.Contracts;
using AdaskoTheBeAsT.YaraX.Interop;

namespace AdaskoTheBeAsT.YaraX.RuleSync;

internal sealed record RuleSyncCliOptions
{
    public const string CommandDescription =
        "Synchronize and precompile YARA Forge rules into a mounted directory.";

    public YaraForgePackage Package { get; init; } = YaraForgePackage.Core;

    public string OutputDirectory { get; init; } = "rules";

    public string? ReleaseTag { get; init; }

    public string? GitHubToken { get; init; }

    public string? ApiBaseUrl { get; init; }

    public string? NotifyUrl { get; init; }

    public bool Force { get; init; }

    public bool KeepSourceRuleFile { get; init; }

    public bool RelaxedRegex { get; init; }

    public bool ShowHelp { get; init; }

    public IReadOnlyList<string> IgnoredModules { get; init; } = [];

    public static RootCommand CreateRootCommand(
        Func<RuleSyncCliOptions, ParseResult, CancellationToken, Task<int>>? handler = null)
    {
        var optionSet = CliOptionSet.Create();
        var rootCommand = optionSet.BuildRootCommand();

        if (handler is not null)
        {
            rootCommand.SetAction((
                parseResult,
                cancellationToken) => handler(optionSet.ExtractOptions(parseResult), parseResult, cancellationToken));
        }

        return rootCommand;
    }

    public static bool TryParse(
        string[] args,
        out RuleSyncCliOptions options,
        out string? error)
    {
        ArgumentNullException.ThrowIfNull(args);

        var optionSet = CliOptionSet.Create();
        var rootCommand = optionSet.BuildRootCommand();
        var parseResult = rootCommand.Parse(args);

        if (parseResult.Action is HelpAction)
        {
            options = new RuleSyncCliOptions
            {
                ShowHelp = true,
            };
            error = null;
            return true;
        }

        if (parseResult.Errors.Count > 0)
        {
            options = new RuleSyncCliOptions();
            error = string.Join(Environment.NewLine, parseResult.Errors.Select(static e => e.Message));
            return false;
        }

        options = optionSet.ExtractOptions(parseResult);
        error = null;
        return true;
    }

    private sealed class CliOptionSet
    {
#pragma warning disable S107 // Internal CLI option container binds all 10 System.CommandLine options.
        private CliOptionSet(
            Option<YaraForgePackage> package,
            Option<string> output,
            Option<string?> tag,
            Option<string?> token,
            Option<bool> force,
            Option<bool> keepSource,
            Option<bool> relaxedRegex,
            Option<string[]> ignoreModule,
            Option<string?> notifyUrl,
            Option<string?> apiBaseUrl)
        {
            Package = package;
            Output = output;
            Tag = tag;
            Token = token;
            Force = force;
            KeepSource = keepSource;
            RelaxedRegex = relaxedRegex;
            IgnoreModule = ignoreModule;
            NotifyUrl = notifyUrl;
            ApiBaseUrl = apiBaseUrl;
        }
#pragma warning restore S107

        public Option<YaraForgePackage> Package { get; }

        public Option<string> Output { get; }

        public Option<string?> Tag { get; }

        public Option<string?> Token { get; }

        public Option<bool> Force { get; }

        public Option<bool> KeepSource { get; }

        public Option<bool> RelaxedRegex { get; }

        public Option<string[]> IgnoreModule { get; }

        public Option<string?> NotifyUrl { get; }

        public Option<string?> ApiBaseUrl { get; }

        public static CliOptionSet Create() =>
            new(
                CreatePackageOption(),
                CreateOutputOption(),
                CreateTagOption(),
                CreateTokenOption(),
                new Option<bool>("--force")
                {
                    Description = "Force re-download and recompile even if SHA-256 matches.",
                },
                new Option<bool>("--keep-source")
                {
                    Description = "Keep extracted .yar file alongside the compiled .yrxc file.",
                },
                new Option<bool>("--relaxed-regex")
                {
                    Description = "Enable YARA-X relaxed regex syntax during compilation.",
                },
                CreateIgnoreModuleOption(),
                CreateHttpUrlOption(
                    "--notify-url",
                    "Optional WebApi reload endpoint (POST) called after an update."),
                CreateHttpUrlOption(
                    "--api-base-url",
                    "Override GitHub API base URL (default: https://api.github.com)."));

        public RootCommand BuildRootCommand() =>
        [
            with(CommandDescription),
            Package,
            Output,
            Tag,
            Token,
            Force,
            KeepSource,
            RelaxedRegex,
            IgnoreModule,
            NotifyUrl,
            ApiBaseUrl,
        ];

        public RuleSyncCliOptions ExtractOptions(ParseResult parseResult) =>
            new()
            {
                Package = parseResult.GetValue(Package),
                OutputDirectory = parseResult.GetValue(Output) ?? "rules",
                ReleaseTag = parseResult.GetValue(Tag),
                GitHubToken = parseResult.GetValue(Token),
                ApiBaseUrl = parseResult.GetValue(ApiBaseUrl),
                NotifyUrl = parseResult.GetValue(NotifyUrl),
                Force = parseResult.GetValue(Force),
                KeepSourceRuleFile = parseResult.GetValue(KeepSource),
                RelaxedRegex = parseResult.GetValue(RelaxedRegex),
                ShowHelp = false,
                IgnoredModules = parseResult.GetValue(IgnoreModule) ?? [],
            };

        private static Option<YaraForgePackage> CreatePackageOption()
        {
            var option = new Option<YaraForgePackage>("--package", "-p")
            {
                Description = "YARA Forge rule tier (default: Core or YARA_FORGE_PACKAGE).",
                HelpName = "Core|Extended|Full",
                DefaultValueFactory = static _ => TryParseDefaultPackage(),
                CustomParser = static argumentResult =>
                {
                    if (argumentResult.Tokens.Count == 0)
                    {
                        return TryParseDefaultPackage();
                    }

                    var raw = argumentResult.Tokens[0].Value;
                    if (Enum.TryParse<YaraForgePackage>(raw, ignoreCase: true, out var parsed)
                        && Enum.IsDefined(parsed))
                    {
                        return parsed;
                    }

                    argumentResult.AddError(
                        $"Invalid package '{raw}'. Allowed values: Core, Extended, Full.");
                    return YaraForgePackage.Core;
                },
            };
            option.CompletionSources.Add("Core", "Extended", "Full");
            return option;
        }

        private static Option<string> CreateOutputOption()
        {
            var option = new Option<string>("--output", "-o")
            {
                Description = "Target rules directory (default: rules or YARA_FORGE_OUTPUT).",
                HelpName = "directory",
                DefaultValueFactory = static _ => ResolveDefaultOutputDirectory(),
            };
            option.Validators.Add(static result =>
            {
                if (result.Tokens.Count > 0
                    && string.IsNullOrWhiteSpace(result.Tokens[0].Value))
                {
                    result.AddError("Option '--output' requires a non-empty directory path.");
                }
            });
            return option;
        }

        private static Option<string?> CreateTagOption()
        {
            var option = new Option<string?>("--tag")
            {
                Description = "Pin a specific YARA Forge release tag (default: latest).",
                HelpName = "release-tag",
            };
            option.Validators.Add(static result =>
            {
                if (result.Tokens.Count > 0)
                {
                    var raw = result.Tokens[0].Value;
                    if (!YaraForgeRuleSyncService.IsValidReleaseTag(raw))
                    {
                        result.AddError(
                            $"Invalid release tag '{raw}'. Use 1-64 characters from [A-Za-z0-9._-].");
                    }
                }
            });
            return option;
        }

        private static Option<string?> CreateTokenOption()
        {
            var option = new Option<string?>("--token")
            {
                Description = "GitHub token for higher API rate limits (default: GITHUB_TOKEN).",
                HelpName = "github-token",
                DefaultValueFactory = static _ => Environment.GetEnvironmentVariable("GITHUB_TOKEN"),
            };
            option.Validators.Add(static result =>
            {
                if (result.Tokens.Count > 0
                    && string.IsNullOrWhiteSpace(result.Tokens[0].Value))
                {
                    result.AddError("Option '--token' requires a non-empty value.");
                }
            });
            return option;
        }

        private static Option<string[]> CreateIgnoreModuleOption()
        {
            var option = new Option<string[]>("--ignore-module")
            {
                Description = "Ignore an unsupported YARA module (repeatable).",
                HelpName = "module",
                AllowMultipleArgumentsPerToken = false,
                DefaultValueFactory = static _ => [],
            };
            option.Validators.Add(static result =>
            {
                if (result.Tokens.Any(static token => string.IsNullOrWhiteSpace(token.Value)))
                {
                    result.AddError("Option '--ignore-module' requires a non-empty module name.");
                }
            });
            return option;
        }

        private static Option<string?> CreateHttpUrlOption(
            string name,
            string description)
        {
            var option = new Option<string?>(name)
            {
                Description = description,
                HelpName = "url",
            };
            option.Validators.Add(result =>
            {
                if (result.Tokens.Count == 0)
                {
                    return;
                }

                var raw = result.Tokens[0].Value;
                if (!Uri.TryCreate(raw, UriKind.Absolute, out var uri)
                    || (!string.Equals(uri.Scheme, Uri.UriSchemeHttp, StringComparison.OrdinalIgnoreCase)
                        && !string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase)))
                {
                    result.AddError($"Option '{name}' must be a valid absolute HTTP or HTTPS URL.");
                }
            });
            return option;
        }

        private static string ResolveDefaultOutputDirectory()
        {
            var env = Environment.GetEnvironmentVariable("YARA_FORGE_OUTPUT");
            return string.IsNullOrWhiteSpace(env)
                ? "rules"
                : env;
        }

        private static YaraForgePackage TryParseDefaultPackage()
        {
            var env = Environment.GetEnvironmentVariable("YARA_FORGE_PACKAGE");
            if (!string.IsNullOrWhiteSpace(env)
                && Enum.TryParse<YaraForgePackage>(env, ignoreCase: true, out var parsed)
                && Enum.IsDefined(parsed))
            {
                return parsed;
            }

            return YaraForgePackage.Core;
        }
    }
}
