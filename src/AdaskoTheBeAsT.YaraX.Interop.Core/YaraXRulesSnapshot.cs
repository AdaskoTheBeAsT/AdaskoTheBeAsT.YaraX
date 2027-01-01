using System;
using System.Collections.Generic;
using System.Threading;
using AdaskoTheBeAsT.YaraX.Contracts;

namespace AdaskoTheBeAsT.YaraX.Interop;

internal sealed class YaraXRulesSnapshot : IDisposable
{
    private readonly Lock _statusGate = new();
    private readonly Lock _infoGate = new();

    private YaraXRulesStatus? _status;
    private YaraXRulesInfo? _rulesInfo;

    public YaraXRulesSnapshot(
        YaraXRules rules,
        string sourceDescription,
        YaraForgeManifest? forgeManifest)
    {
        ArgumentNullException.ThrowIfNull(rules);
        ArgumentException.ThrowIfNullOrWhiteSpace(sourceDescription);

        Rules = rules;
        RuleCount = rules.Count;
        Imports = rules.GetImports();
        SourceDescription = sourceDescription;
        ForgeManifest = forgeManifest;
    }

#pragma warning disable IDISP008 // YaraXRulesSnapshot owns the compiled YaraXRules lifetime until VersionedResourceProvider releases the last lease.
    public YaraXRules Rules { get; }
#pragma warning restore IDISP008

    public int RuleCount { get; }

    public IReadOnlyList<string> Imports { get; }

    public string SourceDescription { get; }

    public YaraForgeManifest? ForgeManifest { get; }

    public YaraXRulesStatus GetOrCreateStatus(
        long version,
        DateTimeOffset loadedAtUtc)
    {
        var cached = Volatile.Read(ref _status);
        if (cached is not null)
        {
            return cached;
        }

        lock (_statusGate)
        {
            if (_status is not null)
            {
                return _status;
            }

            _status = new YaraXRulesStatus
            {
                Version = version,
                RuleCount = RuleCount,
                Imports = Imports,
                LoadedAtUtc = loadedAtUtc,
                SourceDescription = SourceDescription,
                ForgeManifest = ForgeManifest,
            };
            return _status;
        }
    }

    public YaraXRulesInfo GetOrBuildInfo(
        long version,
        DateTimeOffset loadedAtUtc)
    {
        var cached = Volatile.Read(ref _rulesInfo);
        if (cached is not null)
        {
            return cached;
        }

        lock (_infoGate)
        {
            if (_rulesInfo is not null)
            {
                return _rulesInfo;
            }

            var rawInfo = Rules.GetInfo();
            _rulesInfo = rawInfo with
            {
                Version = version,
                LoadedAtUtc = loadedAtUtc,
            };
            return _rulesInfo;
        }
    }

    public void Dispose()
    {
#pragma warning disable IDISP007 // YaraXRulesSnapshot takes sole ownership of the compiled YaraXRules lifetime.
        Rules.Dispose();
#pragma warning restore IDISP007
    }
}
