using System;
using System.Threading;
using AdaskoTheBeAsT.YaraX.Contracts;

namespace AdaskoTheBeAsT.YaraX.Interop;

internal sealed class YaraXRulesSnapshot
{
    private readonly Lock _infoGate = new();

    private YaraXRulesInfo? _rulesInfo;
    private int _refCount = 1;

    public YaraXRulesSnapshot(
        long version,
        YaraXRules rules,
        DateTimeOffset loadedAtUtc,
        string sourceDescription,
        YaraForgeManifest? forgeManifest)
    {
        ArgumentNullException.ThrowIfNull(rules);
        ArgumentException.ThrowIfNullOrWhiteSpace(sourceDescription);

        Version = version;
        Rules = rules;
        LoadedAtUtc = loadedAtUtc;
        SourceDescription = sourceDescription;
        ForgeManifest = forgeManifest;
        Status = new YaraXRulesStatus
        {
            Version = version,
            RuleCount = rules.Count,
            Imports = rules.GetImports(),
            LoadedAtUtc = loadedAtUtc,
            SourceDescription = sourceDescription,
            ForgeManifest = forgeManifest,
        };
    }

    public long Version { get; }

#pragma warning disable IDISP008 // YaraXRulesSnapshot owns the compiled YaraXRules lifetime until its reference count reaches zero.
    public YaraXRules Rules { get; }
#pragma warning restore IDISP008

    public DateTimeOffset LoadedAtUtc { get; }

    public string SourceDescription { get; }

    public YaraForgeManifest? ForgeManifest { get; }

    public YaraXRulesStatus Status { get; }

    public bool TryAddRef()
    {
        while (true)
        {
            var current = Volatile.Read(ref _refCount);
            if (current <= 0)
            {
                return false;
            }

            if (Interlocked.CompareExchange(ref _refCount, current + 1, current) == current)
            {
                return true;
            }
        }
    }

    public void Release()
    {
        if (Interlocked.Decrement(ref _refCount) == 0)
        {
#pragma warning disable IDISP007 // YaraXRulesSnapshot takes sole ownership of the compiled YaraXRules lifetime.
            Rules.Dispose();
#pragma warning restore IDISP007
        }
    }

    public YaraXRulesInfo GetOrBuildInfo()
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
                Version = Version,
                LoadedAtUtc = LoadedAtUtc,
            };
            return _rulesInfo;
        }
    }
}
