using System;
using System.Threading;
using AdaskoTheBeAsT.YaraX.Contracts;

namespace AdaskoTheBeAsT.YaraX.Interop;

/// <summary>
/// Reference-counted lease keeping a <see cref="YaraXRules"/> snapshot alive while callers
/// inspect it or create scanners from it across concurrent hot reloads.
/// </summary>
public sealed class YaraXRulesLease : IDisposable
{
    private YaraXRulesSnapshot? _snapshot;

    internal YaraXRulesLease(YaraXRulesSnapshot snapshot)
    {
        _snapshot = snapshot;
    }

    public long Version => GetSnapshot().Version;

    public YaraXRules Rules => GetSnapshot().Rules;

    public YaraXRulesStatus Status => GetSnapshot().Status;

    public YaraXRulesInfo GetRulesInfo() => GetSnapshot().GetOrBuildInfo();

    public void Dispose()
    {
        var snapshot = Interlocked.Exchange(ref _snapshot, value: null);
        snapshot?.Release();
    }

    private YaraXRulesSnapshot GetSnapshot()
    {
        var snapshot = Volatile.Read(ref _snapshot);
        ObjectDisposedException.ThrowIf(snapshot is null, this);
        return snapshot;
    }
}
