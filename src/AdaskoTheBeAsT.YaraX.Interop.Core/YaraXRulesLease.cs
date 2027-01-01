using System;
using AdaskoTheBeAsT.Interop.Execution;
using AdaskoTheBeAsT.YaraX.Contracts;

namespace AdaskoTheBeAsT.YaraX.Interop;

/// <summary>
/// Reference-counted lease keeping a <see cref="YaraXRules"/> snapshot alive while callers
/// inspect it or create scanners from it across concurrent hot reloads.
/// </summary>
public sealed class YaraXRulesLease : IDisposable
{
    private readonly VersionedResourceLease<YaraXRulesSnapshot> _lease;

    internal YaraXRulesLease(VersionedResourceLease<YaraXRulesSnapshot> lease)
    {
        _lease = lease;
    }

    public long Version => _lease.Version;

    public YaraXRules Rules => _lease.Resource.Rules;

    public YaraXRulesStatus Status => _lease.Resource.GetOrCreateStatus(_lease.Version, _lease.LoadedAtUtc);

    public YaraXRulesInfo GetRulesInfo() => _lease.Resource.GetOrBuildInfo(_lease.Version, _lease.LoadedAtUtc);

    public void Dispose()
    {
#pragma warning disable IDISP007 // YaraXRulesLease assumes sole ownership of the wrapped VersionedResourceLease.
        _lease.Dispose();
#pragma warning restore IDISP007
    }
}
