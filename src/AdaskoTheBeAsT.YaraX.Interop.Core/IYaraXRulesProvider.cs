using System;
using AdaskoTheBeAsT.YaraX.Contracts;

namespace AdaskoTheBeAsT.YaraX.Interop;

public interface IYaraXRulesProvider : IDisposable
{
    event EventHandler<YaraXRulesReloadedEventArgs>? RulesReloaded;

    long CurrentVersion { get; }

    YaraXRules Rules { get; }

    YaraXRulesInfo GetRulesInfo();

    YaraXRulesStatus GetRulesStatus();

    YaraXRulesLease AcquireRules();

    YaraXRulesStatus Reload();

    YaraXRulesStatus SwapRules(
        YaraXRules rules,
        string sourceDescription,
        YaraForgeManifest? forgeManifest = null);
}
