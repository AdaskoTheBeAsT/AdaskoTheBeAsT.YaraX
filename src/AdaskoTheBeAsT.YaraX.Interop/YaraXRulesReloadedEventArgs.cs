using System;
using AdaskoTheBeAsT.YaraX.Contracts;

namespace AdaskoTheBeAsT.YaraX.Interop;

public sealed class YaraXRulesReloadedEventArgs(YaraXRulesStatus status) : EventArgs
{
    public YaraXRulesStatus Status { get; } = status ?? throw new ArgumentNullException(nameof(status));
}
