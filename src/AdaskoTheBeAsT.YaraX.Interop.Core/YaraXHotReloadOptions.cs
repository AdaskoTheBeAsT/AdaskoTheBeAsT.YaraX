using System;

namespace AdaskoTheBeAsT.YaraX.Interop;

public sealed class YaraXHotReloadOptions
{
    public bool Enabled { get; set; } = true;

    public TimeSpan PollInterval { get; set; } = TimeSpan.FromSeconds(30);

    public TimeSpan DebounceDelay { get; set; } = TimeSpan.FromSeconds(2);
}
