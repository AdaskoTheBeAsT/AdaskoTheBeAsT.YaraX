using System.Collections.Generic;
using AdaskoTheBeAsT.Interop.Unmanaged;
using AdaskoTheBeAsT.YaraX.Contracts;

namespace AdaskoTheBeAsT.YaraX.Interop.Native;

internal sealed class YaraXBlockFinishContext(
    YaraXNativeApi api,
    NativeCallbackExceptionBoundary boundary)
{
    private YaraXScanOptions? _options;
    private List<YaraXRuleMatch>? _matches;

    public YaraXNativeApi Api { get; } = api;

    public YaraXScanOptions Options => _options!;

    public List<YaraXRuleMatch> Matches => _matches!;

    public NativeCallbackExceptionBoundary Boundary { get; } = boundary;

    public void Begin(
        YaraXScanOptions options,
        List<YaraXRuleMatch> matches)
    {
        _options = options;
        _matches = matches;
    }

    public void Clear()
    {
        _options = null;
        _matches = null;
    }
}
