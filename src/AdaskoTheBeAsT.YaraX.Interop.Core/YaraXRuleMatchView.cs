using System;
using System.Collections.Generic;
using System.Text;
using AdaskoTheBeAsT.YaraX.Contracts;
using AdaskoTheBeAsT.YaraX.Interop.Native;

namespace AdaskoTheBeAsT.YaraX.Interop;

/// <summary>Reads details of one matched rule on demand during the matching callback.</summary>
/// <remarks>The returned strings and collections are managed copies and can outlive the callback.</remarks>
public readonly ref struct YaraXRuleMatchView
{
    private readonly YaraXNativeApi? _api;
    private readonly nint _rule;

    internal YaraXRuleMatchView(
        YaraXNativeApi api,
        nint rule)
    {
        _api = api;
        _rule = rule;
    }

    public string Identifier => Encoding.UTF8.GetString(YaraXCallbackMarshal.ReadRuleIdentifierUtf8(Api, _rule));

    public string Namespace => Encoding.UTF8.GetString(YaraXCallbackMarshal.ReadRuleNamespaceUtf8(Api, _rule));

    private YaraXNativeApi Api => _api ?? throw new InvalidOperationException("The view requires a matching rule.");

    /// <summary>Compares the rule identifier with UTF-8 bytes without allocating a string.</summary>
    /// <param name="utf8Identifier">The UTF-8 identifier to compare.</param>
    public bool IdentifierEquals(ReadOnlySpan<byte> utf8Identifier) =>
        YaraXCallbackMarshal.ReadRuleIdentifierUtf8(Api, _rule).SequenceEqual(utf8Identifier);

    /// <summary>Compares the rule namespace with UTF-8 bytes without allocating a string.</summary>
    /// <param name="utf8Namespace">The UTF-8 namespace to compare.</param>
    public bool NamespaceEquals(ReadOnlySpan<byte> utf8Namespace) =>
        YaraXCallbackMarshal.ReadRuleNamespaceUtf8(Api, _rule).SequenceEqual(utf8Namespace);

    public IReadOnlyList<string> GetTags() => YaraXCallbackMarshal.ReadRuleTags(Api, _rule);

    public IReadOnlyList<YaraXMetadataEntry> GetMetadata() => YaraXCallbackMarshal.ReadRuleMetadata(Api, _rule);

    public IReadOnlyList<YaraXPatternMatchGroup> GetPatterns() =>
        YaraXCallbackMarshal.ReadRulePatternsWithMatches(Api, _rule);
}
