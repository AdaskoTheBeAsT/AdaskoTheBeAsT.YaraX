using System;
using System.Collections.Generic;
using System.Diagnostics.CodeAnalysis;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Text;
using AdaskoTheBeAsT.Interop.Unmanaged;
using AdaskoTheBeAsT.YaraX.Contracts;

namespace AdaskoTheBeAsT.YaraX.Interop.Native;

[SuppressMessage(
    "Security",
    "S6640:Make sure that using \"unsafe\" is safe here",
    Justification = "Reads length-bounded native YARA-X structs and registers static Cdecl callback pointers.")]
internal static class YaraXCallbackMarshal
{
    private static readonly NativeCallbackStateSlot<YaraXCallbackContext<List<string>>> TagSlot = new();

    private static readonly NativeCallbackStateSlot<YaraXCallbackContext<List<YaraXMetadataEntry>>>
        MetadataSlot = new();

    private static readonly NativeCallbackStateSlot<YaraXCallbackContext<List<string>>> PatternIdentifierSlot = new();

    private static readonly NativeCallbackStateSlot<YaraXCallbackContext<List<YaraXPatternMatchGroup>>>
        PatternMatchesGroupSlot = new();

    private static readonly NativeCallbackStateSlot<YaraXCallbackContext<List<YaraXPatternMatch>>> MatchSlot = new();
    private static readonly NativeCallbackStateSlot<YaraXCallbackContext<List<YaraXRuleInfo>>> RuleInfoSlot = new();
    private static readonly NativeCallbackStateSlot<YaraXCallbackContext<List<string>>> ImportSlot = new();

    private static readonly NativeCallbackStateSlot<YaraXCallbackContext<List<YaraXRuleProfilingInfo>>>
        SlowestRulesSlot = new();

    internal static YaraXRuleMatch ExtractRuleMatch(
        YaraXNativeApi api,
        nint rulePtr,
        YaraXScanOptions options)
    {
        var identifier = Encoding.UTF8.GetString(ReadRuleIdentifierUtf8(api, rulePtr));
        var @namespace = Encoding.UTF8.GetString(ReadRuleNamespaceUtf8(api, rulePtr));
        var tags = options.IncludeTags ? ReadRuleTags(api, rulePtr) : [];
        var metadata = options.IncludeMetadata ? ReadRuleMetadata(api, rulePtr) : [];
        var patterns = options.IncludePatterns ? ReadRulePatternsWithMatches(api, rulePtr) : [];

        return new YaraXRuleMatch
        {
            Identifier = identifier,
            Namespace = @namespace,
            Tags = tags,
            Metadata = metadata,
            Patterns = patterns,
        };
    }

    internal static YaraXRuleInfo ExtractRuleInfo(
        YaraXNativeApi api,
        nint rulePtr)
    {
        var identifier = Encoding.UTF8.GetString(ReadRuleIdentifierUtf8(api, rulePtr));
        var @namespace = Encoding.UTF8.GetString(ReadRuleNamespaceUtf8(api, rulePtr));
        var tags = ReadRuleTags(api, rulePtr);
        var metadata = ReadRuleMetadata(api, rulePtr);
        var patterns = ReadRulePatternIdentifiers(api, rulePtr);

        return new YaraXRuleInfo
        {
            Identifier = identifier,
            Namespace = @namespace,
            Tags = tags,
            Metadata = metadata,
            PatternIdentifiers = patterns,
        };
    }

    internal static unsafe List<string> ReadRuleTags(
        YaraXNativeApi api,
        nint rulePtr)
    {
        var target = new List<string>();
        var context = YaraXCallbackContext<List<string>>.Rent(api, target);
        try
        {
            using var scope = TagSlot.Push(context);
            delegate* unmanaged[Cdecl]<nint, nint, void> callback = &OnTag;
            var result = api.RuleIterTags(rulePtr, (nint)callback, nint.Zero);
            context.Boundary.ThrowIfFaulted();
            api.ThrowIfFailed(result, "yrx_rule_iter_tags");
            return target;
        }
        finally
        {
            YaraXCallbackContext<List<string>>.Return(context);
        }
    }

    internal static unsafe List<YaraXMetadataEntry> ReadRuleMetadata(
        YaraXNativeApi api,
        nint rulePtr)
    {
        var target = new List<YaraXMetadataEntry>();
        var context = YaraXCallbackContext<List<YaraXMetadataEntry>>.Rent(api, target);
        try
        {
            using var scope = MetadataSlot.Push(context);
            delegate* unmanaged[Cdecl]<nint, nint, void> callback = &OnMetadata;
            var result = api.RuleIterMetadata(rulePtr, (nint)callback, nint.Zero);
            context.Boundary.ThrowIfFaulted();
            if (result == YaraXResultCode.NoMetadata)
            {
                return target;
            }

            api.ThrowIfFailed(result, "yrx_rule_iter_metadata");
            return target;
        }
        finally
        {
            YaraXCallbackContext<List<YaraXMetadataEntry>>.Return(context);
        }
    }

    internal static unsafe List<string> ReadRulePatternIdentifiers(
        YaraXNativeApi api,
        nint rulePtr)
    {
        var target = new List<string>();
        var context = YaraXCallbackContext<List<string>>.Rent(api, target);
        try
        {
            using var scope = PatternIdentifierSlot.Push(context);
            delegate* unmanaged[Cdecl]<nint, nint, void> callback = &OnPatternIdentifier;
            var result = api.RuleIterPatterns(rulePtr, (nint)callback, nint.Zero);
            context.Boundary.ThrowIfFaulted();
            api.ThrowIfFailed(result, "yrx_rule_iter_patterns");
            return target;
        }
        finally
        {
            YaraXCallbackContext<List<string>>.Return(context);
        }
    }

    internal static unsafe List<YaraXPatternMatchGroup> ReadRulePatternsWithMatches(
        YaraXNativeApi api,
        nint rulePtr)
    {
        var target = new List<YaraXPatternMatchGroup>();
        var context = YaraXCallbackContext<List<YaraXPatternMatchGroup>>.Rent(api, target);
        try
        {
            using var scope = PatternMatchesGroupSlot.Push(context);
            delegate* unmanaged[Cdecl]<nint, nint, void> callback = &OnPatternWithMatches;
            var result = api.RuleIterPatterns(rulePtr, (nint)callback, nint.Zero);
            context.Boundary.ThrowIfFaulted();
            api.ThrowIfFailed(result, "yrx_rule_iter_patterns");
            return target;
        }
        finally
        {
            YaraXCallbackContext<List<YaraXPatternMatchGroup>>.Return(context);
        }
    }

    internal static unsafe List<YaraXPatternMatch> ReadPatternMatches(
        YaraXNativeApi api,
        nint patternPtr)
    {
        var target = new List<YaraXPatternMatch>();
        var context = YaraXCallbackContext<List<YaraXPatternMatch>>.Rent(api, target);
        try
        {
            using var scope = MatchSlot.Push(context);
            delegate* unmanaged[Cdecl]<nint, nint, void> callback = &OnMatch;
            var result = api.PatternIterMatches(patternPtr, (nint)callback, nint.Zero);
            context.Boundary.ThrowIfFaulted();
            api.ThrowIfFailed(result, "yrx_pattern_iter_matches");
            return target;
        }
        finally
        {
            YaraXCallbackContext<List<YaraXPatternMatch>>.Return(context);
        }
    }

    internal static unsafe List<YaraXRuleInfo> ReadRules(
        YaraXNativeApi api,
        nint rulesHandle)
    {
        var target = new List<YaraXRuleInfo>();
        var context = YaraXCallbackContext<List<YaraXRuleInfo>>.Rent(api, target);
        try
        {
            using var scope = RuleInfoSlot.Push(context);
            delegate* unmanaged[Cdecl]<nint, nint, void> callback = &OnRuleInfo;
            var result = api.RulesIter(rulesHandle, (nint)callback, nint.Zero);
            context.Boundary.ThrowIfFaulted();
            api.ThrowIfFailed(result, "yrx_rules_iter");
            return target;
        }
        finally
        {
            YaraXCallbackContext<List<YaraXRuleInfo>>.Return(context);
        }
    }

    internal static unsafe List<string> ReadImports(
        YaraXNativeApi api,
        nint rulesHandle)
    {
        var target = new List<string>();
        var context = YaraXCallbackContext<List<string>>.Rent(api, target);
        try
        {
            using var scope = ImportSlot.Push(context);
            delegate* unmanaged[Cdecl]<nint, nint, void> callback = &OnImport;
            var result = api.RulesIterImports(rulesHandle, (nint)callback, nint.Zero);
            context.Boundary.ThrowIfFaulted();
            api.ThrowIfFailed(result, "yrx_rules_iter_imports");
            return target;
        }
        finally
        {
            YaraXCallbackContext<List<string>>.Return(context);
        }
    }

    internal static unsafe YaraXResultCode TryReadSlowestRules(
        YaraXNativeApi api,
        nint scannerHandle,
        int count,
        out IReadOnlyList<YaraXRuleProfilingInfo> rules)
    {
        var target = new List<YaraXRuleProfilingInfo>();
        var context = YaraXCallbackContext<List<YaraXRuleProfilingInfo>>.Rent(api, target);
        try
        {
            using var scope = SlowestRulesSlot.Push(context);
            delegate* unmanaged[Cdecl]<nint, nint, double, double, nint, void> callback = &OnSlowestRule;
            var result = api.ScannerIterSlowestRules(scannerHandle, (nuint)count, (nint)callback, nint.Zero);
            context.Boundary.ThrowIfFaulted();
            rules = target;
            return result;
        }
        finally
        {
            YaraXCallbackContext<List<YaraXRuleProfilingInfo>>.Return(context);
        }
    }

    internal static ReadOnlySpan<byte> ReadRuleIdentifierUtf8(
        YaraXNativeApi api,
        nint rulePtr)
    {
        var result = api.RuleIdentifier(rulePtr, out var ptr, out var length);
        api.ThrowIfFailed(result, "yrx_rule_identifier");
        return ptr == nint.Zero || length == 0
            ? []
            : NativeUtf8View.FromPointer(ptr, length).Bytes;
    }

    internal static ReadOnlySpan<byte> ReadRuleNamespaceUtf8(
        YaraXNativeApi api,
        nint rulePtr)
    {
        var result = api.RuleNamespace(rulePtr, out var ptr, out var length);
        api.ThrowIfFailed(result, "yrx_rule_namespace");
        return ptr == nint.Zero || length == 0
            ? []
            : NativeUtf8View.FromPointer(ptr, length).Bytes;
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static void OnTag(
        nint tagPtr,
        nint userData)
    {
        if (tagPtr == nint.Zero
            || !TagSlot.TryGetCurrent(out var current)
            || current is null)
        {
            return;
        }

        if (current.Boundary.HasException)
        {
            return;
        }

        try
        {
            var tag = NativeUtf8View.FromTrustedNullTerminated(tagPtr).ToStringOrNull(throwOnInvalidBytes: false);
            if (tag is not null)
            {
                current.Target.Add(tag);
            }
        }
        catch (Exception ex)
        {
            current.Boundary.Capture(ex);
        }
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static unsafe void OnMetadata(
        nint metadataPtr,
        nint userData)
    {
        if (metadataPtr == nint.Zero
            || !MetadataSlot.TryGetCurrent(out var current)
            || current is null)
        {
            return;
        }

        if (current.Boundary.HasException)
        {
            return;
        }

        try
        {
            var native = Unsafe.ReadUnaligned<NativeYrxMetadata>((void*)metadataPtr);
            current.Target.Add(ConvertMetadata(native));
        }
        catch (Exception ex)
        {
            current.Boundary.Capture(ex);
        }
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static void OnPatternIdentifier(
        nint patternPtr,
        nint userData)
    {
        if (patternPtr == nint.Zero
            || !PatternIdentifierSlot.TryGetCurrent(out var current)
            || current is null)
        {
            return;
        }

        if (current.Boundary.HasException)
        {
            return;
        }

        try
        {
            current.Target.Add(ReadPatternIdentifier(current.Api, patternPtr));
        }
        catch (Exception ex)
        {
            current.Boundary.Capture(ex);
        }
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static void OnPatternWithMatches(
        nint patternPtr,
        nint userData)
    {
        if (patternPtr == nint.Zero
            || !PatternMatchesGroupSlot.TryGetCurrent(out var current)
            || current is null)
        {
            return;
        }

        if (current.Boundary.HasException)
        {
            return;
        }

        try
        {
            var ident = ReadPatternIdentifier(current.Api, patternPtr);
            var matches = ReadPatternMatches(current.Api, patternPtr);
            current.Target.Add(
                new YaraXPatternMatchGroup
                {
                    Identifier = ident,
                    Matches = matches,
                });
        }
        catch (Exception ex)
        {
            current.Boundary.Capture(ex);
        }
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static unsafe void OnMatch(
        nint matchPtr,
        nint userData)
    {
        if (matchPtr == nint.Zero
            || !MatchSlot.TryGetCurrent(out var current)
            || current is null)
        {
            return;
        }

        if (current.Boundary.HasException)
        {
            return;
        }

        try
        {
            var native = Unsafe.ReadUnaligned<NativeYrxMatch>((void*)matchPtr);
            current.Target.Add(
                new YaraXPatternMatch
                {
                    Offset = checked((long)native.Offset),
                    Length = checked((long)native.Length),
                    XorKey = native.XorKey,
                });
        }
        catch (Exception ex)
        {
            current.Boundary.Capture(ex);
        }
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static void OnRuleInfo(
        nint rulePtr,
        nint userData)
    {
        if (rulePtr == nint.Zero
            || !RuleInfoSlot.TryGetCurrent(out var current)
            || current is null)
        {
            return;
        }

        if (current.Boundary.HasException)
        {
            return;
        }

        try
        {
            current.Target.Add(ExtractRuleInfo(current.Api, rulePtr));
        }
        catch (Exception ex)
        {
            current.Boundary.Capture(ex);
        }
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static void OnImport(
        nint moduleNamePtr,
        nint userData)
    {
        if (moduleNamePtr == nint.Zero
            || !ImportSlot.TryGetCurrent(out var current)
            || current is null)
        {
            return;
        }

        if (current.Boundary.HasException)
        {
            return;
        }

        try
        {
            var name = NativeUtf8View.FromTrustedNullTerminated(moduleNamePtr)
                .ToStringOrNull(throwOnInvalidBytes: false);
            if (name is not null)
            {
                current.Target.Add(name);
            }
        }
        catch (Exception ex)
        {
            current.Boundary.Capture(ex);
        }
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static void OnSlowestRule(
        nint nsPtr,
        nint rulePtr,
        double patternTime,
        double conditionTime,
        nint userData)
    {
        if (!SlowestRulesSlot.TryGetCurrent(out var current)
            || current is null)
        {
            return;
        }

        if (current.Boundary.HasException)
        {
            return;
        }

        try
        {
            current.Target.Add(
                new YaraXRuleProfilingInfo
                {
                    Namespace = NativeUtf8View.FromTrustedNullTerminated(nsPtr)
                        .ToManagedString(throwOnInvalidBytes: false),
                    RuleName = NativeUtf8View.FromTrustedNullTerminated(rulePtr)
                        .ToManagedString(throwOnInvalidBytes: false),
                    PatternMatchingSeconds = patternTime,
                    ConditionExecutionSeconds = conditionTime,
                });
        }
        catch (Exception ex)
        {
            current.Boundary.Capture(ex);
        }
    }

    private static string ReadPatternIdentifier(
        YaraXNativeApi api,
        nint patternPtr)
    {
        var result = api.PatternIdentifier(patternPtr, out var ptr, out var length);
        api.ThrowIfFailed(result, "yrx_pattern_identifier");
        return YaraXNativeApi.ReadUtf8Slice(ptr, length);
    }

    private static YaraXMetadataEntry ConvertMetadata(NativeYrxMetadata native)
    {
        var identifier = NativeUtf8View.FromTrustedNullTerminated(native.IdentifierPtr)
            .ToManagedString(throwOnInvalidBytes: false);

        return native.ValueType switch
        {
            YaraXMetadataType.Integer => new YaraXMetadataEntry
            {
                Identifier = identifier,
                ValueType = YaraXMetadataType.Integer,
                IntegerValue = native.Value.Int64Value,
            },
            YaraXMetadataType.Float => new YaraXMetadataEntry
            {
                Identifier = identifier,
                ValueType = YaraXMetadataType.Float,
                FloatValue = native.Value.Float64Value,
            },
            YaraXMetadataType.Boolean => new YaraXMetadataEntry
            {
                Identifier = identifier,
                ValueType = YaraXMetadataType.Boolean,
                BooleanValue = native.Value.BooleanValue != 0,
            },
            YaraXMetadataType.String => new YaraXMetadataEntry
            {
                Identifier = identifier,
                ValueType = YaraXMetadataType.String,
                StringValue = NativeUtf8View.FromTrustedNullTerminated(native.Value.StringPtr)
                    .ToManagedString(throwOnInvalidBytes: false),
            },
            YaraXMetadataType.Bytes => new YaraXMetadataEntry
            {
                Identifier = identifier,
                ValueType = YaraXMetadataType.Bytes,
                BytesValue = YaraXNativeApi.ReadBytes(
                    native.Value.BytesValue.Data,
                    native.Value.BytesValue.Length),
            },
            _ => new YaraXMetadataEntry
            {
                Identifier = identifier,
                ValueType = native.ValueType,
            },
        };
    }
}
