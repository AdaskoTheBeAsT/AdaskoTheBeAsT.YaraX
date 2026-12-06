using System;
using System.Collections.Generic;
using System.Diagnostics.CodeAnalysis;
using System.Runtime.ExceptionServices;
using System.Runtime.InteropServices;
using System.Text;
using AdaskoTheBeAsT.Interop.Unmanaged;
using AdaskoTheBeAsT.YaraX.Contracts;

namespace AdaskoTheBeAsT.YaraX.Interop.Native;

internal static class YaraXCallbackMarshal
{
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

    internal static List<string> ReadRuleTags(
        YaraXNativeApi api,
        nint rulePtr)
    {
        var state = new CallbackState<List<string>>(api, []);
        YrxTagCallback callback = static (
            tagPtr,
            userData) =>
        {
            var current = FromUserData<CallbackState<List<string>>>(userData);
            if (current.CapturedException is not null)
            {
                return;
            }

            try
            {
                if (tagPtr != nint.Zero)
                {
                    var tag = Marshal.PtrToStringUTF8(tagPtr);
                    if (tag is not null)
                    {
                        current.Target.Add(tag);
                    }
                }
            }
            catch (Exception ex)
            {
                current.CaptureException(ex);
            }
        };

        using var pin = UnmanagedLibrary.PinDelegate(callback);
        var gcHandle = GCHandle.Alloc(state);
        try
        {
            var result = api.RuleIterTags(rulePtr, pin.Ptr, GCHandle.ToIntPtr(gcHandle));
            state.ThrowIfFaulted();
            api.ThrowIfFailed(result, "yrx_rule_iter_tags");
            return state.Target;
        }
        finally
        {
            gcHandle.Free();
        }
    }

    internal static List<YaraXMetadataEntry> ReadRuleMetadata(
        YaraXNativeApi api,
        nint rulePtr)
    {
        var state = new CallbackState<List<YaraXMetadataEntry>>(api, []);
        YrxMetadataCallback callback = static (
            metadataPtr,
            userData) =>
        {
            var current = FromUserData<CallbackState<List<YaraXMetadataEntry>>>(userData);
            if (current.CapturedException is not null)
            {
                return;
            }

            try
            {
                if (metadataPtr == nint.Zero)
                {
                    return;
                }

                var native = Marshal.PtrToStructure<NativeYrxMetadata>(metadataPtr);
                current.Target.Add(ConvertMetadata(native));
            }
            catch (Exception ex)
            {
                current.CaptureException(ex);
            }
        };

        using var pin = UnmanagedLibrary.PinDelegate(callback);
        var gcHandle = GCHandle.Alloc(state);
        try
        {
            var result = api.RuleIterMetadata(rulePtr, pin.Ptr, GCHandle.ToIntPtr(gcHandle));
            state.ThrowIfFaulted();
            if (result == YaraXResultCode.NoMetadata)
            {
                return state.Target;
            }

            api.ThrowIfFailed(result, "yrx_rule_iter_metadata");
            return state.Target;
        }
        finally
        {
            gcHandle.Free();
        }
    }

    internal static List<string> ReadRulePatternIdentifiers(
        YaraXNativeApi api,
        nint rulePtr)
    {
        var state = new CallbackState<List<string>>(api, []);
        YrxPatternCallback callback = static (
            patternPtr,
            userData) =>
        {
            var current = FromUserData<CallbackState<List<string>>>(userData);
            if (current.CapturedException is not null)
            {
                return;
            }

            try
            {
                if (patternPtr != nint.Zero)
                {
                    current.Target.Add(ReadPatternIdentifier(current.Api, patternPtr));
                }
            }
            catch (Exception ex)
            {
                current.CaptureException(ex);
            }
        };

        using var pin = UnmanagedLibrary.PinDelegate(callback);
        var gcHandle = GCHandle.Alloc(state);
        try
        {
            var result = api.RuleIterPatterns(rulePtr, pin.Ptr, GCHandle.ToIntPtr(gcHandle));
            state.ThrowIfFaulted();
            api.ThrowIfFailed(result, "yrx_rule_iter_patterns");
            return state.Target;
        }
        finally
        {
            gcHandle.Free();
        }
    }

    internal static List<YaraXPatternMatchGroup> ReadRulePatternsWithMatches(
        YaraXNativeApi api,
        nint rulePtr)
    {
        var state = new CallbackState<List<YaraXPatternMatchGroup>>(api, []);
        YrxPatternCallback callback = static (
            patternPtr,
            userData) =>
        {
            var current = FromUserData<CallbackState<List<YaraXPatternMatchGroup>>>(userData);
            if (current.CapturedException is not null)
            {
                return;
            }

            try
            {
                if (patternPtr == nint.Zero)
                {
                    return;
                }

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
                current.CaptureException(ex);
            }
        };

        using var pin = UnmanagedLibrary.PinDelegate(callback);
        var gcHandle = GCHandle.Alloc(state);
        try
        {
            var result = api.RuleIterPatterns(rulePtr, pin.Ptr, GCHandle.ToIntPtr(gcHandle));
            state.ThrowIfFaulted();
            api.ThrowIfFailed(result, "yrx_rule_iter_patterns");
            return state.Target;
        }
        finally
        {
            gcHandle.Free();
        }
    }

    internal static List<YaraXPatternMatch> ReadPatternMatches(
        YaraXNativeApi api,
        nint patternPtr)
    {
        var state = new CallbackState<List<YaraXPatternMatch>>(api, []);
        YrxMatchCallback callback = static (
            matchPtr,
            userData) =>
        {
            var current = FromUserData<CallbackState<List<YaraXPatternMatch>>>(userData);
            if (current.CapturedException is not null)
            {
                return;
            }

            try
            {
                if (matchPtr == nint.Zero)
                {
                    return;
                }

                var native = Marshal.PtrToStructure<NativeYrxMatch>(matchPtr);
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
                current.CaptureException(ex);
            }
        };

        using var pin = UnmanagedLibrary.PinDelegate(callback);
        var gcHandle = GCHandle.Alloc(state);
        try
        {
            var result = api.PatternIterMatches(patternPtr, pin.Ptr, GCHandle.ToIntPtr(gcHandle));
            state.ThrowIfFaulted();
            api.ThrowIfFailed(result, "yrx_pattern_iter_matches");
            return state.Target;
        }
        finally
        {
            gcHandle.Free();
        }
    }

    internal static T FromUserData<T>(nint userData)
        where T : class
    {
        var handle = GCHandle.FromIntPtr(userData);
        return (T)(handle.Target ?? throw new InvalidOperationException("Callback state handle target was null."));
    }

    internal static ReadOnlySpan<byte> ReadRuleIdentifierUtf8(
        YaraXNativeApi api,
        nint rulePtr)
    {
        var result = api.RuleIdentifier(rulePtr, out var ptr, out var length);
        api.ThrowIfFailed(result, "yrx_rule_identifier");
        return ReadBorrowedUtf8(ptr, length);
    }

    internal static ReadOnlySpan<byte> ReadRuleNamespaceUtf8(
        YaraXNativeApi api,
        nint rulePtr)
    {
        var result = api.RuleNamespace(rulePtr, out var ptr, out var length);
        api.ThrowIfFailed(result, "yrx_rule_namespace");
        return ReadBorrowedUtf8(ptr, length);
    }

    [SuppressMessage(
        "Security",
        "S6640:Make sure that using \"unsafe\" is safe here",
        Justification = "Reads a length-bounded slice while the native matched rule is valid.")]
    private static unsafe ReadOnlySpan<byte> ReadBorrowedUtf8(
        nint ptr,
        nuint length) =>
        ptr == nint.Zero ? [] : new ReadOnlySpan<byte>((void*)ptr, checked((int)length));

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
        var identifier = native.IdentifierPtr == nint.Zero
            ? string.Empty
            : Marshal.PtrToStringUTF8(native.IdentifierPtr) ?? string.Empty;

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
                StringValue = native.Value.StringPtr == nint.Zero
                    ? string.Empty
                    : Marshal.PtrToStringUTF8(native.Value.StringPtr) ?? string.Empty,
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

    internal sealed class CallbackState<TTarget>(
        YaraXNativeApi api,
        TTarget target)
    {
        public YaraXNativeApi Api { get; } = api;

        public TTarget Target { get; } = target;

        public ExceptionDispatchInfo? CapturedException { get; private set; }

        public void CaptureException(Exception exception)
        {
            CapturedException ??= ExceptionDispatchInfo.Capture(exception);
        }

        public void ThrowIfFaulted()
        {
            CapturedException?.Throw();
        }
    }
}
