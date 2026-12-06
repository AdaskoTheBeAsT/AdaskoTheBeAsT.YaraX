using System;
using System.Collections.Generic;
using System.Diagnostics.CodeAnalysis;
using System.IO;
using System.Runtime.InteropServices;
using AdaskoTheBeAsT.Interop.Unmanaged;
using AdaskoTheBeAsT.YaraX.Contracts;
using AdaskoTheBeAsT.YaraX.Interop.Native;

namespace AdaskoTheBeAsT.YaraX.Interop;

/// <summary>
/// Represents a compiled, immutable set of YARA-X rules.
/// </summary>
/// <remarks>
/// A <see cref="YaraXRules"/> instance is thread-safe and may be shared across multiple concurrent
/// <see cref="YaraXScanner"/> or <see cref="YaraXBlockScanner"/> instances. Native handle reference
/// counting ensures the underlying <c>YRX_RULES</c> remains valid until all scanners created from it
/// have been disposed.
/// </remarks>
public sealed class YaraXRules : IDisposable
{
    private readonly YaraXNativeApi _api;

#pragma warning disable IDISP008 // YaraXRules takes sole ownership of the native YaraXRulesHandle passed by internal factories.
    private readonly YaraXRulesHandle _handle;
#pragma warning restore IDISP008

    private bool _disposed;

    internal YaraXRules(
        YaraXNativeApi api,
        YaraXRulesHandle handle)
    {
        _api = api;
        _handle = handle;
    }

    public int Count
    {
        get
        {
            ThrowIfDisposed();
            using var guard = NativeExecutionGuard.EnterScope();
            var count = _api.RulesCount(_handle.RawHandle);
            return count < 0 ? 0 : count;
        }
    }

    public static YaraXRules Compile(
        string source,
        string? libraryPath = null)
    {
        ArgumentNullException.ThrowIfNull(source);
        YaraXNativeApi.ValidateNoEmbeddedNull(source, nameof(source));

        var api = YaraXNativeLibrary.GetApi(libraryPath);
        using var guard = NativeExecutionGuard.EnterScope();
        var result = api.Compile(source, out var rulesPtr);
        api.ThrowIfFailed(result, "yrx_compile");
        if (rulesPtr == nint.Zero)
        {
            throw new YaraXException(YaraXResultCode.SyntaxError, "yrx_compile returned a null rules handle.");
        }

        return new YaraXRules(api, new YaraXRulesHandle(api, rulesPtr));
    }

    [SuppressMessage(
        "Security",
        "S6640:Make sure that using \"unsafe\" is safe here",
        Justification =
            "Pins managed ReadOnlySpan<byte> briefly to pass its pointer and length to yrx_rules_deserialize.")]
    public static unsafe YaraXRules Deserialize(
        ReadOnlySpan<byte> data,
        string? libraryPath = null)
    {
        if (data.IsEmpty)
        {
            throw new ArgumentException("Serialized rules data cannot be empty.", nameof(data));
        }

        var api = YaraXNativeLibrary.GetApi(libraryPath);
        using var guard = NativeExecutionGuard.EnterScope();
        fixed (byte* dataPtr = data)
        {
            var result = api.RulesDeserialize((nint)dataPtr, (nuint)data.Length, out var rulesPtr);
            api.ThrowIfFailed(result, "yrx_rules_deserialize");
            if (rulesPtr == nint.Zero)
            {
                throw new YaraXException(
                    YaraXResultCode.SerializationError,
                    "yrx_rules_deserialize returned a null rules handle.");
            }

            return new YaraXRules(api, new YaraXRulesHandle(api, rulesPtr));
        }
    }

    [SuppressMessage(
        "Security",
        "SCS0018:Potential Path Traversal vulnerability",
        Justification = "Caller supplies serialized YARA rules file path explicitly.")]
    [SuppressMessage(
        "Security",
        "SEC0116:Unvalidated file paths are passed to a file write API",
        Justification = "Caller supplies serialized YARA rules file path explicitly.")]
    public static YaraXRules DeserializeFromFile(
        string filePath,
        string? libraryPath = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(filePath);
        var fullPath = Path.GetFullPath(filePath);
        var bytes = File.ReadAllBytes(fullPath);
        return Deserialize(bytes, libraryPath);
    }

    public IReadOnlyList<YaraXRuleInfo> GetRules()
    {
        ThrowIfDisposed();
        using var guard = NativeExecutionGuard.EnterScope();

        var state = new YaraXCallbackMarshal.CallbackState<List<YaraXRuleInfo>>(_api, []);
        YrxRuleCallback callback = static (
            rulePtr,
            userData) =>
        {
            var current =
                YaraXCallbackMarshal.FromUserData<YaraXCallbackMarshal.CallbackState<List<YaraXRuleInfo>>>(userData);
            if (current.CapturedException is not null)
            {
                return;
            }

            try
            {
                if (rulePtr != nint.Zero)
                {
                    current.Target.Add(YaraXCallbackMarshal.ExtractRuleInfo(current.Api, rulePtr));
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
            var result = _api.RulesIter(_handle.RawHandle, pin.Ptr, GCHandle.ToIntPtr(gcHandle));
            state.ThrowIfFaulted();
            _api.ThrowIfFailed(result, "yrx_rules_iter");
            return state.Target;
        }
        finally
        {
            gcHandle.Free();
        }
    }

    public IReadOnlyList<string> GetImports()
    {
        ThrowIfDisposed();
        using var guard = NativeExecutionGuard.EnterScope();

        var state = new YaraXCallbackMarshal.CallbackState<List<string>>(_api, []);
        YrxImportCallback callback = static (
            moduleNamePtr,
            userData) =>
        {
            var current = YaraXCallbackMarshal.FromUserData<YaraXCallbackMarshal.CallbackState<List<string>>>(userData);
            if (current.CapturedException is not null)
            {
                return;
            }

            try
            {
                if (moduleNamePtr != nint.Zero)
                {
                    var name = Marshal.PtrToStringUTF8(moduleNamePtr);
                    if (name is not null)
                    {
                        current.Target.Add(name);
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
            var result = _api.RulesIterImports(_handle.RawHandle, pin.Ptr, GCHandle.ToIntPtr(gcHandle));
            state.ThrowIfFaulted();
            _api.ThrowIfFailed(result, "yrx_rules_iter_imports");
            return state.Target;
        }
        finally
        {
            gcHandle.Free();
        }
    }

    public YaraXRulesInfo GetInfo()
    {
        var rules = GetRules();
        var imports = GetImports();
        return new YaraXRulesInfo
        {
            RuleCount = rules.Count,
            Imports = imports,
            Rules = rules,
        };
    }

    public byte[] Serialize()
    {
        ThrowIfDisposed();
        using var guard = NativeExecutionGuard.EnterScope();
        var result = _api.RulesSerialize(_handle.RawHandle, out var bufferPtr);
        _api.ThrowIfFailed(result, "yrx_rules_serialize");
        return _api.CopyBufferAndDestroy(bufferPtr);
    }

    [SuppressMessage(
        "Security",
        "SCS0018:Potential Path Traversal vulnerability",
        Justification = "Caller supplies output serialized YARA rules file path explicitly.")]
    [SuppressMessage(
        "Security",
        "SEC0116:Unvalidated file paths are passed to a file write API",
        Justification = "Caller supplies output serialized YARA rules file path explicitly.")]
    public void SerializeToFile(string filePath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(filePath);
        var fullPath = Path.GetFullPath(filePath);
        File.WriteAllBytes(fullPath, Serialize());
    }

    public YaraXScanner CreateScanner() => CreateScanner(useNativeExecutionGuard: true);

    /// <summary>Creates a reusable scanner with configurable native scan protection.</summary>
    /// <param name="useNativeExecutionGuard">
    /// Preserve Windows floating-point control settings and suppress OS error dialogs during scans.
    /// Set to <see langword="false"/> to skip the per-scan guard for a trusted native library.
    /// </param>
    public YaraXScanner CreateScanner(bool useNativeExecutionGuard)
    {
        ThrowIfDisposed();
        return new YaraXScanner(_api, _handle, useNativeExecutionGuard);
    }

    public YaraXBlockScanner CreateBlockScanner()
    {
        ThrowIfDisposed();
        return new YaraXBlockScanner(_api, _handle);
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        _handle.Dispose();
    }

    private void ThrowIfDisposed()
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
    }
}
