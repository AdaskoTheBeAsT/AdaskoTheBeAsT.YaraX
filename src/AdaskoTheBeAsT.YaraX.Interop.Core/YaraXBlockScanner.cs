using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Diagnostics.CodeAnalysis;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using AdaskoTheBeAsT.Interop.Unmanaged;
using AdaskoTheBeAsT.YaraX.Contracts;
using AdaskoTheBeAsT.YaraX.Interop.Native;

namespace AdaskoTheBeAsT.YaraX.Interop;

/// <summary>
/// Wraps a native <c>YRX_SCANNER</c> dedicated to incremental multi-block scanning
/// (<c>yrx_scanner_scan_block</c> + <c>yrx_scanner_finish</c>).
/// </summary>
/// <remarks>
/// In YARA-X, once a scanner enters block scanning mode it cannot be used for standard single-buffer
/// scanning, and format modules (<c>pe</c>, <c>elf</c>, <c>hash</c>), <c>filesize</c>, and cross-block
/// pattern matches are not available.
/// </remarks>
public sealed class YaraXBlockScanner : IDisposable
{
    private static readonly YaraXScanOptions DefaultScanOptions = new();
    private static readonly NativeCallbackStateSlot<YaraXBlockFinishContext> FinishSlot = new();

    private readonly YaraXNativeApi _api;
    private readonly YaraXScannerHandle _handle;
    private readonly NativeCallbackExceptionBoundary _callbackBoundary = new();
    private readonly YaraXBlockFinishContext _finishContext;

    private DelegatePin? _consoleCallbackPin;
    private long _scannedBytes;
    private long _startTimestamp;
    private bool _disposed;

    internal YaraXBlockScanner(
        YaraXNativeApi api,
        YaraXRulesHandle rulesHandle)
    {
        _api = api;
        _finishContext = new YaraXBlockFinishContext(api, _callbackBoundary);
        using var guard = NativeExecutionGuard.EnterFrame();
        _handle = YaraXScannerHandle.Create(_api, rulesHandle);

        try
        {
            RegisterMatchCallback();
        }
        catch
        {
            _handle.Dispose();
            throw;
        }
    }

    public YaraXBlockScanner SetTimeout(TimeSpan timeout)
    {
        ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(timeout, TimeSpan.Zero);
        ThrowIfDisposed();

        var seconds = checked((ulong)Math.Max(1, Math.Ceiling(timeout.TotalSeconds)));

        using var guard = NativeExecutionGuard.EnterFrame();
        var result = _api.ScannerSetTimeout(_handle.RawHandle, seconds);
        _api.ThrowIfFailed(result, "yrx_scanner_set_timeout");
        return this;
    }

    public YaraXBlockScanner SetFastScan(bool enabled)
    {
        ThrowIfDisposed();

        using var guard = NativeExecutionGuard.EnterFrame();
        var result = _api.ScannerFastScan(_handle.RawHandle, enabled);
        _api.ThrowIfFailed(result, "yrx_scanner_fast_scan");
        return this;
    }

    public YaraXBlockScanner SetMaxMatchesPerPattern(int maxMatches)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(maxMatches);
        ThrowIfDisposed();

        using var guard = NativeExecutionGuard.EnterFrame();
        var result = _api.ScannerMaxMatchesPerPattern(_handle.RawHandle, (nuint)maxMatches);
        _api.ThrowIfFailed(result, "yrx_scanner_max_matches_per_pattern");
        return this;
    }

    public YaraXBlockScanner SetGlobal(
        string identifier,
        string value)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(identifier);
        ArgumentNullException.ThrowIfNull(value);
        YaraXNativeApi.ValidateNoEmbeddedNull(identifier, nameof(identifier));
        YaraXNativeApi.ValidateNoEmbeddedNull(value, nameof(value));
        ThrowIfDisposed();

        using var guard = NativeExecutionGuard.EnterFrame();
        var result = _api.ScannerSetGlobalStr(_handle.RawHandle, identifier, value);
        _api.ThrowIfFailed(result, "yrx_scanner_set_global_str");
        return this;
    }

    public YaraXBlockScanner SetGlobal(
        string identifier,
        bool value)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(identifier);
        YaraXNativeApi.ValidateNoEmbeddedNull(identifier, nameof(identifier));
        ThrowIfDisposed();

        using var guard = NativeExecutionGuard.EnterFrame();
        var result = _api.ScannerSetGlobalBool(_handle.RawHandle, identifier, value);
        _api.ThrowIfFailed(result, "yrx_scanner_set_global_bool");
        return this;
    }

    public YaraXBlockScanner SetGlobal(
        string identifier,
        long value)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(identifier);
        YaraXNativeApi.ValidateNoEmbeddedNull(identifier, nameof(identifier));
        ThrowIfDisposed();

        using var guard = NativeExecutionGuard.EnterFrame();
        var result = _api.ScannerSetGlobalInt(_handle.RawHandle, identifier, value);
        _api.ThrowIfFailed(result, "yrx_scanner_set_global_int");
        return this;
    }

    public YaraXBlockScanner SetGlobal(
        string identifier,
        double value)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(identifier);
        YaraXNativeApi.ValidateNoEmbeddedNull(identifier, nameof(identifier));
        if (double.IsNaN(value)
            || double.IsInfinity(value))
        {
            throw new ArgumentOutOfRangeException(nameof(value), "Global float value must be finite.");
        }

        ThrowIfDisposed();

        using var guard = NativeExecutionGuard.EnterFrame();
        var result = _api.ScannerSetGlobalFloat(_handle.RawHandle, identifier, value);
        _api.ThrowIfFailed(result, "yrx_scanner_set_global_float");
        return this;
    }

    public YaraXBlockScanner SetGlobalJson(
        string identifier,
        string jsonValue)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(identifier);
        ArgumentException.ThrowIfNullOrWhiteSpace(jsonValue);
        YaraXNativeApi.ValidateNoEmbeddedNull(identifier, nameof(identifier));
        YaraXNativeApi.ValidateNoEmbeddedNull(jsonValue, nameof(jsonValue));
        ThrowIfDisposed();

        using var guard = NativeExecutionGuard.EnterFrame();
        var result = _api.ScannerSetGlobalJson(_handle.RawHandle, identifier, jsonValue);
        _api.ThrowIfFailed(result, "yrx_scanner_set_global_json");
        return this;
    }

    public YaraXBlockScanner OnConsoleLog(Action<string> callback)
    {
        ArgumentNullException.ThrowIfNull(callback);
        ThrowIfDisposed();

        YrxConsoleCallback nativeCallback = messagePtr =>
        {
            if (messagePtr == nint.Zero)
            {
                return;
            }

            try
            {
                var message = NativeUtf8View.FromTrustedNullTerminated(messagePtr)
                    .ToStringOrNull(throwOnInvalidBytes: false);
                if (message is not null)
                {
                    callback(message);
                }
            }
            catch (Exception ex)
            {
                // Managed exceptions must never cross the native Rust FFI boundary.
                Trace.TraceWarning($"YARA console log callback threw an exception: {ex.Message}");
            }
        };

        var pin = UnmanagedLibrary.PinDelegate(nativeCallback);
        try
        {
            using var guard = NativeExecutionGuard.EnterFrame();
            var result = _api.ScannerOnConsoleLog(_handle.RawHandle, pin.Ptr);
            _api.ThrowIfFailed(result, "yrx_scanner_on_console_log");
        }
        catch
        {
            pin.Dispose();
            throw;
        }

        _consoleCallbackPin?.Dispose();
        _consoleCallbackPin = pin;
        return this;
    }

    [SuppressMessage(
        "Security",
        "S6640:Make sure that using \"unsafe\" is safe here",
        Justification =
            "Pins managed ReadOnlySpan<byte> briefly to pass its pointer and length to yrx_scanner_scan_block.")]
    public unsafe YaraXBlockScanner ScanBlock(
        long baseOffset,
        ReadOnlySpan<byte> data)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(baseOffset);
        ThrowIfDisposed();

        if (_startTimestamp == 0)
        {
            _startTimestamp = Stopwatch.GetTimestamp();
        }

        using var guard = NativeExecutionGuard.EnterFrame();
        fixed (byte* dataPtr = data)
        {
            var ptr = data.IsEmpty ? nint.Zero : (nint)dataPtr;
            var result = _api.ScannerScanBlock(
                _handle.RawHandle,
                checked((nuint)baseOffset),
                ptr,
                (nuint)data.Length);
            _api.ThrowIfFailed(result, "yrx_scanner_scan_block");
        }

        _scannedBytes += data.Length;
        return this;
    }

    public YaraXScanResult Finish(YaraXScanOptions? options = null)
    {
        ThrowIfDisposed();
        var effectiveOptions = options ?? DefaultScanOptions;
        YaraXScanner.ValidateScanOptions(effectiveOptions);

        var startTimestamp = _startTimestamp == 0 ? Stopwatch.GetTimestamp() : _startTimestamp;
        var totalBytes = _scannedBytes;
        var matches = new List<YaraXRuleMatch>();

        using var guard = NativeExecutionGuard.EnterFrame();
        try
        {
            _finishContext.Begin(effectiveOptions, matches);
            using var scope = FinishSlot.Push(_finishContext);
            var finishResult = _api.ScannerFinish(_handle.RawHandle);
            _callbackBoundary.ThrowIfFaulted();
            _api.ThrowIfFailed(finishResult, "yrx_scanner_finish");

            return new YaraXScanResult
            {
                ScannedBytes = totalBytes,
                DurationMilliseconds = Stopwatch.GetElapsedTime(startTimestamp).TotalMilliseconds,
                Matches = matches,
            };
        }
        finally
        {
            _finishContext.Clear();
            _callbackBoundary.Reset();
            _scannedBytes = 0;
            _startTimestamp = 0;
        }
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        try
        {
            _handle.Dispose();
        }
        finally
        {
            _consoleCallbackPin?.Dispose();
            _consoleCallbackPin = null;
        }
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static void OnMatchingRule(
        nint rulePtr,
        nint userData)
    {
        if (rulePtr == nint.Zero
            || !FinishSlot.TryGetCurrent(out var current)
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
            current.Matches.Add(
                YaraXCallbackMarshal.ExtractRuleMatch(current.Api, rulePtr, current.Options));
        }
        catch (Exception ex)
        {
            current.Boundary.Capture(ex);
        }
    }

    [SuppressMessage(
        "Security",
        "S6640:Make sure that using \"unsafe\" is safe here",
        Justification = "Registers a static Cdecl callback with the native block scanner.")]
    private unsafe void RegisterMatchCallback()
    {
        delegate* unmanaged[Cdecl]<nint, nint, void> callback = &OnMatchingRule;
        var result = _api.ScannerOnMatchingRule(_handle.RawHandle, (nint)callback, nint.Zero);
        _api.ThrowIfFailed(result, "yrx_scanner_on_matching_rule");
    }

    private void ThrowIfDisposed()
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
    }
}
