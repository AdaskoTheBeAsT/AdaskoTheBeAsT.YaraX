using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Diagnostics.CodeAnalysis;
using System.Runtime.ExceptionServices;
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

    private readonly YaraXNativeApi _api;
    private readonly YaraXScannerHandle _handle;

    private DelegatePin? _consoleCallbackPin;
    private long _scannedBytes;
    private long _startTimestamp;
    private bool _disposed;

    internal YaraXBlockScanner(
        YaraXNativeApi api,
        YaraXRulesHandle rulesHandle)
    {
        _api = api;
        using var guard = NativeExecutionGuard.EnterScope();
        var result = _api.ScannerCreate(rulesHandle.RawHandle, out var scannerPtr);
        _api.ThrowIfFailed(result, "yrx_scanner_create");
        if (scannerPtr == nint.Zero)
        {
            throw new YaraXException(YaraXResultCode.InvalidArgument, "yrx_scanner_create returned a null handle.");
        }

        try
        {
            _handle = new YaraXScannerHandle(_api, rulesHandle, scannerPtr);
        }
        catch
        {
            _api.ScannerDestroy(scannerPtr);
            throw;
        }
    }

    public YaraXBlockScanner SetTimeout(TimeSpan timeout)
    {
        ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(timeout, TimeSpan.Zero);
        ThrowIfDisposed();

        var seconds = checked((ulong)Math.Max(1, Math.Ceiling(timeout.TotalSeconds)));

        using var guard = NativeExecutionGuard.EnterScope();
        var result = _api.ScannerSetTimeout(_handle.RawHandle, seconds);
        _api.ThrowIfFailed(result, "yrx_scanner_set_timeout");
        return this;
    }

    public YaraXBlockScanner SetFastScan(bool enabled)
    {
        ThrowIfDisposed();

        using var guard = NativeExecutionGuard.EnterScope();
        var result = _api.ScannerFastScan(_handle.RawHandle, enabled);
        _api.ThrowIfFailed(result, "yrx_scanner_fast_scan");
        return this;
    }

    public YaraXBlockScanner SetMaxMatchesPerPattern(int maxMatches)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(maxMatches);
        ThrowIfDisposed();

        using var guard = NativeExecutionGuard.EnterScope();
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

        using var guard = NativeExecutionGuard.EnterScope();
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

        using var guard = NativeExecutionGuard.EnterScope();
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

        using var guard = NativeExecutionGuard.EnterScope();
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

        using var guard = NativeExecutionGuard.EnterScope();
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

        using var guard = NativeExecutionGuard.EnterScope();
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
                var message = Marshal.PtrToStringUTF8(messagePtr);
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
            using var guard = NativeExecutionGuard.EnterScope();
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

        using var guard = NativeExecutionGuard.EnterScope();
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
        var state = new FinishCallbackState(_api, effectiveOptions);
        YrxRuleCallback callback = OnMatchingRule;

        using var guard = NativeExecutionGuard.EnterScope();
        using var pin = UnmanagedLibrary.PinDelegate(callback);
        var gcHandle = GCHandle.Alloc(state);
        try
        {
            var setCallbackResult = _api.ScannerOnMatchingRule(
                _handle.RawHandle,
                pin.Ptr,
                GCHandle.ToIntPtr(gcHandle));
            _api.ThrowIfFailed(setCallbackResult, "yrx_scanner_on_matching_rule");

            var finishResult = _api.ScannerFinish(_handle.RawHandle);
            state.ThrowIfFaulted();
            _api.ThrowIfFailed(finishResult, "yrx_scanner_finish");

            return new YaraXScanResult
            {
                ScannedBytes = totalBytes,
                DurationMilliseconds = Stopwatch.GetElapsedTime(startTimestamp).TotalMilliseconds,
                Matches = state.Matches,
            };
        }
        finally
        {
            _ = _api.ScannerOnMatchingRule(_handle.RawHandle, nint.Zero, nint.Zero);
            gcHandle.Free();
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

    private static void OnMatchingRule(
        nint rulePtr,
        nint userData)
    {
        var current = YaraXCallbackMarshal.FromUserData<FinishCallbackState>(userData);
        if (current.CapturedException is not null)
        {
            return;
        }

        try
        {
            if (rulePtr != nint.Zero)
            {
                current.Matches.Add(
                    YaraXCallbackMarshal.ExtractRuleMatch(current.Api, rulePtr, current.Options));
            }
        }
        catch (Exception ex)
        {
            current.CaptureException(ex);
        }
    }

    private void ThrowIfDisposed()
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
    }

    private sealed class FinishCallbackState(
        YaraXNativeApi api,
        YaraXScanOptions options)
    {
        public YaraXNativeApi Api { get; } = api;

        public YaraXScanOptions Options { get; } = options;

        public List<YaraXRuleMatch> Matches { get; } = [];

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
