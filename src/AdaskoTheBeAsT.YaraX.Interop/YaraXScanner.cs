using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Diagnostics.CodeAnalysis;
using System.IO;
using System.Runtime.ExceptionServices;
using System.Runtime.InteropServices;
using AdaskoTheBeAsT.Interop.Unmanaged;
using AdaskoTheBeAsT.YaraX.Contracts;
using AdaskoTheBeAsT.YaraX.Interop.Native;

namespace AdaskoTheBeAsT.YaraX.Interop;

/// <summary>
/// Wraps a native <c>YRX_SCANNER</c> for single-buffer and file scanning.
/// </summary>
/// <remarks>
/// A <see cref="YaraXScanner"/> is reusable across multiple scans but is not thread-safe.
/// Use one instance per thread or dispatch scans through <see cref="IYaraXScannerService"/>.
/// </remarks>
public sealed class YaraXScanner : IDisposable
{
    private const ulong DefaultScanTimeoutSeconds = 315_360_000UL;
    private const int DefaultMaxMatchesPerPattern = 1_000_000;

    private static readonly YaraXScanOptions DefaultScanOptions = new();

    private static readonly YrxRuleCallback MatchingRuleCallback = static (
        rulePtr,
        userData) =>
    {
        var current = YaraXCallbackMarshal.FromUserData<ScanCallbackState>(userData);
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
    };

    private readonly YaraXNativeApi _api;
    private readonly YaraXScannerHandle _handle;
    private readonly List<PinnedModuleData> _pendingModuleData = [];

    private DelegatePin? _consoleCallbackPin;
    private ulong _timeoutSeconds = DefaultScanTimeoutSeconds;
    private bool _fastScan;
    private int _maxMatchesPerPattern = DefaultMaxMatchesPerPattern;
    private bool _disposed;

    internal YaraXScanner(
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

    public YaraXScanner SetTimeout(TimeSpan timeout)
    {
        ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(timeout, TimeSpan.Zero);
        ThrowIfDisposed();

        var seconds = checked((ulong)Math.Max(1, Math.Ceiling(timeout.TotalSeconds)));

        using var guard = NativeExecutionGuard.EnterScope();
        var result = _api.ScannerSetTimeout(_handle.RawHandle, seconds);
        _api.ThrowIfFailed(result, "yrx_scanner_set_timeout");
        _timeoutSeconds = seconds;
        return this;
    }

    public YaraXScanner SetFastScan(bool enabled)
    {
        ThrowIfDisposed();

        using var guard = NativeExecutionGuard.EnterScope();
        var result = _api.ScannerFastScan(_handle.RawHandle, enabled);
        _api.ThrowIfFailed(result, "yrx_scanner_fast_scan");
        _fastScan = enabled;
        return this;
    }

    public YaraXScanner SetMaxMatchesPerPattern(int maxMatches)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(maxMatches);
        ThrowIfDisposed();

        using var guard = NativeExecutionGuard.EnterScope();
        var result = _api.ScannerMaxMatchesPerPattern(_handle.RawHandle, (nuint)maxMatches);
        _api.ThrowIfFailed(result, "yrx_scanner_max_matches_per_pattern");
        _maxMatchesPerPattern = maxMatches;
        return this;
    }

    public YaraXScanner SetGlobal(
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

    public YaraXScanner SetGlobal(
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

    public YaraXScanner SetGlobal(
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

    public YaraXScanner SetGlobal(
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

    public YaraXScanner SetGlobalJson(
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

    [SuppressMessage(
        "Security",
        "S6640:Make sure that using \"unsafe\" is safe here",
        Justification =
            "Pins managed ReadOnlySpan<byte> briefly to pass its pointer and length to yrx_scanner_set_module_output.")]
    public unsafe YaraXScanner SetModuleOutput(
        string moduleName,
        ReadOnlySpan<byte> protobufData)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(moduleName);
        YaraXNativeApi.ValidateNoEmbeddedNull(moduleName, nameof(moduleName));
        ThrowIfDisposed();

        using var guard = NativeExecutionGuard.EnterScope();
        fixed (byte* dataPtr = protobufData)
        {
            var ptr = protobufData.IsEmpty ? nint.Zero : (nint)dataPtr;
            var result = _api.ScannerSetModuleOutput(
                _handle.RawHandle,
                moduleName,
                ptr,
                (nuint)protobufData.Length);
            _api.ThrowIfFailed(result, "yrx_scanner_set_module_output");
        }

        return this;
    }

    public YaraXScanner SetModuleData(
        string moduleName,
        ReadOnlySpan<byte> data)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(moduleName);
        YaraXNativeApi.ValidateNoEmbeddedNull(moduleName, nameof(moduleName));
        ThrowIfDisposed();

        var pinned = PinnedModuleData.Allocate(moduleName, data);
        try
        {
            using var guard = NativeExecutionGuard.EnterScope();
            var result = _api.ScannerSetModuleData(
                _handle.RawHandle,
                pinned.NamePtr,
                pinned.DataPtr,
                (nuint)pinned.DataLength);
            _api.ThrowIfFailed(result, "yrx_scanner_set_module_data");
            _pendingModuleData.Add(pinned);
            return this;
        }
        catch
        {
            pinned.Dispose();
            throw;
        }
    }

    public YaraXScanner OnConsoleLog(Action<string> callback)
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
        Justification = "Pins managed ReadOnlySpan<byte> briefly to pass its pointer and length to yrx_scanner_scan.")]
    public unsafe YaraXScanResult Scan(
        ReadOnlySpan<byte> data,
        YaraXScanOptions? options = null)
    {
        ThrowIfDisposed();
        var effectiveOptions = options ?? DefaultScanOptions;
        ValidateScanOptions(effectiveOptions);

        var startTimestamp = Stopwatch.GetTimestamp();
        var state = new ScanCallbackState(_api, effectiveOptions);

        using var guard = NativeExecutionGuard.EnterScope();
        using var pin = UnmanagedLibrary.PinDelegate(MatchingRuleCallback);
        var gcHandle = GCHandle.Alloc(state);
        var overrides = ApplyTemporaryOverrides(effectiveOptions);
        try
        {
            var setCallbackResult = _api.ScannerOnMatchingRule(
                _handle.RawHandle,
                pin.Ptr,
                GCHandle.ToIntPtr(gcHandle));
            _api.ThrowIfFailed(setCallbackResult, "yrx_scanner_on_matching_rule");

            YaraXResultCode scanResult;
            fixed (byte* dataPtr = data)
            {
                var ptr = data.IsEmpty ? nint.Zero : (nint)dataPtr;
                scanResult = _api.ScannerScan(_handle.RawHandle, ptr, (nuint)data.Length);
            }

            state.ThrowIfFaulted();
            _api.ThrowIfFailed(scanResult, "yrx_scanner_scan");

            return new YaraXScanResult
            {
                ScannedBytes = data.Length,
                DurationMilliseconds = Stopwatch.GetElapsedTime(startTimestamp).TotalMilliseconds,
                Matches = state.Matches,
            };
        }
        finally
        {
            _ = _api.ScannerOnMatchingRule(_handle.RawHandle, nint.Zero, nint.Zero);
            gcHandle.Free();
            ReleasePendingModuleData();
            RestoreBaselineSettings(overrides);
        }
    }

    [SuppressMessage(
        "Security",
        "SCS0018:Potential Path Traversal vulnerability",
        Justification = "Caller supplies target file path to scan explicitly.")]
    public YaraXScanResult ScanFile(
        string filePath,
        YaraXScanOptions? options = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(filePath);
        YaraXNativeApi.ValidateNoEmbeddedNull(filePath, nameof(filePath));
        ThrowIfDisposed();

        var effectiveOptions = options ?? DefaultScanOptions;
        ValidateScanOptions(effectiveOptions);

        var fullPath = Path.GetFullPath(filePath);
        var fileInfo = new FileInfo(fullPath);
        var fileLength = fileInfo.Exists ? fileInfo.Length : 0L;

        var startTimestamp = Stopwatch.GetTimestamp();
        var state = new ScanCallbackState(_api, effectiveOptions);

        using var guard = NativeExecutionGuard.EnterScope();
        using var pin = UnmanagedLibrary.PinDelegate(MatchingRuleCallback);
        var gcHandle = GCHandle.Alloc(state);
        var overrides = ApplyTemporaryOverrides(effectiveOptions);
        try
        {
            var setCallbackResult = _api.ScannerOnMatchingRule(
                _handle.RawHandle,
                pin.Ptr,
                GCHandle.ToIntPtr(gcHandle));
            _api.ThrowIfFailed(setCallbackResult, "yrx_scanner_on_matching_rule");

            var scanResult = _api.ScannerScanFile(_handle.RawHandle, fullPath);
            state.ThrowIfFaulted();
            _api.ThrowIfFailed(scanResult, "yrx_scanner_scan_file");

            return new YaraXScanResult
            {
                ScannedBytes = fileLength,
                DurationMilliseconds = Stopwatch.GetElapsedTime(startTimestamp).TotalMilliseconds,
                Matches = state.Matches,
            };
        }
        finally
        {
            _ = _api.ScannerOnMatchingRule(_handle.RawHandle, nint.Zero, nint.Zero);
            gcHandle.Free();
            ReleasePendingModuleData();
            RestoreBaselineSettings(overrides);
        }
    }

    public IReadOnlyList<YaraXRuleProfilingInfo> GetSlowestRules(int count)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(count);
        ThrowIfDisposed();

        var result = TryGetSlowestRulesCore(count, out var rules);
        _api.ThrowIfFailed(result, "yrx_scanner_iter_slowest_rules");
        return rules;
    }

    public bool TryGetSlowestRules(
        int count,
        out IReadOnlyList<YaraXRuleProfilingInfo> rules)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(count);
        ThrowIfDisposed();

        var result = TryGetSlowestRulesCore(count, out rules);
        if (result == YaraXResultCode.NotSupported)
        {
            return false;
        }

        _api.ThrowIfFailed(result, "yrx_scanner_iter_slowest_rules");
        return true;
    }

    public void ClearProfilingData()
    {
        ThrowIfDisposed();
        using var guard = NativeExecutionGuard.EnterScope();
        var result = _api.ScannerClearProfilingData(_handle.RawHandle);
        _api.ThrowIfFailed(result, "yrx_scanner_clear_profiling_data");
    }

    public bool TryClearProfilingData()
    {
        ThrowIfDisposed();
        using var guard = NativeExecutionGuard.EnterScope();
        var result = _api.ScannerClearProfilingData(_handle.RawHandle);
        if (result == YaraXResultCode.NotSupported)
        {
            return false;
        }

        _api.ThrowIfFailed(result, "yrx_scanner_clear_profiling_data");
        return true;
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
            ReleasePendingModuleData();
            _consoleCallbackPin?.Dispose();
            _consoleCallbackPin = null;
        }
    }

    internal static void ValidateScanOptions(YaraXScanOptions options)
    {
        if (options.TimeoutSeconds is <= 0)
        {
            throw new ArgumentOutOfRangeException(
                nameof(options),
                "TimeoutSeconds must be positive when specified.");
        }

        if (options.MaxMatchesPerPattern is <= 0)
        {
            throw new ArgumentOutOfRangeException(
                nameof(options),
                "MaxMatchesPerPattern must be positive when specified.");
        }
    }

    private YaraXResultCode TryGetSlowestRulesCore(
        int count,
        out IReadOnlyList<YaraXRuleProfilingInfo> rules)
    {
        using var guard = NativeExecutionGuard.EnterScope();
        var state = new YaraXCallbackMarshal.CallbackState<List<YaraXRuleProfilingInfo>>(_api, []);
        YrxSlowestRulesCallback callback = static (
            nsPtr,
            rulePtr,
            patternTime,
            conditionTime,
            userData) =>
        {
            var current = YaraXCallbackMarshal
                .FromUserData<YaraXCallbackMarshal.CallbackState<List<YaraXRuleProfilingInfo>>>(userData);
            if (current.CapturedException is not null)
            {
                return;
            }

            try
            {
                current.Target.Add(
                    new YaraXRuleProfilingInfo
                    {
                        Namespace = nsPtr == nint.Zero ? string.Empty : Marshal.PtrToStringUTF8(nsPtr) ?? string.Empty,
                        RuleName =
                            rulePtr == nint.Zero ? string.Empty : Marshal.PtrToStringUTF8(rulePtr) ?? string.Empty,
                        PatternMatchingSeconds = patternTime,
                        ConditionExecutionSeconds = conditionTime,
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
            var result = _api.ScannerIterSlowestRules(
                _handle.RawHandle,
                (nuint)count,
                pin.Ptr,
                GCHandle.ToIntPtr(gcHandle));
            state.ThrowIfFaulted();
            rules = state.Target;
            return result;
        }
        finally
        {
            gcHandle.Free();
        }
    }

    private TemporaryOverrides ApplyTemporaryOverrides(YaraXScanOptions options)
    {
        var fastScanChanged = false;
        var timeoutChanged = false;
        var maxMatchesChanged = false;

        if (options.FastScan.HasValue
            && options.FastScan.Value != _fastScan)
        {
            var res = _api.ScannerFastScan(_handle.RawHandle, options.FastScan.Value);
            _api.ThrowIfFailed(res, "yrx_scanner_fast_scan");
            fastScanChanged = true;
        }

        if (options.TimeoutSeconds.HasValue
            && (ulong)options.TimeoutSeconds.Value != _timeoutSeconds)
        {
            var res = _api.ScannerSetTimeout(_handle.RawHandle, (ulong)options.TimeoutSeconds.Value);
            _api.ThrowIfFailed(res, "yrx_scanner_set_timeout");
            timeoutChanged = true;
        }

        if (options.MaxMatchesPerPattern.HasValue
            && options.MaxMatchesPerPattern.Value != _maxMatchesPerPattern)
        {
            var res = _api.ScannerMaxMatchesPerPattern(
                _handle.RawHandle,
                (nuint)options.MaxMatchesPerPattern.Value);
            _api.ThrowIfFailed(res, "yrx_scanner_max_matches_per_pattern");
            maxMatchesChanged = true;
        }

        return new TemporaryOverrides(fastScanChanged, timeoutChanged, maxMatchesChanged);
    }

    private void RestoreBaselineSettings(TemporaryOverrides overrides)
    {
        if (overrides.FastScanChanged)
        {
            _ = _api.ScannerFastScan(_handle.RawHandle, _fastScan);
        }

        if (overrides.TimeoutChanged)
        {
            _ = _api.ScannerSetTimeout(_handle.RawHandle, _timeoutSeconds);
        }

        if (overrides.MaxMatchesChanged)
        {
            _ = _api.ScannerMaxMatchesPerPattern(_handle.RawHandle, (nuint)_maxMatchesPerPattern);
        }
    }

    private void ReleasePendingModuleData()
    {
        foreach (var item in _pendingModuleData)
        {
            item.Dispose();
        }

        _pendingModuleData.Clear();
    }

    private void ThrowIfDisposed()
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
    }

    private readonly record struct TemporaryOverrides(
        bool FastScanChanged,
        bool TimeoutChanged,
        bool MaxMatchesChanged);

    private sealed class ScanCallbackState(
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

    private sealed class PinnedModuleData : IDisposable
    {
        private nint _namePtr;
        private nint _dataPtr;

        private PinnedModuleData(
            nint namePtr,
            nint dataPtr,
            int dataLength)
        {
            _namePtr = namePtr;
            _dataPtr = dataPtr;
            DataLength = dataLength;
        }

        public nint NamePtr => _namePtr;

        public nint DataPtr => _dataPtr;

        public int DataLength { get; }

        [SuppressMessage(
            "Security",
            "S6640:Make sure that using \"unsafe\" is safe here",
            Justification = "Copies managed module data span into an explicitly length-allocated unmanaged buffer.")]
        public static unsafe PinnedModuleData Allocate(
            string moduleName,
            ReadOnlySpan<byte> data)
        {
            var namePtr = Marshal.StringToCoTaskMemUTF8(moduleName);
            var dataPtr = nint.Zero;
            try
            {
                if (!data.IsEmpty)
                {
                    dataPtr = Marshal.AllocHGlobal(data.Length);
                    data.CopyTo(new Span<byte>((void*)dataPtr, data.Length));
                }

                return new PinnedModuleData(namePtr, dataPtr, data.Length);
            }
            catch
            {
                if (dataPtr != nint.Zero)
                {
                    Marshal.FreeHGlobal(dataPtr);
                }

                if (namePtr != nint.Zero)
                {
                    Marshal.FreeCoTaskMem(namePtr);
                }

                throw;
            }
        }

        public void Dispose()
        {
            if (_dataPtr != nint.Zero)
            {
                Marshal.FreeHGlobal(_dataPtr);
                _dataPtr = nint.Zero;
            }

            if (_namePtr != nint.Zero)
            {
                Marshal.FreeCoTaskMem(_namePtr);
                _namePtr = nint.Zero;
            }
        }
    }
}
