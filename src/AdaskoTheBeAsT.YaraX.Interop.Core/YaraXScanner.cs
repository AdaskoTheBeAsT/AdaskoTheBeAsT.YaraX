using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Diagnostics.CodeAnalysis;
using System.IO;
using System.Runtime.CompilerServices;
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

    // The C API invokes matching-rule callbacks synchronously on the scanning thread.
    // Save and restore this value so a callback can use another scanner on the same thread.
    [ThreadStatic]
    private static YaraXScanner? _activeScanner;

    private readonly YaraXNativeApi _api;
    private readonly YaraXScannerHandle _handle;
    private readonly bool _useNativeExecutionGuard;
    private readonly List<PinnedModuleData> _pendingModuleData = [];

    private DelegatePin? _consoleCallbackPin;
    private ulong _timeoutSeconds = DefaultScanTimeoutSeconds;
    private bool _fastScan;
    private int _maxMatchesPerPattern = DefaultMaxMatchesPerPattern;
    private bool _disposed;
    private bool _scanning;
    private bool _hasMatch;
    private YaraXScanOptions? _resultOptions;
    private YaraXRuleMatchCallback? _matchCallback;
    private List<YaraXRuleMatch>? _matches;
    private ExceptionDispatchInfo? _callbackException;

    internal YaraXScanner(
        YaraXNativeApi api,
        YaraXRulesHandle rulesHandle,
        bool useNativeExecutionGuard)
    {
        _api = api;
        _useNativeExecutionGuard = useNativeExecutionGuard && OperatingSystem.IsWindows();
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

    [Flags]
    private enum TemporaryOverrides
    {
        None = 0,
        FastScan = 1,
        Timeout = 2,
        MaxMatches = 4,
    }

    public YaraXScanner SetTimeout(TimeSpan timeout)
    {
        ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(timeout, TimeSpan.Zero);
        ThrowIfUnavailable();

        var seconds = checked((ulong)Math.Max(1, Math.Ceiling(timeout.TotalSeconds)));

        using var guard = NativeExecutionGuard.EnterScope();
        var result = _api.ScannerSetTimeout(_handle.RawHandle, seconds);
        _api.ThrowIfFailed(result, "yrx_scanner_set_timeout");
        _timeoutSeconds = seconds;
        return this;
    }

    public YaraXScanner SetFastScan(bool enabled)
    {
        ThrowIfUnavailable();

        using var guard = NativeExecutionGuard.EnterScope();
        var result = _api.ScannerFastScan(_handle.RawHandle, enabled);
        _api.ThrowIfFailed(result, "yrx_scanner_fast_scan");
        _fastScan = enabled;
        return this;
    }

    public YaraXScanner SetMaxMatchesPerPattern(int maxMatches)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(maxMatches);
        ThrowIfUnavailable();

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
        ThrowIfUnavailable();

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
        ThrowIfUnavailable();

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
        ThrowIfUnavailable();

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

        ThrowIfUnavailable();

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
        ThrowIfUnavailable();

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
        ThrowIfUnavailable();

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
        ThrowIfUnavailable();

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
        ThrowIfUnavailable();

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

    /// <summary>Scans a buffer and returns an owned snapshot of the requested match details.</summary>
    /// <param name="data">The input to scan.</param>
    /// <param name="options">The per-scan settings and requested result details.</param>
    public YaraXScanResult Scan(
        ReadOnlySpan<byte> data,
        YaraXScanOptions? options = null)
    {
        var startTimestamp = Stopwatch.GetTimestamp();
        _ = ScanCore(data, fullPath: null, options, collectMatches: true, callback: null, out var matches);
        return new YaraXScanResult
        {
            ScannedBytes = data.Length,
            DurationMilliseconds = Stopwatch.GetElapsedTime(startTimestamp).TotalMilliseconds,
            Matches = matches,
        };
    }

    /// <summary>Scans a buffer and reports whether any rule matched.</summary>
    /// <param name="data">The input to scan.</param>
    /// <param name="options">The per-scan native settings.</param>
    /// <remarks>Only the native scan settings in <paramref name="options"/> apply.</remarks>
    public bool IsMatch(
        ReadOnlySpan<byte> data,
        YaraXScanOptions? options = null)
    {
        return options is null && !_useNativeExecutionGuard && _pendingModuleData.Count == 0
            ? IsMatchBuffer(data)
            : ScanCore(data, fullPath: null, options, collectMatches: false, callback: null, out _);
    }

    /// <summary>Visits each matching rule and reports whether any rule matched.</summary>
    /// <param name="data">The input to scan.</param>
    /// <param name="callback">The synchronous callback for each matching rule.</param>
    /// <param name="options">The per-scan native settings.</param>
    /// <remarks>
    /// Match details are read on demand by <paramref name="callback"/>.
    /// Only the native scan settings in <paramref name="options"/> apply.
    /// </remarks>
    public bool ScanMatches(
        ReadOnlySpan<byte> data,
        YaraXRuleMatchCallback callback,
        YaraXScanOptions? options = null)
    {
        ArgumentNullException.ThrowIfNull(callback);
        return ScanCore(data, fullPath: null, options, collectMatches: false, callback, out _);
    }

    /// <summary>Scans a file and returns an owned snapshot of the requested match details.</summary>
    /// <param name="filePath">The path of the file to scan.</param>
    /// <param name="options">The per-scan settings and requested result details.</param>
    [SuppressMessage(
        "Security",
        "SCS0018:Potential Path Traversal vulnerability",
        Justification = "Caller supplies target file path to scan explicitly.")]
    public YaraXScanResult ScanFile(
        string filePath,
        YaraXScanOptions? options = null)
    {
        var fullPath = ResolveScanPath(filePath);
        ThrowIfUnavailable();
        if (options is not null)
        {
            ValidateScanOptions(options);
        }

        var fileInfo = new FileInfo(fullPath);
        return ScanFileCore(fullPath, fileInfo.Exists ? fileInfo.Length : 0L, options);
    }

    /// <summary>Scans a file and reports whether any rule matched.</summary>
    /// <param name="filePath">The path of the file to scan.</param>
    /// <param name="options">The per-scan native settings.</param>
    /// <remarks>Only the native scan settings in <paramref name="options"/> apply.</remarks>
    public bool IsMatchFile(
        string filePath,
        YaraXScanOptions? options = null) =>
        ScanCore(default, ResolveScanPath(filePath), options, collectMatches: false, callback: null, out _);

    /// <summary>Visits each matching rule in a file and reports whether any rule matched.</summary>
    /// <param name="filePath">The path of the file to scan.</param>
    /// <param name="callback">The synchronous callback for each matching rule.</param>
    /// <param name="options">The per-scan native settings.</param>
    /// <remarks>
    /// Match details are read on demand by <paramref name="callback"/>.
    /// Only the native scan settings in <paramref name="options"/> apply.
    /// </remarks>
    public bool ScanFileMatches(
        string filePath,
        YaraXRuleMatchCallback callback,
        YaraXScanOptions? options = null)
    {
        ArgumentNullException.ThrowIfNull(callback);
        return ScanCore(default, ResolveScanPath(filePath), options, collectMatches: false, callback, out _);
    }

    public IReadOnlyList<YaraXRuleProfilingInfo> GetSlowestRules(int count)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(count);
        ThrowIfUnavailable();

        var result = TryGetSlowestRulesCore(count, out var rules);
        _api.ThrowIfFailed(result, "yrx_scanner_iter_slowest_rules");
        return rules;
    }

    public bool TryGetSlowestRules(
        int count,
        out IReadOnlyList<YaraXRuleProfilingInfo> rules)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(count);
        ThrowIfUnavailable();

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
        ThrowIfUnavailable();
        using var guard = NativeExecutionGuard.EnterScope();
        var result = _api.ScannerClearProfilingData(_handle.RawHandle);
        _api.ThrowIfFailed(result, "yrx_scanner_clear_profiling_data");
    }

    public bool TryClearProfilingData()
    {
        ThrowIfUnavailable();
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

        ThrowIfUnavailable();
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

    internal YaraXScanResult ScanFileCore(
        string fullPath,
        long fileLength,
        YaraXScanOptions? options)
    {
        var startTimestamp = Stopwatch.GetTimestamp();
        _ = ScanCore(default, fullPath, options, collectMatches: true, callback: null, out var matches);
        return new YaraXScanResult
        {
            ScannedBytes = fileLength,
            DurationMilliseconds = Stopwatch.GetElapsedTime(startTimestamp).TotalMilliseconds,
            Matches = matches,
        };
    }

    private static string ResolveScanPath(string filePath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(filePath);
        YaraXNativeApi.ValidateNoEmbeddedNull(filePath, nameof(filePath));
        return Path.GetFullPath(filePath);
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static void OnMatchingRule(
        nint rulePtr,
        nint userData)
    {
        var scanner = _activeScanner;
        if (scanner is null
            || rulePtr == nint.Zero
            || scanner._callbackException is not null)
        {
            return;
        }

        scanner._hasMatch = true;
        try
        {
            if (scanner._resultOptions is { } options)
            {
                (scanner._matches ??= []).Add(YaraXCallbackMarshal.ExtractRuleMatch(scanner._api, rulePtr, options));
            }
            else if (scanner._matchCallback is { } callback)
            {
                callback(new YaraXRuleMatchView(scanner._api, rulePtr));
            }
        }
        catch (Exception ex)
        {
            scanner._callbackException = ExceptionDispatchInfo.Capture(ex);
        }
    }

    [SuppressMessage(
        "Security",
        "S6640:Make sure that using \"unsafe\" is safe here",
        Justification = "Registers a static Cdecl callback with the native scanner.")]
    private unsafe void RegisterMatchCallback()
    {
        delegate* unmanaged[Cdecl]<nint, nint, void> callback = &OnMatchingRule;
        var result = _api.ScannerOnMatchingRule(_handle.RawHandle, (nint)callback, nint.Zero);
        _api.ThrowIfFailed(result, "yrx_scanner_on_matching_rule");
    }

    [SuppressMessage(
        "Major Code Smell",
        "S2696:Instance members should not write to static fields",
        Justification = "The thread-local scanner is installed and restored for the native callback.")]
    private bool IsMatchBuffer(ReadOnlySpan<byte> data)
    {
        ThrowIfUnavailable();
        var previousScanner = _activeScanner;
        _activeScanner = this;
        _scanning = true;
        _hasMatch = false;
        try
        {
            var result = ScanBuffer(data);
            if (result != YaraXResultCode.Success)
            {
                _api.ThrowIfFailed(result, "yrx_scanner_scan");
            }

            return _hasMatch;
        }
        finally
        {
            _scanning = false;
            _activeScanner = previousScanner;
        }
    }

    [SuppressMessage(
        "Major Code Smell",
        "S2696:Instance members should not write to static fields",
        Justification = "The thread-local scanner is installed and restored for the native callback.")]
    private bool ScanCore(
        ReadOnlySpan<byte> data,
        string? fullPath,
        YaraXScanOptions? options,
        bool collectMatches,
        YaraXRuleMatchCallback? callback,
        out IReadOnlyList<YaraXRuleMatch> matches)
    {
        ThrowIfUnavailable();
        if (options is not null)
        {
            ValidateScanOptions(options);
        }

        using var guard = _useNativeExecutionGuard ? NativeExecutionGuard.EnterScope() : null;
        var previousScanner = _activeScanner;
        var overrides = TemporaryOverrides.None;
        var scanInvoked = false;
        _activeScanner = this;
        _scanning = true;
        _hasMatch = false;
        _resultOptions = collectMatches ? options ?? DefaultScanOptions : null;
        _matchCallback = callback;
        try
        {
            if (options is not null)
            {
                ApplyTemporaryOverrides(options, ref overrides);
            }

            scanInvoked = true;
            var result = fullPath is null
                ? ScanBuffer(data)
                : _api.ScannerScanFile(_handle.RawHandle, fullPath);
            _callbackException?.Throw();
            if (result != YaraXResultCode.Success)
            {
                _api.ThrowIfFailed(result, fullPath is null ? "yrx_scanner_scan" : "yrx_scanner_scan_file");
            }

            matches = _matches is { } collected ? collected : Array.Empty<YaraXRuleMatch>();
            return _hasMatch;
        }
        finally
        {
            _activeScanner = previousScanner;
            _scanning = false;
            _resultOptions = null;
            _matchCallback = null;
            _matches = null;
            _callbackException = null;
            if (scanInvoked)
            {
                ReleasePendingModuleData();
            }

            RestoreBaselineSettings(overrides);
        }
    }

    [SuppressMessage(
        "Security",
        "S6640:Make sure that using \"unsafe\" is safe here",
        Justification = "Pins managed scan input for the synchronous yrx_scanner_scan call.")]
    private unsafe YaraXResultCode ScanBuffer(ReadOnlySpan<byte> data)
    {
        fixed (byte* dataPtr = data)
        {
            return _api.ScannerScan(_handle.RawHandle, (nint)dataPtr, (nuint)data.Length);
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

    private void ApplyTemporaryOverrides(
        YaraXScanOptions options,
        ref TemporaryOverrides changed)
    {
        if (options.FastScan.HasValue
            && options.FastScan.Value != _fastScan)
        {
            var res = _api.ScannerFastScan(_handle.RawHandle, options.FastScan.Value);
            _api.ThrowIfFailed(res, "yrx_scanner_fast_scan");
            changed |= TemporaryOverrides.FastScan;
        }

        if (options.TimeoutSeconds.HasValue
            && (ulong)options.TimeoutSeconds.Value != _timeoutSeconds)
        {
            var res = _api.ScannerSetTimeout(_handle.RawHandle, (ulong)options.TimeoutSeconds.Value);
            _api.ThrowIfFailed(res, "yrx_scanner_set_timeout");
            changed |= TemporaryOverrides.Timeout;
        }

        if (options.MaxMatchesPerPattern.HasValue
            && options.MaxMatchesPerPattern.Value != _maxMatchesPerPattern)
        {
            var res = _api.ScannerMaxMatchesPerPattern(
                _handle.RawHandle,
                (nuint)options.MaxMatchesPerPattern.Value);
            _api.ThrowIfFailed(res, "yrx_scanner_max_matches_per_pattern");
            changed |= TemporaryOverrides.MaxMatches;
        }
    }

    private void RestoreBaselineSettings(TemporaryOverrides overrides)
    {
        if (overrides.HasFlag(TemporaryOverrides.FastScan))
        {
            _ = _api.ScannerFastScan(_handle.RawHandle, _fastScan);
        }

        if (overrides.HasFlag(TemporaryOverrides.Timeout))
        {
            _ = _api.ScannerSetTimeout(_handle.RawHandle, _timeoutSeconds);
        }

        if (overrides.HasFlag(TemporaryOverrides.MaxMatches))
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

    private void ThrowIfUnavailable()
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (_scanning)
        {
            throw new InvalidOperationException("The scanner is already executing a scan.");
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
