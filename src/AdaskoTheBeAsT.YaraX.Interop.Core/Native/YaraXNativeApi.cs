using System;
using System.Collections.Generic;
using System.Diagnostics.CodeAnalysis;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using AdaskoTheBeAsT.Interop.Unmanaged;
using AdaskoTheBeAsT.YaraX.Contracts;

namespace AdaskoTheBeAsT.YaraX.Interop.Native;

#pragma warning disable IDISP006 // Process-pinned native library retained in PinnedLibraryCache because YARA-X embeds a process-wide wasmtime engine.
[NativeApi(CallingConvention.Cdecl)]
[SuppressMessage(
    "Design",
    "MA0038:Make method static (deprecated, use CA1822 instead)",
    Justification = "Source-generated [NativeExport] partial methods access instance function pointer fields.")]
[SuppressMessage(
    "Security",
    "S6640:Make sure that using \"unsafe\" is safe here",
    Justification = "Invokes raw Cdecl native exports and reads length-bounded native YARA-X buffers.")]
internal sealed partial class YaraXNativeApi
{
    public YaraXNativeApi(
        UnmanagedLibrary library,
        string loadedPath)
        : this(library)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(loadedPath);

        LoadedPath = loadedPath;
    }

    public string LoadedPath { get; } = string.Empty;

    [SuppressMessage(
        "Major Code Smell",
        "S3236:Caller information arguments should not be provided explicitly",
        Justification = "Forwards the caller-supplied parameter name to NativeUtf8Input.ValidateNoEmbeddedNull.")]
    public static void ValidateNoEmbeddedNull(
        string value,
        string paramName) =>
        NativeUtf8Input.ValidateNoEmbeddedNull(value, paramName);

    public static string ReadUtf8Slice(
        nint ptr,
        nuint length)
    {
        if (ptr == nint.Zero
            || length == 0)
        {
            return string.Empty;
        }

        if (length > int.MaxValue)
        {
            throw new InvalidOperationException("Native UTF-8 slice exceeds maximum managed string length.");
        }

        return NativeUtf8View.FromPointer(ptr, length).ToManagedString(throwOnInvalidBytes: false);
    }

    public static byte[] ReadBytes(
        nint ptr,
        nuint length)
    {
        if (ptr == nint.Zero
            || length == 0)
        {
            return [];
        }

        if (length > int.MaxValue)
        {
            throw new InvalidOperationException("Native byte buffer exceeds maximum managed array length.");
        }

        return NativeUtf8View.FromPointer(ptr, length).ToArray();
    }

    [NativeExport("yrx_last_error")]
    public partial nint LastError();

    [NativeExport("yrx_buffer_destroy")]
    public partial void BufferDestroy(nint buffer);

    [NativeExport("yrx_finalize", Optional = true)]
    public partial void FinalizeEngine();

    [NativeExport("yrx_compile")]
    public partial YaraXResultCode Compile(
        [NativeUtf8] string src,
        out nint rules);

    [NativeExport("yrx_compiler_create")]
    public partial YaraXResultCode CompilerCreate(
        uint flags,
        out nint compiler);

    [NativeExport("yrx_compiler_destroy")]
    public partial void CompilerDestroy(nint compiler);

    [NativeExport("yrx_compiler_add_source")]
    public partial YaraXResultCode CompilerAddSource(
        nint compiler,
        [NativeUtf8] string src);

    [NativeExport("yrx_compiler_add_source_with_origin")]
    public partial YaraXResultCode CompilerAddSourceWithOrigin(
        nint compiler,
        [NativeUtf8] string src,
        [NativeUtf8] string? origin);

    [NativeExport("yrx_compiler_add_include_dir")]
    public partial YaraXResultCode CompilerAddIncludeDir(
        nint compiler,
        [NativeUtf8] string dir);

    [NativeExport("yrx_compiler_ignore_module")]
    public partial YaraXResultCode CompilerIgnoreModule(
        nint compiler,
        [NativeUtf8] string module);

    [NativeExport("yrx_compiler_enable_feature")]
    public partial YaraXResultCode CompilerEnableFeature(
        nint compiler,
        [NativeUtf8] string feature);

    [NativeExport("yrx_compiler_ban_module")]
    public partial YaraXResultCode CompilerBanModule(
        nint compiler,
        [NativeUtf8] string module,
        [NativeUtf8] string errorTitle,
        [NativeUtf8] string errorMessage);

    [NativeExport("yrx_compiler_max_warnings")]
    public partial YaraXResultCode CompilerMaxWarnings(
        nint compiler,
        nuint maxWarnings);

    [NativeExport("yrx_compiler_new_namespace")]
    public partial YaraXResultCode CompilerNewNamespace(
        nint compiler,
        [NativeUtf8] string @namespace);

    [NativeExport("yrx_compiler_define_global_str")]
    public partial YaraXResultCode CompilerDefineGlobalStr(
        nint compiler,
        [NativeUtf8] string ident,
        [NativeUtf8] string value);

    [NativeExport("yrx_compiler_define_global_int")]
    public partial YaraXResultCode CompilerDefineGlobalInt(
        nint compiler,
        [NativeUtf8] string ident,
        long value);

    [NativeExport("yrx_compiler_define_global_float")]
    public partial YaraXResultCode CompilerDefineGlobalFloat(
        nint compiler,
        [NativeUtf8] string ident,
        double value);

    [NativeExport("yrx_compiler_define_global_json")]
    public partial YaraXResultCode CompilerDefineGlobalJson(
        nint compiler,
        [NativeUtf8] string ident,
        [NativeUtf8] string value);

    [NativeExport("yrx_compiler_errors_json")]
    public partial YaraXResultCode CompilerErrorsJson(
        nint compiler,
        out nint buffer);

    [NativeExport("yrx_compiler_warnings_json")]
    public partial YaraXResultCode CompilerWarningsJson(
        nint compiler,
        out nint buffer);

    [NativeExport("yrx_compiler_build")]
    public partial nint CompilerBuild(nint compiler);

    [NativeExport("yrx_pattern_identifier")]
    public partial YaraXResultCode PatternIdentifier(
        nint pattern,
        out nint ident,
        out nuint length);

    [NativeExport("yrx_pattern_iter_matches")]
    public partial YaraXResultCode PatternIterMatches(
        nint pattern,
        nint callback,
        nint userData);

    [NativeExport("yrx_rule_identifier")]
    public partial YaraXResultCode RuleIdentifier(
        nint rule,
        out nint ident,
        out nuint length);

    [NativeExport("yrx_rule_namespace")]
    public partial YaraXResultCode RuleNamespace(
        nint rule,
        out nint @namespace,
        out nuint length);

    [NativeExport("yrx_rule_iter_metadata")]
    public partial YaraXResultCode RuleIterMetadata(
        nint rule,
        nint callback,
        nint userData);

    [NativeExport("yrx_rule_iter_patterns")]
    public partial YaraXResultCode RuleIterPatterns(
        nint rule,
        nint callback,
        nint userData);

    [NativeExport("yrx_rule_iter_tags")]
    public partial YaraXResultCode RuleIterTags(
        nint rule,
        nint callback,
        nint userData);

    [NativeExport("yrx_rules_iter")]
    public partial YaraXResultCode RulesIter(
        nint rules,
        nint callback,
        nint userData);

    [NativeExport("yrx_rules_count")]
    public partial int RulesCount(nint rules);

    [NativeExport("yrx_rules_iter_imports")]
    public partial YaraXResultCode RulesIterImports(
        nint rules,
        nint callback,
        nint userData);

    [NativeExport("yrx_rules_serialize")]
    public partial YaraXResultCode RulesSerialize(
        nint rules,
        out nint buffer);

    [NativeExport("yrx_rules_deserialize")]
    public partial YaraXResultCode RulesDeserialize(
        nint data,
        nuint length,
        out nint rules);

    [NativeExport("yrx_rules_destroy")]
    public partial void RulesDestroy(nint rules);

    [NativeExport("yrx_scanner_create")]
    public partial YaraXResultCode ScannerCreate(
        nint rules,
        out nint scanner);

    [NativeExport("yrx_scanner_destroy")]
    public partial void ScannerDestroy(nint scanner);

    [NativeExport("yrx_scanner_set_timeout")]
    public partial YaraXResultCode ScannerSetTimeout(
        nint scanner,
        ulong timeoutSeconds);

    [NativeExport("yrx_scanner_max_matches_per_pattern")]
    public partial YaraXResultCode ScannerMaxMatchesPerPattern(
        nint scanner,
        nuint maxMatches);

    [NativeExport("yrx_scanner_scan")]
    public partial YaraXResultCode ScannerScan(
        nint scanner,
        nint data,
        nuint length);

    [NativeExport("yrx_scanner_scan_file")]
    public partial YaraXResultCode ScannerScanFile(
        nint scanner,
        [NativeUtf8] string path);

    [NativeExport("yrx_scanner_scan_block")]
    public partial YaraXResultCode ScannerScanBlock(
        nint scanner,
        nuint baseOffset,
        nint data,
        nuint length);

    [NativeExport("yrx_scanner_finish")]
    public partial YaraXResultCode ScannerFinish(nint scanner);

    [NativeExport("yrx_scanner_on_matching_rule")]
    public partial YaraXResultCode ScannerOnMatchingRule(
        nint scanner,
        nint callback,
        nint userData);

    [NativeExport("yrx_scanner_set_module_output")]
    public partial YaraXResultCode ScannerSetModuleOutput(
        nint scanner,
        [NativeUtf8] string name,
        nint data,
        nuint length);

    [NativeExport("yrx_scanner_set_module_data")]
    public partial YaraXResultCode ScannerSetModuleData(
        nint scanner,
        nint nameUtf8,
        nint data,
        nuint length);

    [NativeExport("yrx_scanner_set_global_str")]
    public partial YaraXResultCode ScannerSetGlobalStr(
        nint scanner,
        [NativeUtf8] string ident,
        [NativeUtf8] string value);

    [NativeExport("yrx_scanner_set_global_int")]
    public partial YaraXResultCode ScannerSetGlobalInt(
        nint scanner,
        [NativeUtf8] string ident,
        long value);

    [NativeExport("yrx_scanner_set_global_float")]
    public partial YaraXResultCode ScannerSetGlobalFloat(
        nint scanner,
        [NativeUtf8] string ident,
        double value);

    [NativeExport("yrx_scanner_set_global_json")]
    public partial YaraXResultCode ScannerSetGlobalJson(
        nint scanner,
        [NativeUtf8] string ident,
        [NativeUtf8] string value);

    [NativeExport("yrx_scanner_on_console_log")]
    public partial YaraXResultCode ScannerOnConsoleLog(
        nint scanner,
        nint callback);

    [NativeExport("yrx_scanner_iter_slowest_rules")]
    public partial YaraXResultCode ScannerIterSlowestRules(
        nint scanner,
        nuint count,
        nint callback,
        nint userData);

    [NativeExport("yrx_scanner_clear_profiling_data")]
    public partial YaraXResultCode ScannerClearProfilingData(nint scanner);

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public YaraXResultCode CompilerDefineGlobalBool(
        nint compiler,
        string ident,
        bool value) =>
        CompilerDefineGlobalBoolNative(compiler, ident, value ? (byte)1 : (byte)0);

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public YaraXResultCode ScannerFastScan(
        nint scanner,
        bool enabled) =>
        ScannerFastScanNative(scanner, enabled ? (byte)1 : (byte)0);

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public YaraXResultCode ScannerSetGlobalBool(
        nint scanner,
        string ident,
        bool value) =>
        ScannerSetGlobalBoolNative(scanner, ident, value ? (byte)1 : (byte)0);

    public string? GetLastErrorMessage() =>
        NativeUtf8View.FromTrustedNullTerminated(LastError()).ToStringOrNull(throwOnInvalidBytes: false);

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public void ThrowIfFailed(
        YaraXResultCode result,
        string operation,
        IReadOnlyList<YaraXCompilerDiagnostic>? diagnostics = null)
    {
        if (result != YaraXResultCode.Success)
        {
            ThrowFailed(result, operation, diagnostics);
        }
    }

    public unsafe byte[] CopyBufferAndDestroy(nint bufferPtr)
    {
        if (bufferPtr == nint.Zero)
        {
            return [];
        }

        try
        {
            var nativeBuffer = Unsafe.ReadUnaligned<NativeYrxBuffer>((void*)bufferPtr);
            return ReadBytes(nativeBuffer.Data, nativeBuffer.Length);
        }
        finally
        {
            BufferDestroy(bufferPtr);
        }
    }

    public unsafe string CopyBufferUtf8StringAndDestroy(nint bufferPtr)
    {
        if (bufferPtr == nint.Zero)
        {
            return string.Empty;
        }

        try
        {
            var nativeBuffer = Unsafe.ReadUnaligned<NativeYrxBuffer>((void*)bufferPtr);
            return ReadUtf8Slice(nativeBuffer.Data, nativeBuffer.Length);
        }
        finally
        {
            BufferDestroy(bufferPtr);
        }
    }

    [DoesNotReturn]
    [MethodImpl(MethodImplOptions.NoInlining)]
    private void ThrowFailed(
        YaraXResultCode result,
        string operation,
        IReadOnlyList<YaraXCompilerDiagnostic>? diagnostics)
    {
        var nativeMessage = GetLastErrorMessage();
        var message = string.IsNullOrWhiteSpace(nativeMessage)
            ? $"YARA-X operation '{operation}' failed with status {result}."
            : $"YARA-X operation '{operation}' failed with status {result}: {nativeMessage}";

        if (result == YaraXResultCode.ScanTimeout)
        {
            throw new TimeoutException(message, new YaraXException(result, message, diagnostics));
        }

        if (result == YaraXResultCode.NotSupported)
        {
            throw new NotSupportedException(message, new YaraXException(result, message, diagnostics));
        }

        throw new YaraXException(result, message, diagnostics);
    }

    [NativeExport("yrx_compiler_define_global_bool")]
    private partial YaraXResultCode CompilerDefineGlobalBoolNative(
        nint compiler,
        [NativeUtf8] string ident,
        byte value);

    [NativeExport("yrx_scanner_fast_scan")]
    private partial YaraXResultCode ScannerFastScanNative(
        nint scanner,
        byte enabled);

    [NativeExport("yrx_scanner_set_global_bool")]
    private partial YaraXResultCode ScannerSetGlobalBoolNative(
        nint scanner,
        [NativeUtf8] string ident,
        byte value);
}
#pragma warning restore IDISP006
