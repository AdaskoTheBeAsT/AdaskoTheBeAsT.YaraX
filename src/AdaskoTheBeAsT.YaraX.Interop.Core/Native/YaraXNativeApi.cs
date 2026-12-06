using System;
using System.Collections.Generic;
using System.Diagnostics.CodeAnalysis;
using System.Runtime.InteropServices;
using System.Text;
using AdaskoTheBeAsT.Interop.Unmanaged;
using AdaskoTheBeAsT.YaraX.Contracts;

namespace AdaskoTheBeAsT.YaraX.Interop.Native;

#pragma warning disable IDISP006 // Process-pinned native library retained in PinnedLibraryCache because YARA-X embeds a process-wide wasmtime engine.
internal sealed class YaraXNativeApi
{
    [SuppressMessage(
        "Design",
        "MA0051:Method is too long",
        Justification = "Constructor resolves all 55 native C API function pointers from the loaded library.")]
    [SuppressMessage(
        "Security",
        "S6640:Make sure that using \"unsafe\" is safe here",
        Justification = "Resolves the Cdecl scan function from the process-pinned native library.")]
    public unsafe YaraXNativeApi(
        UnmanagedLibrary library,
        string loadedPath)
    {
        ArgumentNullException.ThrowIfNull(library);
        ArgumentException.ThrowIfNullOrWhiteSpace(loadedPath);

        Library = library;
        LoadedPath = loadedPath;

        LastError = library.GetRequiredUnmanagedFunction<YrxLastErrorDelegate>("yrx_last_error");
        BufferDestroy = library.GetRequiredUnmanagedFunction<YrxBufferDestroyDelegate>("yrx_buffer_destroy");
        Compile = library.GetRequiredUnmanagedFunction<YrxCompileDelegate>("yrx_compile");
        FinalizeEngine = library.GetUnmanagedFunction<YrxFinalizeDelegate>("yrx_finalize");

        CompilerCreate = library.GetRequiredUnmanagedFunction<YrxCompilerCreateDelegate>("yrx_compiler_create");
        CompilerDestroy = library.GetRequiredUnmanagedFunction<YrxCompilerDestroyDelegate>("yrx_compiler_destroy");
        CompilerAddSource =
            library.GetRequiredUnmanagedFunction<YrxCompilerAddSourceDelegate>("yrx_compiler_add_source");
        CompilerAddSourceWithOrigin = library.GetRequiredUnmanagedFunction<YrxCompilerAddSourceWithOriginDelegate>(
            "yrx_compiler_add_source_with_origin");
        CompilerAddIncludeDir = library.GetRequiredUnmanagedFunction<YrxCompilerAddIncludeDirDelegate>(
            "yrx_compiler_add_include_dir");
        CompilerIgnoreModule = library.GetRequiredUnmanagedFunction<YrxCompilerIgnoreModuleDelegate>(
            "yrx_compiler_ignore_module");
        CompilerMaxWarnings = library.GetRequiredUnmanagedFunction<YrxCompilerMaxWarningsDelegate>(
            "yrx_compiler_max_warnings");
        CompilerEnableFeature = library.GetRequiredUnmanagedFunction<YrxCompilerEnableFeatureDelegate>(
            "yrx_compiler_enable_feature");
        CompilerBanModule =
            library.GetRequiredUnmanagedFunction<YrxCompilerBanModuleDelegate>("yrx_compiler_ban_module");
        CompilerNewNamespace = library.GetRequiredUnmanagedFunction<YrxCompilerNewNamespaceDelegate>(
            "yrx_compiler_new_namespace");
        CompilerDefineGlobalStr = library.GetRequiredUnmanagedFunction<YrxCompilerDefineGlobalStrDelegate>(
            "yrx_compiler_define_global_str");
        CompilerDefineGlobalBool = library.GetRequiredUnmanagedFunction<YrxCompilerDefineGlobalBoolDelegate>(
            "yrx_compiler_define_global_bool");
        CompilerDefineGlobalInt = library.GetRequiredUnmanagedFunction<YrxCompilerDefineGlobalIntDelegate>(
            "yrx_compiler_define_global_int");
        CompilerDefineGlobalFloat = library.GetRequiredUnmanagedFunction<YrxCompilerDefineGlobalFloatDelegate>(
            "yrx_compiler_define_global_float");
        CompilerDefineGlobalJson = library.GetRequiredUnmanagedFunction<YrxCompilerDefineGlobalJsonDelegate>(
            "yrx_compiler_define_global_json");
        CompilerErrorsJson = library.GetRequiredUnmanagedFunction<YrxCompilerErrorsJsonDelegate>(
            "yrx_compiler_errors_json");
        CompilerWarningsJson = library.GetRequiredUnmanagedFunction<YrxCompilerWarningsJsonDelegate>(
            "yrx_compiler_warnings_json");
        CompilerBuild = library.GetRequiredUnmanagedFunction<YrxCompilerBuildDelegate>("yrx_compiler_build");

        PatternIdentifier =
            library.GetRequiredUnmanagedFunction<YrxPatternIdentifierDelegate>("yrx_pattern_identifier");
        PatternIterMatches = library.GetRequiredUnmanagedFunction<YrxPatternIterMatchesDelegate>(
            "yrx_pattern_iter_matches");

        RuleIdentifier = library.GetRequiredUnmanagedFunction<YrxRuleIdentifierDelegate>("yrx_rule_identifier");
        RuleNamespace = library.GetRequiredUnmanagedFunction<YrxRuleNamespaceDelegate>("yrx_rule_namespace");
        RuleIterMetadata = library.GetRequiredUnmanagedFunction<YrxRuleIterMetadataDelegate>("yrx_rule_iter_metadata");
        RuleIterPatterns = library.GetRequiredUnmanagedFunction<YrxRuleIterPatternsDelegate>("yrx_rule_iter_patterns");
        RuleIterTags = library.GetRequiredUnmanagedFunction<YrxRuleIterTagsDelegate>("yrx_rule_iter_tags");

        RulesIter = library.GetRequiredUnmanagedFunction<YrxRulesIterDelegate>("yrx_rules_iter");
        RulesCount = library.GetRequiredUnmanagedFunction<YrxRulesCountDelegate>("yrx_rules_count");
        RulesSerialize = library.GetRequiredUnmanagedFunction<YrxRulesSerializeDelegate>("yrx_rules_serialize");
        RulesDeserialize = library.GetRequiredUnmanagedFunction<YrxRulesDeserializeDelegate>("yrx_rules_deserialize");
        RulesIterImports = library.GetRequiredUnmanagedFunction<YrxRulesIterImportsDelegate>("yrx_rules_iter_imports");
        RulesDestroy = library.GetRequiredUnmanagedFunction<YrxRulesDestroyDelegate>("yrx_rules_destroy");

        ScannerCreate = library.GetRequiredUnmanagedFunction<YrxScannerCreateDelegate>("yrx_scanner_create");
        ScannerDestroy = library.GetRequiredUnmanagedFunction<YrxScannerDestroyDelegate>("yrx_scanner_destroy");
        ScannerSetTimeout =
            library.GetRequiredUnmanagedFunction<YrxScannerSetTimeoutDelegate>("yrx_scanner_set_timeout");
        ScannerFastScan = library.GetRequiredUnmanagedFunction<YrxScannerFastScanDelegate>("yrx_scanner_fast_scan");
        ScannerMaxMatchesPerPattern = library.GetRequiredUnmanagedFunction<YrxScannerMaxMatchesPerPatternDelegate>(
            "yrx_scanner_max_matches_per_pattern");
        ScannerScan =
            (delegate* unmanaged[Cdecl]<nint, nint, nuint, YaraXResultCode>)library.GetRequiredExport(
                "yrx_scanner_scan");
        ScannerScanFile = library.GetRequiredUnmanagedFunction<YrxScannerScanFileDelegate>("yrx_scanner_scan_file");
        ScannerScanBlock = library.GetRequiredUnmanagedFunction<YrxScannerScanBlockDelegate>("yrx_scanner_scan_block");
        ScannerFinish = library.GetRequiredUnmanagedFunction<YrxScannerFinishDelegate>("yrx_scanner_finish");
        ScannerOnMatchingRule = library.GetRequiredUnmanagedFunction<YrxScannerOnMatchingRuleDelegate>(
            "yrx_scanner_on_matching_rule");
        ScannerSetModuleOutput = library.GetRequiredUnmanagedFunction<YrxScannerSetModuleOutputDelegate>(
            "yrx_scanner_set_module_output");
        ScannerSetModuleData = library.GetRequiredUnmanagedFunction<YrxScannerSetModuleDataDelegate>(
            "yrx_scanner_set_module_data");
        ScannerSetGlobalStr = library.GetRequiredUnmanagedFunction<YrxScannerSetGlobalStrDelegate>(
            "yrx_scanner_set_global_str");
        ScannerSetGlobalBool = library.GetRequiredUnmanagedFunction<YrxScannerSetGlobalBoolDelegate>(
            "yrx_scanner_set_global_bool");
        ScannerSetGlobalInt = library.GetRequiredUnmanagedFunction<YrxScannerSetGlobalIntDelegate>(
            "yrx_scanner_set_global_int");
        ScannerSetGlobalFloat = library.GetRequiredUnmanagedFunction<YrxScannerSetGlobalFloatDelegate>(
            "yrx_scanner_set_global_float");
        ScannerSetGlobalJson = library.GetRequiredUnmanagedFunction<YrxScannerSetGlobalJsonDelegate>(
            "yrx_scanner_set_global_json");
        ScannerOnConsoleLog = library.GetRequiredUnmanagedFunction<YrxScannerOnConsoleLogDelegate>(
            "yrx_scanner_on_console_log");
        ScannerIterSlowestRules = library.GetRequiredUnmanagedFunction<YrxScannerIterSlowestRulesDelegate>(
            "yrx_scanner_iter_slowest_rules");
        ScannerClearProfilingData = library.GetRequiredUnmanagedFunction<YrxScannerClearProfilingDataDelegate>(
            "yrx_scanner_clear_profiling_data");
    }

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate nint YrxLastErrorDelegate();

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate void YrxBufferDestroyDelegate(nint buffer);

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate YaraXResultCode YrxCompileDelegate(
        [MarshalAs(UnmanagedType.LPUTF8Str)] string src,
        out nint rules);

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate void YrxFinalizeDelegate();

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate YaraXResultCode YrxCompilerCreateDelegate(
        uint flags,
        out nint compiler);

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate void YrxCompilerDestroyDelegate(nint compiler);

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate YaraXResultCode YrxCompilerAddSourceDelegate(
        nint compiler,
        [MarshalAs(UnmanagedType.LPUTF8Str)] string src);

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate YaraXResultCode YrxCompilerAddSourceWithOriginDelegate(
        nint compiler,
        [MarshalAs(UnmanagedType.LPUTF8Str)] string src,
        [MarshalAs(UnmanagedType.LPUTF8Str)] string? origin);

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate YaraXResultCode YrxCompilerAddIncludeDirDelegate(
        nint compiler,
        [MarshalAs(UnmanagedType.LPUTF8Str)] string dir);

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate YaraXResultCode YrxCompilerIgnoreModuleDelegate(
        nint compiler,
        [MarshalAs(UnmanagedType.LPUTF8Str)] string module);

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate YaraXResultCode YrxCompilerMaxWarningsDelegate(
        nint compiler,
        nuint maxWarnings);

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate YaraXResultCode YrxCompilerEnableFeatureDelegate(
        nint compiler,
        [MarshalAs(UnmanagedType.LPUTF8Str)] string feature);

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate YaraXResultCode YrxCompilerBanModuleDelegate(
        nint compiler,
        [MarshalAs(UnmanagedType.LPUTF8Str)] string module,
        [MarshalAs(UnmanagedType.LPUTF8Str)] string errorTitle,
        [MarshalAs(UnmanagedType.LPUTF8Str)] string errorMessage);

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate YaraXResultCode YrxCompilerNewNamespaceDelegate(
        nint compiler,
        [MarshalAs(UnmanagedType.LPUTF8Str)] string @namespace);

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate YaraXResultCode YrxCompilerDefineGlobalStrDelegate(
        nint compiler,
        [MarshalAs(UnmanagedType.LPUTF8Str)] string ident,
        [MarshalAs(UnmanagedType.LPUTF8Str)] string value);

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate YaraXResultCode YrxCompilerDefineGlobalBoolDelegate(
        nint compiler,
        [MarshalAs(UnmanagedType.LPUTF8Str)] string ident,
        [MarshalAs(UnmanagedType.I1)] bool value);

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate YaraXResultCode YrxCompilerDefineGlobalIntDelegate(
        nint compiler,
        [MarshalAs(UnmanagedType.LPUTF8Str)] string ident,
        long value);

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate YaraXResultCode YrxCompilerDefineGlobalFloatDelegate(
        nint compiler,
        [MarshalAs(UnmanagedType.LPUTF8Str)] string ident,
        double value);

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate YaraXResultCode YrxCompilerDefineGlobalJsonDelegate(
        nint compiler,
        [MarshalAs(UnmanagedType.LPUTF8Str)] string ident,
        [MarshalAs(UnmanagedType.LPUTF8Str)] string value);

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate YaraXResultCode YrxCompilerErrorsJsonDelegate(
        nint compiler,
        out nint buffer);

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate YaraXResultCode YrxCompilerWarningsJsonDelegate(
        nint compiler,
        out nint buffer);

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate nint YrxCompilerBuildDelegate(nint compiler);

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate YaraXResultCode YrxPatternIdentifierDelegate(
        nint pattern,
        out nint ident,
        out nuint length);

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate YaraXResultCode YrxPatternIterMatchesDelegate(
        nint pattern,
        nint callback,
        nint userData);

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate YaraXResultCode YrxRuleIdentifierDelegate(
        nint rule,
        out nint ident,
        out nuint length);

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate YaraXResultCode YrxRuleNamespaceDelegate(
        nint rule,
        out nint @namespace,
        out nuint length);

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate YaraXResultCode YrxRuleIterMetadataDelegate(
        nint rule,
        nint callback,
        nint userData);

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate YaraXResultCode YrxRuleIterPatternsDelegate(
        nint rule,
        nint callback,
        nint userData);

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate YaraXResultCode YrxRuleIterTagsDelegate(
        nint rule,
        nint callback,
        nint userData);

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate YaraXResultCode YrxRulesIterDelegate(
        nint rules,
        nint callback,
        nint userData);

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate int YrxRulesCountDelegate(nint rules);

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate YaraXResultCode YrxRulesSerializeDelegate(
        nint rules,
        out nint buffer);

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate YaraXResultCode YrxRulesDeserializeDelegate(
        nint data,
        nuint length,
        out nint rules);

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate YaraXResultCode YrxRulesIterImportsDelegate(
        nint rules,
        nint callback,
        nint userData);

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate void YrxRulesDestroyDelegate(nint rules);

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate YaraXResultCode YrxScannerCreateDelegate(
        nint rules,
        out nint scanner);

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate void YrxScannerDestroyDelegate(nint scanner);

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate YaraXResultCode YrxScannerSetTimeoutDelegate(
        nint scanner,
        ulong timeoutSeconds);

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate YaraXResultCode YrxScannerFastScanDelegate(
        nint scanner,
        [MarshalAs(UnmanagedType.I1)] bool enabled);

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate YaraXResultCode YrxScannerMaxMatchesPerPatternDelegate(
        nint scanner,
        nuint maxMatches);

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate YaraXResultCode YrxScannerScanFileDelegate(
        nint scanner,
        [MarshalAs(UnmanagedType.LPUTF8Str)] string path);

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate YaraXResultCode YrxScannerScanBlockDelegate(
        nint scanner,
        nuint baseOffset,
        nint data,
        nuint length);

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate YaraXResultCode YrxScannerFinishDelegate(nint scanner);

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate YaraXResultCode YrxScannerOnMatchingRuleDelegate(
        nint scanner,
        nint callback,
        nint userData);

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate YaraXResultCode YrxScannerSetModuleOutputDelegate(
        nint scanner,
        [MarshalAs(UnmanagedType.LPUTF8Str)] string name,
        nint data,
        nuint length);

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate YaraXResultCode YrxScannerSetModuleDataDelegate(
        nint scanner,
        nint nameUtf8,
        nint data,
        nuint length);

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate YaraXResultCode YrxScannerSetGlobalStrDelegate(
        nint scanner,
        [MarshalAs(UnmanagedType.LPUTF8Str)] string ident,
        [MarshalAs(UnmanagedType.LPUTF8Str)] string value);

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate YaraXResultCode YrxScannerSetGlobalBoolDelegate(
        nint scanner,
        [MarshalAs(UnmanagedType.LPUTF8Str)] string ident,
        [MarshalAs(UnmanagedType.I1)] bool value);

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate YaraXResultCode YrxScannerSetGlobalIntDelegate(
        nint scanner,
        [MarshalAs(UnmanagedType.LPUTF8Str)] string ident,
        long value);

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate YaraXResultCode YrxScannerSetGlobalFloatDelegate(
        nint scanner,
        [MarshalAs(UnmanagedType.LPUTF8Str)] string ident,
        double value);

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate YaraXResultCode YrxScannerSetGlobalJsonDelegate(
        nint scanner,
        [MarshalAs(UnmanagedType.LPUTF8Str)] string ident,
        [MarshalAs(UnmanagedType.LPUTF8Str)] string value);

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate YaraXResultCode YrxScannerOnConsoleLogDelegate(
        nint scanner,
        nint callback);

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate YaraXResultCode YrxScannerIterSlowestRulesDelegate(
        nint scanner,
        nuint count,
        nint callback,
        nint userData);

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate YaraXResultCode YrxScannerClearProfilingDataDelegate(nint scanner);

    public string LoadedPath { get; }

    public UnmanagedLibrary Library { get; }

    public YrxLastErrorDelegate LastError { get; }

    public YrxBufferDestroyDelegate BufferDestroy { get; }

    public YrxCompileDelegate Compile { get; }

    public YrxFinalizeDelegate? FinalizeEngine { get; }

    public YrxCompilerCreateDelegate CompilerCreate { get; }

    public YrxCompilerDestroyDelegate CompilerDestroy { get; }

    public YrxCompilerAddSourceDelegate CompilerAddSource { get; }

    public YrxCompilerAddSourceWithOriginDelegate CompilerAddSourceWithOrigin { get; }

    public YrxCompilerAddIncludeDirDelegate CompilerAddIncludeDir { get; }

    public YrxCompilerIgnoreModuleDelegate CompilerIgnoreModule { get; }

    public YrxCompilerMaxWarningsDelegate CompilerMaxWarnings { get; }

    public YrxCompilerEnableFeatureDelegate CompilerEnableFeature { get; }

    public YrxCompilerBanModuleDelegate CompilerBanModule { get; }

    public YrxCompilerNewNamespaceDelegate CompilerNewNamespace { get; }

    public YrxCompilerDefineGlobalStrDelegate CompilerDefineGlobalStr { get; }

    public YrxCompilerDefineGlobalBoolDelegate CompilerDefineGlobalBool { get; }

    public YrxCompilerDefineGlobalIntDelegate CompilerDefineGlobalInt { get; }

    public YrxCompilerDefineGlobalFloatDelegate CompilerDefineGlobalFloat { get; }

    public YrxCompilerDefineGlobalJsonDelegate CompilerDefineGlobalJson { get; }

    public YrxCompilerErrorsJsonDelegate CompilerErrorsJson { get; }

    public YrxCompilerWarningsJsonDelegate CompilerWarningsJson { get; }

    public YrxCompilerBuildDelegate CompilerBuild { get; }

    public YrxPatternIdentifierDelegate PatternIdentifier { get; }

    public YrxPatternIterMatchesDelegate PatternIterMatches { get; }

    public YrxRuleIdentifierDelegate RuleIdentifier { get; }

    public YrxRuleNamespaceDelegate RuleNamespace { get; }

    public YrxRuleIterMetadataDelegate RuleIterMetadata { get; }

    public YrxRuleIterPatternsDelegate RuleIterPatterns { get; }

    public YrxRuleIterTagsDelegate RuleIterTags { get; }

    public YrxRulesIterDelegate RulesIter { get; }

    public YrxRulesCountDelegate RulesCount { get; }

    public YrxRulesSerializeDelegate RulesSerialize { get; }

    public YrxRulesDeserializeDelegate RulesDeserialize { get; }

    public YrxRulesIterImportsDelegate RulesIterImports { get; }

    public YrxRulesDestroyDelegate RulesDestroy { get; }

    public YrxScannerCreateDelegate ScannerCreate { get; }

    public YrxScannerDestroyDelegate ScannerDestroy { get; }

    public YrxScannerSetTimeoutDelegate ScannerSetTimeout { get; }

    public YrxScannerFastScanDelegate ScannerFastScan { get; }

    public YrxScannerMaxMatchesPerPatternDelegate ScannerMaxMatchesPerPattern { get; }

    [SuppressMessage(
        "Security",
        "S6640:Make sure that using \"unsafe\" is safe here",
        Justification = "References the Cdecl scan function in the process-pinned native library.")]
    public unsafe delegate* unmanaged[Cdecl]<nint, nint, nuint, YaraXResultCode> ScannerScan { get; }

    public YrxScannerScanFileDelegate ScannerScanFile { get; }

    public YrxScannerScanBlockDelegate ScannerScanBlock { get; }

    public YrxScannerFinishDelegate ScannerFinish { get; }

    public YrxScannerOnMatchingRuleDelegate ScannerOnMatchingRule { get; }

    public YrxScannerSetModuleOutputDelegate ScannerSetModuleOutput { get; }

    public YrxScannerSetModuleDataDelegate ScannerSetModuleData { get; }

    public YrxScannerSetGlobalStrDelegate ScannerSetGlobalStr { get; }

    public YrxScannerSetGlobalBoolDelegate ScannerSetGlobalBool { get; }

    public YrxScannerSetGlobalIntDelegate ScannerSetGlobalInt { get; }

    public YrxScannerSetGlobalFloatDelegate ScannerSetGlobalFloat { get; }

    public YrxScannerSetGlobalJsonDelegate ScannerSetGlobalJson { get; }

    public YrxScannerOnConsoleLogDelegate ScannerOnConsoleLog { get; }

    public YrxScannerIterSlowestRulesDelegate ScannerIterSlowestRules { get; }

    public YrxScannerClearProfilingDataDelegate ScannerClearProfilingData { get; }

    public static void ValidateNoEmbeddedNull(
        string value,
        string paramName)
    {
        if (value.Contains('\0', StringComparison.Ordinal))
        {
            throw new ArgumentException("Value cannot contain embedded null characters.", paramName);
        }
    }

    [SuppressMessage(
        "Security",
        "S6640:Make sure that using \"unsafe\" is safe here",
        Justification = "Reads UTF-8 string bytes directly from length-bounded native YARA-X buffer.")]
    public static unsafe string ReadUtf8Slice(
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

        return Encoding.UTF8.GetString((byte*)ptr, (int)length);
    }

    [SuppressMessage(
        "Security",
        "S6640:Make sure that using \"unsafe\" is safe here",
        Justification = "Copies length-bounded native YARA-X buffer into a managed byte array.")]
    public static unsafe byte[] ReadBytes(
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

        var result = new byte[(int)length];
        new ReadOnlySpan<byte>((void*)ptr, (int)length).CopyTo(result);
        return result;
    }

    public string? GetLastErrorMessage()
    {
        var ptr = LastError?.Invoke() ?? nint.Zero;
        return ptr == nint.Zero ? null : Marshal.PtrToStringUTF8(ptr);
    }

    public void ThrowIfFailed(
        YaraXResultCode result,
        string operation,
        IReadOnlyList<YaraXCompilerDiagnostic>? diagnostics = null)
    {
        if (result == YaraXResultCode.Success)
        {
            return;
        }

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

    public byte[] CopyBufferAndDestroy(nint bufferPtr)
    {
        if (bufferPtr == nint.Zero)
        {
            return [];
        }

        try
        {
            var nativeBuffer = Marshal.PtrToStructure<NativeYrxBuffer>(bufferPtr);
            return ReadBytes(nativeBuffer.Data, nativeBuffer.Length);
        }
        finally
        {
            BufferDestroy?.Invoke(bufferPtr);
        }
    }

    public string CopyBufferUtf8StringAndDestroy(nint bufferPtr)
    {
        if (bufferPtr == nint.Zero)
        {
            return string.Empty;
        }

        try
        {
            var nativeBuffer = Marshal.PtrToStructure<NativeYrxBuffer>(bufferPtr);
            return ReadUtf8Slice(nativeBuffer.Data, nativeBuffer.Length);
        }
        finally
        {
            BufferDestroy?.Invoke(bufferPtr);
        }
    }
}
#pragma warning restore IDISP006
