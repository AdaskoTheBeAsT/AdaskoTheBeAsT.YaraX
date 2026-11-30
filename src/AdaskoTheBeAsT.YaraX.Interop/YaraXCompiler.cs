using System;
using System.Collections.Generic;
using System.Diagnostics.CodeAnalysis;
using System.IO;
using System.Linq;
using System.Text.Json;
using AdaskoTheBeAsT.Interop.Unmanaged;
using AdaskoTheBeAsT.YaraX.Contracts;
using AdaskoTheBeAsT.YaraX.Interop.Native;

namespace AdaskoTheBeAsT.YaraX.Interop;

public sealed class YaraXCompiler : IDisposable
{
    private readonly YaraXNativeApi _api;
    private readonly YaraXCompilerHandle _handle;
    private bool _disposed;

    public YaraXCompiler(
        YaraXCompilerFlags flags = YaraXCompilerFlags.None,
        string? libraryPath = null)
    {
        _api = YaraXNativeLibrary.GetApi(libraryPath);
        using var guard = NativeExecutionGuard.EnterScope();
        var result = _api.CompilerCreate((uint)flags, out var ptr);
        _api.ThrowIfFailed(result, "yrx_compiler_create");
        if (ptr == nint.Zero)
        {
            throw new YaraXException(YaraXResultCode.InvalidArgument, "yrx_compiler_create returned a null handle.");
        }

        _handle = new YaraXCompilerHandle(_api, ptr);
    }

    public YaraXCompiler AddSource(
        string source,
        string? origin = null)
    {
        ArgumentNullException.ThrowIfNull(source);
        YaraXNativeApi.ValidateNoEmbeddedNull(source, nameof(source));
        if (origin is not null)
        {
            YaraXNativeApi.ValidateNoEmbeddedNull(origin, nameof(origin));
        }

        ThrowIfDisposed();

        using var guard = NativeExecutionGuard.EnterScope();
        var result = origin is null
            ? _api.CompilerAddSource(_handle.RawHandle, source)
            : _api.CompilerAddSourceWithOrigin(_handle.RawHandle, source, origin);

        if (result != YaraXResultCode.Success)
        {
            var lastError = _api.GetLastErrorMessage();
            var diagnostics = TryGetErrorDiagnostics();
            var message = string.IsNullOrWhiteSpace(lastError)
                ? $"YARA-X compilation failed with status {result}."
                : lastError;
            throw new YaraXException(result, message, diagnostics);
        }

        return this;
    }

    [SuppressMessage(
        "Security",
        "SCS0018:Potential Path Traversal vulnerability",
        Justification = "Caller supplies YARA rule file path explicitly.")]
    [SuppressMessage(
        "Security",
        "SEC0116:Unvalidated file paths are passed to a file write API",
        Justification = "Caller supplies YARA rule file path explicitly.")]
    public YaraXCompiler AddSourceFile(string filePath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(filePath);
        ThrowIfDisposed();

        var fullPath = Path.GetFullPath(filePath);
        var source = File.ReadAllText(fullPath);
        if (source.Length > 0
            && source[0] == '\uFEFF')
        {
            source = source[1..];
        }

        return AddSource(source, fullPath);
    }

    [SuppressMessage(
        "Security",
        "SCS0018:Potential Path Traversal vulnerability",
        Justification = "Caller supplies YARA rule directory path explicitly.")]
    public YaraXCompiler AddSourceDirectory(
        string directoryPath,
        bool recursive = true)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(directoryPath);
        ThrowIfDisposed();

        var fullPath = Path.GetFullPath(directoryPath);
        if (!Directory.Exists(fullPath))
        {
            throw new DirectoryNotFoundException($"YARA rules directory '{fullPath}' does not exist.");
        }

        var searchOption = recursive ? SearchOption.AllDirectories : SearchOption.TopDirectoryOnly;
        var ruleFiles = Directory.EnumerateFiles(fullPath, "*.*", searchOption)
            .Where(path =>
                path.EndsWith(".yar", StringComparison.OrdinalIgnoreCase)
                || path.EndsWith(".yara", StringComparison.OrdinalIgnoreCase))
            .OrderBy(path => path, StringComparer.OrdinalIgnoreCase);

        foreach (var file in ruleFiles)
        {
            AddSourceFile(file);
        }

        return this;
    }

    public YaraXCompiler AddIncludeDirectory(string directoryPath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(directoryPath);
        YaraXNativeApi.ValidateNoEmbeddedNull(directoryPath, nameof(directoryPath));
        ThrowIfDisposed();

        using var guard = NativeExecutionGuard.EnterScope();
        var result = _api.CompilerAddIncludeDir(_handle.RawHandle, directoryPath);
        _api.ThrowIfFailed(result, "yrx_compiler_add_include_dir");
        return this;
    }

    public YaraXCompiler IgnoreModule(string moduleName)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(moduleName);
        YaraXNativeApi.ValidateNoEmbeddedNull(moduleName, nameof(moduleName));
        ThrowIfDisposed();

        using var guard = NativeExecutionGuard.EnterScope();
        var result = _api.CompilerIgnoreModule(_handle.RawHandle, moduleName);
        _api.ThrowIfFailed(result, "yrx_compiler_ignore_module");
        return this;
    }

    public YaraXCompiler BanModule(
        string moduleName,
        string errorTitle,
        string errorMessage)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(moduleName);
        ArgumentNullException.ThrowIfNull(errorTitle);
        ArgumentNullException.ThrowIfNull(errorMessage);
        YaraXNativeApi.ValidateNoEmbeddedNull(moduleName, nameof(moduleName));
        YaraXNativeApi.ValidateNoEmbeddedNull(errorTitle, nameof(errorTitle));
        YaraXNativeApi.ValidateNoEmbeddedNull(errorMessage, nameof(errorMessage));
        ThrowIfDisposed();

        using var guard = NativeExecutionGuard.EnterScope();
        var result = _api.CompilerBanModule(_handle.RawHandle, moduleName, errorTitle, errorMessage);
        _api.ThrowIfFailed(result, "yrx_compiler_ban_module");
        return this;
    }

    public YaraXCompiler SetMaxWarnings(int maxWarnings)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(maxWarnings);
        ThrowIfDisposed();

        using var guard = NativeExecutionGuard.EnterScope();
        var result = _api.CompilerMaxWarnings(_handle.RawHandle, (nuint)maxWarnings);
        _api.ThrowIfFailed(result, "yrx_compiler_max_warnings");
        return this;
    }

    public YaraXCompiler EnableFeature(string feature)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(feature);
        YaraXNativeApi.ValidateNoEmbeddedNull(feature, nameof(feature));
        ThrowIfDisposed();

        using var guard = NativeExecutionGuard.EnterScope();
        var result = _api.CompilerEnableFeature(_handle.RawHandle, feature);
        _api.ThrowIfFailed(result, "yrx_compiler_enable_feature");
        return this;
    }

    public YaraXCompiler NewNamespace(string @namespace)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(@namespace);
        YaraXNativeApi.ValidateNoEmbeddedNull(@namespace, nameof(@namespace));
        ThrowIfDisposed();

        using var guard = NativeExecutionGuard.EnterScope();
        var result = _api.CompilerNewNamespace(_handle.RawHandle, @namespace);
        _api.ThrowIfFailed(result, "yrx_compiler_new_namespace");
        return this;
    }

    public YaraXCompiler DefineGlobal(
        string identifier,
        string value)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(identifier);
        ArgumentNullException.ThrowIfNull(value);
        YaraXNativeApi.ValidateNoEmbeddedNull(identifier, nameof(identifier));
        YaraXNativeApi.ValidateNoEmbeddedNull(value, nameof(value));
        ThrowIfDisposed();

        using var guard = NativeExecutionGuard.EnterScope();
        var result = _api.CompilerDefineGlobalStr(_handle.RawHandle, identifier, value);
        _api.ThrowIfFailed(result, "yrx_compiler_define_global_str");
        return this;
    }

    public YaraXCompiler DefineGlobal(
        string identifier,
        bool value)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(identifier);
        YaraXNativeApi.ValidateNoEmbeddedNull(identifier, nameof(identifier));
        ThrowIfDisposed();

        using var guard = NativeExecutionGuard.EnterScope();
        var result = _api.CompilerDefineGlobalBool(_handle.RawHandle, identifier, value);
        _api.ThrowIfFailed(result, "yrx_compiler_define_global_bool");
        return this;
    }

    public YaraXCompiler DefineGlobal(
        string identifier,
        long value)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(identifier);
        YaraXNativeApi.ValidateNoEmbeddedNull(identifier, nameof(identifier));
        ThrowIfDisposed();

        using var guard = NativeExecutionGuard.EnterScope();
        var result = _api.CompilerDefineGlobalInt(_handle.RawHandle, identifier, value);
        _api.ThrowIfFailed(result, "yrx_compiler_define_global_int");
        return this;
    }

    public YaraXCompiler DefineGlobal(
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
        var result = _api.CompilerDefineGlobalFloat(_handle.RawHandle, identifier, value);
        _api.ThrowIfFailed(result, "yrx_compiler_define_global_float");
        return this;
    }

    public YaraXCompiler DefineGlobalJson(
        string identifier,
        string jsonValue)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(identifier);
        ArgumentException.ThrowIfNullOrWhiteSpace(jsonValue);
        YaraXNativeApi.ValidateNoEmbeddedNull(identifier, nameof(identifier));
        YaraXNativeApi.ValidateNoEmbeddedNull(jsonValue, nameof(jsonValue));
        ThrowIfDisposed();

        using var guard = NativeExecutionGuard.EnterScope();
        var result = _api.CompilerDefineGlobalJson(_handle.RawHandle, identifier, jsonValue);
        _api.ThrowIfFailed(result, "yrx_compiler_define_global_json");
        return this;
    }

    public string GetErrorsJson()
    {
        ThrowIfDisposed();
        using var guard = NativeExecutionGuard.EnterScope();
        var result = _api.CompilerErrorsJson(_handle.RawHandle, out var bufferPtr);
        _api.ThrowIfFailed(result, "yrx_compiler_errors_json");
        return _api.CopyBufferUtf8StringAndDestroy(bufferPtr);
    }

    public IReadOnlyList<YaraXCompilerDiagnostic> GetErrors() => ParseDiagnostics(GetErrorsJson());

    public string GetWarningsJson()
    {
        ThrowIfDisposed();
        using var guard = NativeExecutionGuard.EnterScope();
        var result = _api.CompilerWarningsJson(_handle.RawHandle, out var bufferPtr);
        _api.ThrowIfFailed(result, "yrx_compiler_warnings_json");
        return _api.CopyBufferUtf8StringAndDestroy(bufferPtr);
    }

    public IReadOnlyList<YaraXCompilerDiagnostic> GetWarnings() => ParseDiagnostics(GetWarningsJson());

    public YaraXRules Build()
    {
        ThrowIfDisposed();
        using var guard = NativeExecutionGuard.EnterScope();
        var rulesPtr = _api.CompilerBuild(_handle.RawHandle);
        if (rulesPtr == nint.Zero)
        {
            throw new YaraXException(
                YaraXResultCode.SyntaxError,
                _api.GetLastErrorMessage() ?? "yrx_compiler_build returned a null rules handle.");
        }

        return new YaraXRules(_api, new YaraXRulesHandle(_api, rulesPtr));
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

    private static IReadOnlyList<YaraXCompilerDiagnostic> ParseDiagnostics(string json)
    {
        if (string.IsNullOrWhiteSpace(json))
        {
            return [];
        }

        return JsonSerializer.Deserialize(
                   json,
                   YaraXJsonSerializerContext.Default.ListYaraXCompilerDiagnostic)
               ?? [];
    }

    private IReadOnlyList<YaraXCompilerDiagnostic> TryGetErrorDiagnostics()
    {
        var result = _api.CompilerErrorsJson(_handle.RawHandle, out var bufferPtr);
        if (result != YaraXResultCode.Success
            || bufferPtr == nint.Zero)
        {
            return [];
        }

        var json = _api.CopyBufferUtf8StringAndDestroy(bufferPtr);
        try
        {
            return ParseDiagnostics(json);
        }
        catch (JsonException)
        {
            return [];
        }
    }

    private void ThrowIfDisposed()
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
    }
}
