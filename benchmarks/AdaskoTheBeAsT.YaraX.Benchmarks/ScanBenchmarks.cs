using System;
using System.Collections.Generic;
using System.Diagnostics.CodeAnalysis;
using System.Globalization;
using System.IO;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Threading;
using AdaskoTheBeAsT.YaraX.Interop;
using BenchmarkDotNet.Attributes;
using BenchmarkDotNet.Configs;
using DefenceTechSecurity.Yarax;
using Sharp = YaraXSharp;

namespace AdaskoTheBeAsT.YaraX.Benchmarks;

#pragma warning disable IDISP003 // BenchmarkDotNet calls one setup once per child process, then disposes it.
[MemoryDiagnoser]
[CategoriesColumn]
[GroupBenchmarksBy(BenchmarkLogicalGroupRule.ByCategory)]
public class ScanBenchmarks : IDisposable
{
    private static readonly Lock NativeResolverLock = new();
    private static readonly Dictionary<Assembly, (string Path, nint Handle)> NativeResolvers = [];

    private YaraXRules? _adaskoRules;
    private YaraXScanner? _adasko;
    private YaraxRulesHandle? _defenceRules;
    private YaraxScanner? _defence;
    private Sharp.Compiler? _sharpCompiler;
    private Sharp.Scanner? _sharp;
    private Sharp.YaraX.YRX_RULE_CALLBACK? _sharpCallback;
    private YaraXRuleMatchCallback _adaskoIdentity = null!;
    private byte[] _payload = [];
    private bool _matched;

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate int SharpRegisterCallback(
        nint scanner,
        nint callback,
        nint userData);

    [Params("SmallMiss", "SmallHit", "DenseHit", "LargeRulesetMiss")]
    public string Scenario { get; set; } = null!;

    [GlobalSetup(Target = nameof(AdaskoVerdict))]
    public void SetupAdaskoVerdict()
    {
        CreateAdaskoScanner(useNativeExecutionGuard: false);
        VerifyResult(AdaskoVerdict());
    }

    [GlobalSetup(Target = nameof(AdaskoIdentify))]
    public void SetupAdaskoIdentity()
    {
        CreateAdaskoScanner(useNativeExecutionGuard: false);
        _adaskoIdentity = match =>
        {
            _matched |= match.IdentifierEquals("target"u8) && match.NamespaceEquals("default"u8);
        };
        VerifyResult(AdaskoIdentify());
    }

    [GlobalSetup(Target = nameof(AdaskoGuardedVerdict))]
    public void SetupAdaskoGuarded()
    {
        CreateAdaskoScanner(useNativeExecutionGuard: true);
        VerifyResult(AdaskoGuardedVerdict());
    }

    [GlobalSetup(Target = nameof(AdaskoFastVerdict))]
    public void SetupAdaskoFast()
    {
        CreateAdaskoScanner(useNativeExecutionGuard: false);
        _adasko!.SetFastScan(enabled: true);
        VerifyResult(AdaskoFastVerdict());
    }

    [GlobalSetup(Target = nameof(DefenceIdentify))]
    public void SetupDefenceIdentity()
    {
        SetupDefence(RecordDefenceIdentity);
        VerifyResult(DefenceIdentify());
    }

    [GlobalSetup(Target = nameof(DefenceVerdict))]
    public void SetupDefenceVerdict()
    {
        SetupDefence(RecordDefenceVerdict);
        VerifyResult(DefenceVerdict());
    }

    [GlobalSetup(Target = nameof(SharpVerdict))]
    public void SetupSharpVerdict()
    {
        SetupSharp();
        VerifyResult(SharpVerdict());
    }

    [GlobalSetup(Target = nameof(SharpIdentify))]
    public void SetupSharpIdentity()
    {
        SetupSharp(Sharp.YRX_SCANNER_FLAGS.LOAD_IDENTIFIER, Sharp.YRX_SCANNER_FLAGS.LOAD_NAMESPACE);
        VerifyResult(SharpIdentify());
    }

    [GlobalCleanup]
    public void Dispose()
    {
        Dispose(disposing: true);
        GC.SuppressFinalize(this);
    }

    [Benchmark(Baseline = true)]
    [BenchmarkCategory("Verdict")]
    public bool AdaskoVerdict() => _adasko!.IsMatch(_payload);

    [Benchmark]
    [BenchmarkCategory("Verdict")]
    public bool AdaskoGuardedVerdict() => AdaskoVerdict();

    [Benchmark]
    [BenchmarkCategory("Verdict")]
    public bool DefenceVerdict()
    {
        _matched = false;
        _defence!.Scan(_payload);
        return _matched;
    }

    [Benchmark]
    [BenchmarkCategory("Verdict")]
    public bool SharpVerdict()
    {
        var scanner = _sharp!;
        scanner.Scan(_payload);
        var results = scanner.Results();
        var matched = results.Count > 0;
        results.Clear();
        return matched;
    }

    [Benchmark]
    [BenchmarkCategory("VerdictFastScan")]
    public bool AdaskoFastVerdict() => _adasko!.IsMatch(_payload);

    [Benchmark(Baseline = true)]
    [BenchmarkCategory("IdentifyRule")]
    public bool AdaskoIdentify()
    {
        _matched = false;
        _ = _adasko!.ScanMatches(_payload, _adaskoIdentity);
        return _matched;
    }

    [Benchmark]
    [BenchmarkCategory("IdentifyRule")]
    public bool DefenceIdentify() => DefenceVerdict();

    [Benchmark]
    [BenchmarkCategory("IdentifyRule")]
    public bool SharpIdentify()
    {
        var scanner = _sharp!;
        scanner.Scan(_payload);
        var results = scanner.Results();
        var matched = false;
        foreach (var hit in results)
        {
            matched |= string.Equals(hit.Identifier, "target", StringComparison.Ordinal)
                       && string.Equals(hit.Namespace, "default", StringComparison.Ordinal);
        }

        results.Clear();
        return matched;
    }

    protected virtual void Dispose(bool disposing)
    {
        if (!disposing)
        {
            return;
        }

        _sharp?.Dispose();
        _sharp = null;
        GC.KeepAlive(_sharpCallback);
        _sharpCallback = null;
        _sharpCompiler?.Dispose();
        _sharpCompiler = null;
        _defence?.Dispose();
        _defence = null;
        _defenceRules?.Dispose();
        _defenceRules = null;
        _adasko?.Dispose();
        _adasko = null;
        _adaskoRules?.Dispose();
        _adaskoRules = null;
    }

    private static nint RegisterNativeResolver(
        Assembly assembly,
        string package)
    {
        var rid = OperatingSystem.IsWindows() ? "win-x64" : "linux-x64";
        var filename = OperatingSystem.IsWindows() ? "yara_x_capi.dll" : "libyara_x_capi.so";
        var engine = Environment.GetEnvironmentVariable("YARAX_BENCHMARK_ENGINE");
        var rawPath = string.Equals(engine, "shared", StringComparison.Ordinal)
            ? YaraXNativeLibrary.ResolveLibraryPath()
            : Path.Combine(AppContext.BaseDirectory, "BenchmarkNative", package, rid, filename);
        var path = Path.IsPathRooted(rawPath) ? Path.GetFullPath(rawPath) : rawPath;

        lock (NativeResolverLock)
        {
            if (NativeResolvers.TryGetValue(assembly, out var existing))
            {
                if (!string.Equals(existing.Path, path, StringComparison.OrdinalIgnoreCase))
                {
                    throw new InvalidOperationException(
                        $"A native resolver is already registered for '{assembly.GetName().Name}' using '{existing.Path}' (requested '{path}').");
                }

                return existing.Handle;
            }

            var handle = NativeLibrary.Load(path);
            try
            {
                NativeLibrary.SetDllImportResolver(
                    assembly,
                    (
                        name,
                        _,
                        _) => name is "yara_x_capi" ? handle : nint.Zero);
            }
            catch
            {
                NativeLibrary.Free(handle);
                throw;
            }

            NativeResolvers[assembly] = (path, handle);
            return handle;
        }
    }

    private string CreateWorkload()
    {
        if (Scenario is "LargeRulesetMiss")
        {
            _payload = SyntheticScanWorkload.CreateLargePayload();
            return SyntheticScanWorkload.CreateLargeRuleSource();
        }

        var marker = "detector-sample "u8;
        _payload = new byte[Scenario is "DenseHit" ? marker.Length * 256 : 1024];

        if (Scenario is "SmallHit")
        {
            marker.CopyTo(_payload);
        }
        else if (Scenario is "DenseHit")
        {
            for (var offset = 0; offset < _payload.Length; offset += marker.Length)
            {
                marker.CopyTo(_payload.AsSpan(offset));
            }
        }

        return SyntheticScanWorkload.TargetRule;
    }

    private void CreateAdaskoScanner(bool useNativeExecutionGuard)
    {
        _adaskoRules = YaraXRules.Compile(CreateWorkload());
        _adasko = _adaskoRules.CreateScanner(useNativeExecutionGuard);
    }

    private void SetupDefence(BaseYaraxScanner.OnRuleHitDelegate callback)
    {
        _ = RegisterNativeResolver(typeof(YaraxScanner).Assembly, "Defence");
        using var compiler = YaraxCompilerHandle.Create();
        compiler.AddRuleString("benchmark", CreateWorkload());
        _defenceRules = compiler.Build();
        _defence = new YaraxScanner(_defenceRules);
        _defence.OnHit += callback;
    }

    [SuppressMessage(
        "Security",
        "SCS0018:Potential Path Traversal vulnerability",
        Justification = "The benchmark writes and deletes a unique file in its own temporary directory.")]
    [SuppressMessage(
        "Security",
        "SEC0116:Unvalidated file paths are passed to a file write API",
        Justification = "The benchmark writes and deletes a unique file in its own temporary directory.")]
    private void SetupSharp(params Sharp.YRX_SCANNER_FLAGS[] flags)
    {
        var library = RegisterNativeResolver(typeof(Sharp.Scanner).Assembly, "Sharp");
        var directory = Directory.CreateTempSubdirectory("yarax-benchmark-");
        var ruleFile = Path.Combine(directory.FullName, "rules.yar");
        try
        {
            File.WriteAllText(ruleFile, CreateWorkload());
            _sharpCompiler = new Sharp.Compiler();
            _sharpCompiler.AddRuleFile(ruleFile);
            var (rules, errors, _) = _sharpCompiler.Build();
            if (errors.Length != 0)
            {
                throw new InvalidOperationException("YaraXSharp reported compiler errors.");
            }

            _sharp = new Sharp.Scanner(rules, flags);
            RootSharpCallback(_sharp, library);
        }
        finally
        {
            File.Delete(ruleFile);
            directory.Delete();
        }
    }

    [SuppressMessage(
        "Major Code Smell",
        "S3011:Reflection should not be used to increase accessibility",
        Justification = "The pinned YaraXSharp package does not retain its native match callback delegate.")]
    private void RootSharpCallback(
        Sharp.Scanner scanner,
        nint library)
    {
        const BindingFlags Members = BindingFlags.Instance | BindingFlags.NonPublic;
        var type = typeof(Sharp.Scanner);
        var method = type.GetMethod("OnMatchCallback", Members)!;
        var handle = (nint)type.GetField("_scanner", Members)!.GetValue(scanner)!;
        _sharpCallback = method.CreateDelegate<Sharp.YaraX.YRX_RULE_CALLBACK>(scanner);

        var register = Marshal.GetDelegateForFunctionPointer<SharpRegisterCallback>(
            NativeLibrary.GetExport(library, "yrx_scanner_on_matching_rule"));
        var result = register(handle, Marshal.GetFunctionPointerForDelegate(_sharpCallback), nint.Zero);
        if (result != 0)
        {
            throw new InvalidOperationException(
                string.Create(
                    CultureInfo.InvariantCulture,
                    $"YaraXSharp callback registration failed with result {result}."));
        }
    }

    private void VerifyResult(bool actual)
    {
        var expected = Scenario is "SmallHit" or "DenseHit";
        if (actual != expected)
        {
            throw new InvalidOperationException($"Unexpected detection result for {Scenario}.");
        }
    }

    private void RecordDefenceVerdict(ref YaraxRuleHit hit)
    {
        _matched = true;
    }

    private void RecordDefenceIdentity(ref YaraxRuleHit hit)
    {
        _matched |= string.Equals(hit.Name, "target", StringComparison.Ordinal)
                    && string.Equals(hit.Namespace, "default", StringComparison.Ordinal);
    }
}
#pragma warning restore IDISP003
