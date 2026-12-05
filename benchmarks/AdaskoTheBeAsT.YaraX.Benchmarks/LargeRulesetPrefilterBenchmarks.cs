using System;
using System.Text;
using AdaskoTheBeAsT.YaraX.Interop;
using BenchmarkDotNet.Attributes;

namespace AdaskoTheBeAsT.YaraX.Benchmarks;

#pragma warning disable IDISP003 // BenchmarkDotNet calls setup once per child process, then disposes it.
[MemoryDiagnoser]
public class LargeRulesetPrefilterBenchmarks : IDisposable
{
    // The family consists of the uppercase hexadecimal values 0000 through 01FF.
    private const string FamilyPrefilterRule = """
                                               rule family {
                                                   strings: $marker = /pattern-0[01][0-9A-F]{2}-benchmark/
                                                   condition: $marker
                                               }
                                               """;

    private YaraXScanner? _original;
    private YaraXScanner? _prefilter;
    private byte[] _payload = [];

    [Params("Miss", "NearMiss", "Hit")]
    public string Scenario { get; set; } = null!;

    [GlobalSetup]
    public void Setup()
    {
        using var originalRules = YaraXRules.Compile(SyntheticScanWorkload.CreateLargeRuleSource());
        using var prefilterRules = YaraXRules.Compile(SyntheticScanWorkload.TargetRule + "\n" + FamilyPrefilterRule);
        _original = originalRules.CreateScanner(useNativeExecutionGuard: false);
        _prefilter = prefilterRules.CreateScanner(useNativeExecutionGuard: false);

        VerifyVerdict("detector-sample"u8, expected: true);
        for (var i = 0; i < SyntheticScanWorkload.FamilyRuleCount; i++)
        {
            VerifyVerdict(Encoding.ASCII.GetBytes(SyntheticScanWorkload.GetFamilyMarker(i)), expected: true);
        }

        VerifyVerdict("pattern-0200-benchmark"u8, expected: false);
        VerifyVerdict("pattern-01ff-benchmark"u8, expected: false);
        VerifyVerdict("pattern-01FF-benchmar"u8, expected: false);
        VerifyVerdict(ReadOnlySpan<byte>.Empty, expected: false);

        _payload = SyntheticScanWorkload.CreateLargePayload();
        var midpoint = _payload.AsSpan(_payload.Length / 2);
        if (Scenario is "Hit")
        {
            "pattern-01FF-benchmark"u8.CopyTo(midpoint);
        }
        else if (Scenario is "NearMiss")
        {
            "pattern-0200-benchmark"u8.CopyTo(midpoint);
        }

        VerifyVerdict(_payload, expected: Scenario is "Hit");
    }

    [Benchmark(Baseline = true)]
    public bool OriginalVerdict() => _original!.IsMatch(_payload);

    [Benchmark]
    public bool CompactVerdict() => _prefilter!.IsMatch(_payload);

    [Benchmark]
    public bool PrefilterThenConfirm() => _prefilter!.IsMatch(_payload) && _original!.IsMatch(_payload);

    [GlobalCleanup]
    public void Dispose()
    {
        Dispose(disposing: true);
        GC.SuppressFinalize(this);
    }

    protected virtual void Dispose(bool disposing)
    {
        if (disposing)
        {
            _prefilter?.Dispose();
            _prefilter = null;
            _original?.Dispose();
            _original = null;
        }
    }

    private void VerifyVerdict(
        ReadOnlySpan<byte> data,
        bool expected)
    {
        if (_original!.IsMatch(data) != expected
            || _prefilter!.IsMatch(data) != expected)
        {
            throw new InvalidOperationException("The original and compact rules must produce the expected verdict.");
        }
    }
}
#pragma warning restore IDISP003
