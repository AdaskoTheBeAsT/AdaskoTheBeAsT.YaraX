using System;
using System.Diagnostics;
using System.Globalization;
using System.Runtime.InteropServices;
using AdaskoTheBeAsT.YaraX.Benchmarks;
using AdaskoTheBeAsT.YaraX.Interop;
using BenchmarkDotNet.Running;

var isMuslLinux = OperatingSystem.IsLinux()
                  && (YaraXNativeLibrary.IsMuslRuntimeIdentifier(RuntimeInformation.RuntimeIdentifier)
                      || YaraXNativeLibrary.DetectMuslLinux(RuntimeInformation.ProcessArchitecture));
if (RuntimeInformation.ProcessArchitecture != Architecture.X64
    || (!OperatingSystem.IsWindows() && !OperatingSystem.IsLinux())
    || isMuslLinux)
{
    throw new PlatformNotSupportedException("The three-package benchmark requires Windows x64 or glibc Linux x64.");
}

if (args is ["--footprint", var package, var scenario])
{
    MeasureFootprint(package, scenario);
    return;
}

BenchmarkSwitcher.FromTypes([typeof(ScanBenchmarks), typeof(LargeRulesetPrefilterBenchmarks)]).Run(args);

static void MeasureFootprint(
    string package,
    string scenario)
{
    if (scenario is not ("SmallMiss" or "SmallHit" or "DenseHit" or "LargeRulesetMiss"))
    {
        throw new ArgumentException($"Unknown scenario '{scenario}'.", nameof(scenario));
    }

    using var benchmarks = new ScanBenchmarks
    {
        Scenario = scenario,
    };
    (Action Setup, Func<bool> Scan) workload = package switch
    {
        "adasko" => (benchmarks.SetupAdaskoVerdict, benchmarks.AdaskoVerdict),
        "defence" => (benchmarks.SetupDefenceVerdict, benchmarks.DefenceVerdict),
        "sharp" => (benchmarks.SetupSharpVerdict, benchmarks.SharpVerdict),
        _ => throw new ArgumentException($"Unknown package '{package}'.", nameof(package)),
    };

    using var process = Process.GetCurrentProcess();
    var beforeSetup = process.PrivateMemorySize64;
    workload.Setup();
    for (var i = 0; i < 10_000; i++)
    {
        _ = workload.Scan();
    }

    process.Refresh();
    Console.WriteLine(
        string.Create(
            CultureInfo.InvariantCulture,
            $"{package} {scenario} | private delta {(process.PrivateMemorySize64 - beforeSetup) / 1048576d:F2} MiB | peak working set {process.PeakWorkingSet64 / 1048576d:F2} MiB"));
}
