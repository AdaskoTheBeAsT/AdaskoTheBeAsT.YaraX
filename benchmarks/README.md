# YARA-X wrapper benchmarks

Run on Windows x64 or glibc Linux x64 with the .NET 10 runtime and the SDK used by this repository.

```powershell
dotnet run --project benchmarks/AdaskoTheBeAsT.YaraX.Benchmarks -c Release -- --filter '*' --job Short
```

By default, each wrapper uses its bundled YARA-X engine. Adasko uses 1.25.0, DefenceTechSecurity.Yarax 1.1.0 uses 1.15.0, and YaraXSharp 1.1.1.190 uses 1.9.0. To isolate wrapper overhead, set `YARAX_BENCHMARK_ENGINE=shared` in the environment before launching the benchmark. In that run, all three wrappers use the local 1.25.0 library and the harness exercises only their buffer-scan and rule-identity APIs.

- **Verdict** reports whether any rule matched. DefenceTechSecurity uses its low-level `ref struct` callback. YaraXSharp uses its public scanner with no detail flags and clears its result list per scan. Adasko measures both scan-guard settings.
- **IdentifyRule** checks the same rule identifier and namespace. Adasko compares UTF-8 bytes from its scoped view. DefenceTechSecurity reads through its scoped hit callback. YaraXSharp loads the two requested fields.
- **VerdictFastScan** uses the opt-in native fast-scan setting on Adasko. Fast scan can omit repeated occurrences for eligible patterns.

The fixture retains and re-registers the YaraXSharp callback once during setup. The published scanner registers a delegate without retaining it, which caused process termination in matching workloads after garbage collection. Benchmark setup compiles the rules, verifies the expected detections, and creates a reusable scanner for the timed loop.

## Prefilter for the 513-rule workload

```powershell
dotnet run --project benchmarks/AdaskoTheBeAsT.YaraX.Benchmarks -c Release -- --filter '*LargeRulesetPrefilterBenchmarks*' --job Short
```

The compact rules keep `detector-sample` and represent the 512 case-sensitive family literals with `/pattern-0[01][0-9A-F]{2}-benchmark/`. Setup checks every original positive and several near misses. The timed cases use the same seeded 256 KiB payload as the three-package comparison, with a matching marker or an out-of-range marker inserted for two of the cases.

The compact rules produce the same boolean verdict for this ruleset. To retain the original rule identifiers and match details, use the compact rules as a prefilter and scan positives with the original ruleset. A positive takes two scans in that configuration. Only skip the original scan on a prefilter miss when every original match requires a prefilter hit. This equivalence relies on the literal patterns in this synthetic ruleset.

## Process memory

BenchmarkDotNet reports time and managed allocation per scan. For an approximate whole-process memory measurement, run each command in its own process. Entries report the increase in private memory after setup and 10,000 scans, plus peak working set. These figures include the runtime, JIT, compiler, native engine and allocator, and any retained result storage.

```powershell
dotnet run --project benchmarks/AdaskoTheBeAsT.YaraX.Benchmarks -c Release -- --footprint adasko LargeRulesetMiss
dotnet run --project benchmarks/AdaskoTheBeAsT.YaraX.Benchmarks -c Release -- --footprint defence LargeRulesetMiss
dotnet run --project benchmarks/AdaskoTheBeAsT.YaraX.Benchmarks -c Release -- --footprint sharp LargeRulesetMiss
```
