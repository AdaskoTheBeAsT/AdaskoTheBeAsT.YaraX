# 0003: Thread-affine worker pool and bounded direct-to-spool scan pipeline

- **Status:** Accepted
- **Date:** 2026-11-30

## Context

In VirusTotal YARA-X, a native `YRX_SCANNER` handle is reusable across scans (avoiding repeated allocation overhead) but is **not thread-safe**, while compiled `YRX_RULES` are immutable and safely shared across scanners. Meanwhile, full-fidelity scanning (`yrx_scanner_scan` and `yrx_scanner_scan_file`) requires either a contiguous byte slice in memory or a local file on disk that Rust can memory-map (`mmap`).

Naive ASP.NET Core upload endpoints that buffer arbitrary request bodies into `byte[]` or `MemoryStream` cause Large Object Heap (LOH) doubling, GC pauses, and out-of-memory crashes under concurrent large uploads (up to `MaximumSupportedFileBytes` = 2 GiB). Conversely, writing tiny 10 KiB payloads to disk adds unnecessary I/O latency.

## Decision

1. **Thread-affine worker pool (`YaraXScannerSession` + `IExecutionDispatcher<YaraXScannerSession>`):**
   - Run a fixed pool of dedicated scanner worker threads (`WorkerCount`, validated `1..64`) fronted by a bounded queue (`QueueCapacity`, default `64`) via `AdaskoTheBeAsT.Interop.Execution.Hosting`.
   - Each worker thread owns one `YaraXScannerSession` guarded by `ThreadAffinity.Capture()`, enforcing single-thread access to its native `YaraXScanner`, applying baseline timeout / `FastScan` / `MaxMatchesPerPattern` settings, and cleanly restoring temporary per-request overrides in `finally`.
   - Expose worker-pool health on `/health/ready` (`yarax_workers`) and live queue/throughput diagnostics on `/api/v1/diagnostics`.
2. **Two-tier streaming & direct-to-spool pipeline (`YaraXScannerService.ScanStreamAsync`):**
   - Never dispose caller-owned streams, and verify exact `expectedLength` whenever provided.
   - **Small payloads (`<= MaxInMemoryScanBytes`, default 4 MiB):** buffer into a `MemoryStream` and scan via `yrx_scanner_scan` with zero disk I/O.
   - **Large payloads with known `expectedLength > MaxInMemoryScanBytes`:** stream directly from byte 0 (`ReadDirectlyToSpoolFileAsync`) using pooled 128 KiB `ArrayPool<byte>` buffers (cleared on return) into a private `scan-{guid}.tmp` file in `TempDirectory`, scan via `yrx_scanner_scan_file` (`mmap`), and delete the file in `finally`. This eliminates LOH doubling and avoids buffering the first 4 MiB only to copy it to disk.
   - **Unknown-length streams:** start in memory up to `MaxInMemoryScanBytes` and seamlessly spill to `scan-{guid}.tmp` if the threshold is crossed.
3. **Bounded spool admission control (`YaraXSpoolAdmissionGate` + `YaraXSpoolAndMetricsHostedService`):**
   - Reserve `expectedLength ?? MaxFileBytes` against `SpoolBudgetBytes` (default 512 MiB) and `MaxConcurrentSpools` (default 32) before reading stream bytes; reject over-budget requests immediately with `YaraXStagingBusyException` (mapped to HTTP `503` + `Retry-After: 5`).
   - Track active spool file paths and clean up abandoned `scan-*.tmp` files on startup (`CleanupAbandonedSpoolFilesOnStartup = true`), strictly validating the `scan-{32-hex}.tmp` filename format and skipping reparse points/symlinks.
4. **Keep `YaraXBlockScanner` strictly opt-in:**
   - Wrap `yrx_scanner_scan_block` + `yrx_scanner_finish` in `YaraXBlockScanner` for advanced callers (such as memory-region scanning), while keeping `YaraXScannerService` on full-buffer/file scanning because block mode disables `pe`, `elf`, `hash`, `filesize`, and cross-block matches required by YARA Forge rules.

```mermaid
flowchart TD
    In["ScanStreamAsync(source, expectedLength, options)"]
    CheckLen{"expectedLength ><br/>MaxFileBytes?"}
    Gate["YaraXSpoolAdmissionGate.Acquire<br/>(SpoolBudgetBytes=512 MiB, MaxConcurrentSpools=32)"]
    Route{"expectedLength ><br/>MaxInMemoryScanBytes (4 MiB)?"}
    Mem["Buffer in MemoryStream<br/>(spill to spool if > 4 MiB)"]
    Direct["ReadDirectlyToSpoolFileAsync<br/>128 KiB ArrayPool -> scan-{guid}.tmp"]
    Dispatch["IExecutionDispatcher<YaraXScannerSession><br/>Bounded Queue -> Thread-Affine Worker"]
    ScanMem["session.ScanBytes -> yrx_scanner_scan"]
    ScanFile["session.ScanFile -> yrx_scanner_scan_file (mmap)"]
    Cleanup["finally: DeleteSpoolFileQuietly + Release SpoolLease"]
    Err413["YaraXPayloadTooLargeException (413)"]
    Err503["YaraXStagingBusyException (503 Retry-After: 5)"]

    In --> CheckLen
    CheckLen -->|Yes| Err413
    CheckLen -->|No| Gate
    Gate -->|Over budget| Err503
    Gate -->|Lease acquired| Route
    Route -->|No| Mem
    Route -->|Yes| Direct
    Mem -->|Stayed in RAM| Dispatch
    Mem -->|Spilled to disk| Dispatch
    Direct --> Dispatch
    Dispatch -->|InMemoryData| ScanMem
    Dispatch -->|TempFilePath| ScanFile
    ScanMem --> Cleanup
    ScanFile --> Cleanup
```

## Alternatives Considered

1. **Create a new `YaraXScanner` per request on ThreadPool threads:** Wastes native allocation overhead per scan and allows unbounded CPU-bound native calls to starve the ASP.NET Core ThreadPool. Rejected.
2. **Always spool every stream to disk:** Penalizes latency and SSD wear for typical small payloads (`<= 4 MiB`). Rejected.
3. **Stream incoming HTTP chunks directly into `YaraXBlockScanner`:** Silently breaks `pe`, `elf`, `hash`, `filesize`, and cross-boundary patterns across YARA Forge rulesets. Rejected as default scan path.

## Consequences

- Predictable RAM and disk ceilings even under bursty 64 MiB to 2 GiB uploads, with zero ThreadPool starvation.
- Zero disk I/O for small payloads (`<= 4 MiB`) and zero LOH double-copying for large payloads with a known `Content-Length`.
- Callers without a `Content-Length` header reserve the full `MaxFileBytes` against `SpoolBudgetBytes` until the scan completes, making explicit `Content-Length` headers important for maximum concurrency.
