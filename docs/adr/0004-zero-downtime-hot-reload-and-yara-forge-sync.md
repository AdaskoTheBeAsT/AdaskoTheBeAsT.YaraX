# 0004: Zero-downtime hot reload and precompiled YARA Forge synchronization

- **Status:** Accepted
- **Date:** 2026-11-30

## Context

Malware detection rulesets change frequently (YARA Forge publishes regular `Core`, `Extended`, and `Full` releases containing 5,000 to 12,000+ rules). Recompiling thousands of `.yar` rules on every container startup takes 1 to 3 seconds per replica, while restarting containers to update rules interrupts active scans and causes deployment churn. Furthermore, `FileSystemWatcher` is notoriously unreliable across Docker bind mounts, Kubernetes ConfigMap/PVC mounts, SMB/CIFS, NFS, and Windows Nano Server, and downloading rule archives from GitHub introduces SSRF and supply-chain integrity risks.

## Decision

1. **Precompiled `.yrxc` + manifest with atomic swaps (`YaraForgeRuleSyncService`):**
   - Support YARA Forge `Core`, `Extended`, and `Full` packages, verifying the GitHub release SHA-256 digest before extraction, bounding download and extracted sizes (`MaxDownloadBytes` = 256 MiB), compiling to binary `.yrxc` (~49 to 151 ms cold deserialize vs. 1.0 to 2.8 s compile), writing to `*.tmp`, and atomically moving `.yrxc` first and `yara-forge-manifest.json` last (`File.Move(..., overwrite: true)`).
   - Provide two first-class deployment modes sharing the same sync engine:
     - **Option A (air-gapped / egress-blocked):** external `yarax-rulesync` CLI (`AdaskoTheBeAsT.YaraX.RuleSync`) updates a shared volume mounted **read-only (`:ro`)** into `WebApi`.
     - **Option B (self-updating):** built-in `YaraForgeRuleUpdaterHostedService` syncs on startup + interval into a writable cache and hands compiled rules directly to `YaraXRulesProvider.SwapRules(...)` without re-reading disk.
2. **Deterministic hosted startup order (`AddYaraXInterop`):**
   - Start `YaraForgeRuleUpdaterHostedService` -> `ExecutionWorkerPoolHostedService<YaraXScannerSession>` -> `YaraXRulesMonitorHostedService` -> `YaraXSpoolAndMetricsHostedService`. This allows an empty volume to bootstrap its first `.yrxc` before workers start, while an existing cached `.yrxc` boots in milliseconds and checks GitHub asynchronously.
3. **Mount-safe polling monitor (`YaraXRulesMonitorHostedService`):**
   - Poll via `PeriodicTimer` (`HotReload:PollInterval`, default 30 s) instead of `FileSystemWatcher`.
   - Snapshot the initial fingerprint synchronously in `StartAsync` (preventing .NET 10+ `BackgroundService` startup races), ignore dotfiles and `*.tmp` staging files, compute path + length + timestamps + SHA-256 hash (for files `<= 64 KiB`), wait `HotReload:DebounceDelay` (default 2 s) for stability, skip locked ticks cleanly, keep the last known good ruleset active on compile failures, and subscribe to `RulesReloaded` to avoid double-reloading after in-process swaps.
4. **Lock-free version checks and reference-counted native lifetimes (`YaraXRulesProvider` + `YaraXRulesLease`):**
   - Every `YaraXScannerHandle` takes `DangerousAddRef` on its underlying `YaraXRulesHandle`.
   - Steady-state scans perform one lock-free `Volatile.Read` (`_rulesProvider.CurrentVersion == _loadedVersion`). When a new snapshot installs, in-flight scans finish on `v(N)` uninterrupted while each worker lazily creates a `v(N+1)` scanner on its next scan and releases `v(N)` once the last worker drops it.
5. **Outbound SSRF defense (`YaraForgeOutboundValidationHandler`):**
   - Enforce HTTPS-only, explicit GitHub host allowlist, DNS resolution blocking loopback/RFC 1918/CGNAT/link-local/cloud IMDS (`169.254.0.0/16`)/IPv6 ULA ranges, and manual redirects (`DefaultMaxRedirects = 5`) that strip `Authorization` headers across origins.

```mermaid
sequenceDiagram
    participant Src as RuleSync CLI / Updater / API
    participant Disk as Mounted Rules Volume
    participant Mon as YaraXRulesMonitorHostedService
    participant Prov as YaraXRulesProvider
    participant Worker as YaraXScannerSession (Worker)
    participant Native as Native YR_RULES / YR_SCANNER

    Src->>Disk: Write *.tmp -> atomic File.Move(.yrxc then manifest.json)
    Disk->>Mon: PeriodicTimer poll + SHA-256 fingerprint stabilized
    Mon->>Prov: Reload()
    Prov->>Native: Deserialize/compile v2 (outside scan threads)
    Note over Prov: On error: v1 stays active, failure logged once
    Prov->>Prov: Swap Snapshot v2 (CurrentVersion = 2)
    Prov-->>Mon: RulesReloaded(v2) -> sync baseline

    Note over Worker,Native: In-flight scan finishes safely on v1 (DangerousAddRef)
    Worker->>Prov: Next scan: Volatile.Read(CurrentVersion) != _loadedVersion
    Worker->>Prov: AcquireRules() -> YaraXRulesLease(v2)
    Worker->>Native: Create Scanner(v2) & Dispose Scanner(v1)
    Note over Native: Last ref released -> YR_RULES(v1) freed safely
```

## Alternatives Considered

1. **Use `FileSystemWatcher` for hot reload:** Drops events or throws across Docker Desktop bind mounts, NFS, SMB, and Kubernetes symlinked ConfigMap projections. Rejected.
2. **Pause/drain the entire worker pool with a global read-write lock during reloads:** Adds tail-latency spikes during long scans and risks deadlocks if a rule reload overlaps a slow scan. Rejected in favor of reference-counted lazy worker swaps.
3. **Compile raw `.yar` text on every container cold start:** Adds multi-second startup latency and higher peak memory on every replica autoscaling event. Rejected in favor of precompiled `.yrxc` caching.

## Consequences

- Zero-downtime rule updates with zero dropped scans, zero use-after-free risks, and ~50 to 150 ms container cold starts on YARA Forge bundles.
- Works identically on read-only air-gapped containers (Option A) and self-updating single containers (Option B), and carries straight over into `AdaskoTheBeAsT.YaraX.Worker` (ADR 0008).
- Memory briefly holds both `v(N)` and `v(N+1)` compiled rulesets until every worker completes one scan (or reloads lazily) and releases `v(N)`.
