# 🛡️ AdaskoTheBeAsT.YaraX

**High-performance, production-ready Layer 1 .NET wrapper, hosted worker pool, zero-downtime YARA Forge rule updater, ASP.NET Core Web API (REST + gRPC), and typed HTTP/gRPC clients for [VirusTotal YARA-X](https://github.com/VirusTotal/yara-x).**

[![.NET](https://img.shields.io/badge/.NET-10%20%7C%2011-512BD4?logo=dotnet&logoColor=white)](#-projects)
[![YARA-X](https://img.shields.io/badge/YARA--X%20C%20API-1.25.0-00A4EF)](#-native-library-packaging--compatibility)
[![Platforms](https://img.shields.io/badge/x64%20%7C%20ARM64-Windows%20%7C%20Linux%20glibc%20%7C%20Alpine%20musl%20%7C%20macOS-2EA44F)](#-native-library-packaging--compatibility)
[![YARA Forge](https://img.shields.io/badge/YARA%20Forge-Core%20%7C%20Extended%20%7C%20Full-FF6F00)](#-yara-forge-rules--zero-downtime-hot-reload)
[![Hot Reload](https://img.shields.io/badge/Hot%20Reload-Zero%20Downtime-blueviolet)](#-how-hot-reload-works)
[![License](https://img.shields.io/badge/License-MIT%20%2B%20BSD--3--Clause-blue)](#-license)

> Built on `AdaskoTheBeAsT.Interop.*` for rock-solid native lifetime management, thread-affine scanning workers, and AOT-friendly contracts. Zero sibling repository dependencies — for multi-engine orchestration (YARA-X + ClamAV), cloud storage reference scanning, and KEDA-ready async broker workers, see **[AdaskoTheBeAsT.FileScan](https://github.com/AdaskoTheBeAsT/AdaskoTheBeAsT.FileScan)**.

[⚡ Quick Start](#-60-second-quick-start) · [✨ Key Features](#-key-features) · [🧩 Projects](#-projects) · [🔄 How Hot Reload Works](#-how-hot-reload-works) · [📡 Web API](#-http-api-reference) · [🐳 Docker](#-docker-containers-linux--windows) · [⚙️ Configuration](#%EF%B8%8F-configuration-reference) · [🔌 HTTP & gRPC Clients](#-typed-http--grpc-clients--iuploadscanner-integration) · [🆕 Changes in v3.0.0](#-changes-in-v300) · [🚀 Migrating from v1.x to v2.0.0](#-migrating-from-v1x-to-v200) · [🏛️ Architecture & ADRs](#-architecture--adrs) · [📄 License](#-license)

---

## ✨ Key Features

| Capability | What You Get Out of the Box |
| --- | --- |
| ⚡ **Native Rust Speed, Idiomatic .NET** | Direct `LibraryImport` interop with VirusTotal's Rust-powered **YARA-X `1.25.0`** (`YaraXCompiler`, `YaraXRules`, `YaraXScanner`, `YaraXBlockScanner`) with modular per-RID native packages across Windows, Linux glibc, Alpine musl, and macOS (`x64` + `ARM64`). |
| 🔄 **True Zero-Downtime Hot Reload** | Atomic `.yrxc` + manifest swaps, reference-counted native handles (`YaraXRulesLease` + `DangerousAddRef`), lock-free worker version checks, and automatic rollback if a new rule fails to compile. |
| 🎯 **Turnkey YARA Forge Tiers** | First-class support for **`Core`**, **`Extended`**, and **`Full`** bundles from [YARA HQ Forge](https://github.com/YARAHQ/yara-forge/releases) with GitHub SHA-256 verification and fast binary `.yrxc` caching. |
| 🧵 **Production Worker Pool** | Dedicated thread-affine `YaraXScannerSession` pool with bounded queue backpressure, per-scan timeouts, Kubernetes health probes (`/health/live`, `/health/ready`), and versioned diagnostics (`/api/v1/diagnostics`). |
| 🔐 **Hardened Web API (REST + gRPC)** | Fail-closed Microsoft Entra ID (`Microsoft.Identity.Web`) auth with Development-only no-auth mode, rate limiting, direct-to-spool admission budgets, optional OpenTelemetry, and optional dual-port HTTP/2 gRPC (`adaskothebeast.yarax.v1.YaraXScanner`). |
| 🔌 **Resilient HTTP & gRPC Clients** | Stream-safe `IYaraXScannerClient` (`Client.Http`) and `IYaraXGrpcScannerClient` (`Client.Grpc`) supporting byte arrays, non-disposing large streams, rules status/reload/sync, and Entra ID M2M bearer authentication. |
| 🐳 **Hardened Containers Everywhere** | Ready-to-build `WebApi` Dockerfiles for **Ubuntu Chiseled** (distroless non-root), **Alpine musl**, **Debian/Ubuntu glibc**, and **Windows Nano Server**. |
| 🧱 **Clean Layer 1 Separation** | Standalone engine repository with zero storage or message-broker SDK dependencies (ADR 0012). Pair with `AdaskoTheBeAsT.FileScan`, `AdaskoTheBeAsT.Storage`, and `AdaskoTheBeAsT.Messaging` when you need multi-engine, reference-scan, or async queue pipelines. |

### 📊 YARA Forge Precompiled `.yrxc` Footprint & Speed

Precompiling YARA Forge rules into `.yrxc` avoids multi-second compilation on every container boot. Sample measurements captured against YARA-X `1.25.0` (`yara_x_capi.dll`) with YARA Forge release `20261129` (`YaraXCompilerFlags.None`):

| YARA Forge Tier | Rules | One-Time Compile | `.yrxc` Size | Cold Boot Deserialize | Sample 6.7 KB Scan |
| --- | ---: | ---: | ---: | ---: | ---: |
| 🟢 **`Core`** | 5,081 | ~1.0 s | 8.0 MB | **~49 ms** | ~1.9 ms |
| 🟡 **`Extended`** | 10,851 | ~2.4 s | 16.7 MB | **~120 ms** | ~1.5 ms |
| 🔴 **`Full`** | 11,855 | ~2.8 s | 18.9 MB | **~151 ms** | ~1.4 ms |

> 💡 *Numbers vary by CPU, storage speed, and payload characteristics; all three tiers compile cleanly with default flags (`YaraXCompilerFlags.None`).*

---

## ⚡ 60-Second Quick Start

### Option 1: Scan In-Process (10 Lines of C#)

```csharp
using AdaskoTheBeAsT.YaraX.Interop;

using var rules = YaraXRules.Compile("""
    rule suspicious_marker : demo {
        strings:
            $a = "SUSPICIOUS-TOKEN" ascii wide
        condition:
            $a
    }
    """);

using var scanner = rules.CreateScanner();
scanner.SetTimeout(TimeSpan.FromSeconds(10));

var result = scanner.Scan("payload containing SUSPICIOUS-TOKEN"u8);
if (result.IsMatch)
{
    Console.WriteLine($"🚨 Matched: {string.Join(", ", result.Matches.Select(m => m.Identifier))}");
}
```

### Option 2: Run the Containerized Web API with YARA Forge Rules

```powershell
# 1. Download & precompile YARA Forge Core into a local folder
#    (or run `yarax-rulesync --package Core --output C:\yara-rules` after installing the .NET tool)
dotnet run --project src/AdaskoTheBeAsT.YaraX.RuleSync -- --package Core --output C:\yara-rules

# 2. Build & run the Web API locally with rules mounted read-only (Linux Chiseled example)
#    ASPNETCORE_ENVIRONMENT=Development enables local plain-HTTP no-auth mode (forbidden in Production)
docker build -f src/AdaskoTheBeAsT.YaraX.WebApi/Dockerfile.chiseled -t adaskothebeast/yarax-webapi:chiseled .
docker run --rm -p 127.0.0.1:8080:8080 `
  -e ASPNETCORE_ENVIRONMENT=Development `
  -v /yara-rules:/app/rules:ro `
  adaskothebeast/yarax-webapi:chiseled

# 3. Check readiness, inspect loaded ruleset status, and scan a payload
curl.exe http://127.0.0.1:8080/health/ready
curl.exe http://127.0.0.1:8080/api/v1/yarax/rules/status
curl.exe -X POST http://127.0.0.1:8080/api/v1/yarax/scan `
  -H "Content-Type: application/octet-stream" `
  --data-binary "@sample.bin"
```

---

## 🧩 Projects

| Project | TFMs | NuGet | Role |
| --- | --- | --- | --- |
| 📄 `src/AdaskoTheBeAsT.YaraX.Contracts` | `net11.0;net10.0` | Library (`MIT`) | AOT-safe DTOs (`YaraXScanBytesRequest`, `YaraXScanResult`, `YaraXRulesInfo`, `YaraXRulesStatus`, `YaraForgePackage`, manifest/sync records, plus wire-compatible reference/job DTOs) and `System.Text.Json` source-generated context (`YaraXJsonSerializerContext`). |
| ⚙️ `src/AdaskoTheBeAsT.YaraX.Interop.Core` | `net11.0;net10.0` | Library (`MIT`) | Pure-managed `yara_x_capi` wrapper (`AdaskoTheBeAsT.YaraX.Interop.dll`), process-pinned library loader (`PinnedLibraryCache`), race-free hot-reloadable `IYaraXRulesProvider`, lazy-refresh `YaraXScannerSession`, direct-to-spool admission budgets (`IYaraXSpoolCapacityMonitor`), `YaraForgeRuleSyncService`, mounted-folder monitor, and hosted worker pool (`IYaraXScannerService`). Pair with `AdaskoTheBeAsT.YaraX.Native.<rid>` or `AdaskoTheBeAsT.YaraX.Native`. |
| 📦 `src/AdaskoTheBeAsT.YaraX.Interop` | `net11.0;net10.0` | Meta-package (`MIT AND BSD-3-Clause`) | Batteries-included convenience meta-package combining `AdaskoTheBeAsT.YaraX.Interop.Core` (`MIT`) and `AdaskoTheBeAsT.YaraX.Native` (`BSD-3-Clause`). Drop-in upgrade for existing consumers. |
| 🧱 `src/Native/AdaskoTheBeAsT.YaraX.Native*` | `netstandard2.0` | Native Packages (`BSD-3-Clause`) | 8 per-RID packages (`win-x64`, `win-arm64`, `linux-x64`, `linux-arm64`, `linux-musl-x64`, `linux-musl-arm64`, `osx-arm64`, `osx-x64`) plus `AdaskoTheBeAsT.YaraX.Native` meta-package, versioned to match upstream `VirusTotal/yara-x` (`YARAX_VERSION`, e.g. `1.25.0`). |
| 🌐 `src/AdaskoTheBeAsT.YaraX.WebApi` | `net11.0` | App / Docker | Hardened versioned Minimal API (`/api/v1/yarax/...`) and optional gRPC service (`adaskothebeast.yarax.v1.YaraXScanner` on dual-port Kestrel HTTP/2) with Entra ID auth (`Microsoft.Identity.Web`), Development-only no-auth mode, rate limiting, `/health/live` & `/health/ready` probes, diagnostics, optional OpenTelemetry, and config-gated OpenAPI. |
| 🔌 `src/AdaskoTheBeAsT.YaraX.Client.Http` | `net11.0;net10.0` | Library (`MIT`) | Large-stream-safe resilient typed HTTP client (`IYaraXScannerClient`) with non-disposing stream uploads, optional Entra ID M2M authentication, and rule status/reload/sync methods. |
| ⚡ `src/AdaskoTheBeAsT.YaraX.Client.Grpc` | `net11.0;net10.0` | Library (`MIT`) | Typed gRPC client (`IYaraXGrpcScannerClient`) for `adaskothebeast.yarax.v1.YaraXScanner` with non-disposing client-streaming uploads, unary retries, and optional Entra ID M2M authentication. |
| 🔄 `src/AdaskoTheBeAsT.YaraX.RuleSync` | `net11.0` | `.NET` Tool (`yarax-rulesync`) | `System.CommandLine`-based CLI sharing `YaraForgeRuleSyncService` to sync and precompile YARA Forge (`Core`, `Extended`, `Full`) into a mounted volume for air-gapped containers. |
| 📊 `benchmarks/AdaskoTheBeAsT.YaraX.Benchmarks` | `net11.0;net10.0` | — | BenchmarkDotNet suite comparing `AdaskoTheBeAsT.YaraX` scanning paths. |
| 🧪 `test/unit/AdaskoTheBeAsT.YaraX.*.Test` | `net11.0;net10.0` | — | 4 xUnit v3 unit test projects covering `Interop`, `Client.Http`, `Client.Grpc`, and `RuleSync` (`net11.0`). |
| 🧩 `test/integ/AdaskoTheBeAsT.YaraX.*.IntegrationTest` | `net11.0;net10.0` | — | 5 always-on Reqnroll BDD integration test projects covering `Interop`, `Client.Http`, `Client.Grpc` (`net11.0;net10.0`), plus `WebApi` and `RuleSync` (`net11.0`) — zero external containers required. |

---

## 🔄 YARA Forge Rules & Zero-Downtime Hot Reload

Both `AdaskoTheBeAsT.YaraX.WebApi` and in-process `AddYaraXInterop(...)` hosts load precompiled [YARA Forge](https://github.com/YARAHQ/yara-forge/releases) rule bundles (`yara-forge-{core|extended|full}.yrxc` + `yara-forge-manifest.json`) from a mounted directory and reload them **without stopping scans or dropping requests**.

### Choose Your Deployment Pattern

| | 🔒 Option A: External `RuleSync` CLI + Read-Only Mount | 🤖 Option B: Built-In Auto-Updater + Writable Cache |
| --- | --- | --- |
| **Best for** | Air-gapped / strict egress-blocked containers & K8s CronJob sidecars | Single-container deployments with outbound HTTPS to GitHub |
| **Container mount** | Read-only (`:ro`) | Persistent read-write volume |
| **How updates arrive** | Host scheduler / sidecar runs `yarax-rulesync` (`AdaskoTheBeAsT.YaraX.RuleSync`) | `YaraForgeRuleUpdaterHostedService` runs on startup + interval |
| **How host reloads** | `YaraXRulesMonitorHostedService` polls folder (or `--notify-url`) | Direct in-memory `SwapRules(...)` (no disk re-read) |
| **Tier switch on the fly** | Re-run CLI with `--package Extended` | `POST /api/v1/yarax/rules/sync?package=Extended` |

### 🧭 How Hot Reload Works

```mermaid
flowchart LR
    subgraph Triggers["Update Triggers"]
        CLI["Option A: RuleSync CLI / External Writer"]
        Updater["Option B: YaraForgeRuleUpdaterHostedService"]
        API["Manual API: POST /reload or /sync"]
    end

    subgraph Disk["Mounted Rules Directory"]
        Staging["Staging *.tmp files<br/>(ignored by monitor)"]
        Files["yara-forge-*.yrxc +<br/>yara-forge-manifest.json<br/>(or *.yar / *.yara)"]
    end

    subgraph Host["Host Process (AdaskoTheBeAsT.YaraX.Interop)"]
        Monitor["YaraXRulesMonitorHostedService<br/>(PeriodicTimer poll + debounce + SHA-256)"]
        Provider["YaraXRulesProvider<br/>(Versioned YaraXRulesSnapshot<br/>+ CurrentVersion)"]
        W1["Worker 1: YaraXScannerSession<br/>(_loadedVersion vs CurrentVersion)"]
        W2["Worker N: YaraXScannerSession<br/>(_loadedVersion vs CurrentVersion)"]
    end

    CLI -->|"atomic File.Move"| Staging
    Staging -->|"1. .yrxc  2. manifest"| Files
    Files -->|"poll & stabilize"| Monitor
    Monitor -->|"Reload()"| Provider

    Updater -->|"download, verify, compile<br/>+ atomic write"| Files
    Updater -->|"SwapRules() (no re-read)"| Provider
    API -->|"Reload() / SyncAsync()"| Provider

    Provider -.->|"RulesReloaded event<br/>(syncs baseline fingerprint)"| Monitor
    Provider -->|"lock-free version check<br/>+ YaraXRulesLease"| W1
    Provider -->|"lock-free version check<br/>+ YaraXRulesLease"| W2
```

#### Step-by-Step Lifecycle

1. **Deterministic hosted startup ordering** (`AddYaraXInterop`):
   - `YaraForgeRuleUpdaterHostedService` starts first. If `YaraForge:AutoUpdate` and `YaraForge:SyncOnStartup` are enabled and no cached `.yrxc` exists for the configured tier yet, it downloads and precompiles once before workers start. When a cached `.yrxc` already exists, startup loads it in milliseconds and checks GitHub in the background.
   - `ExecutionWorkerPoolHostedService<YaraXScannerSession>` starts the dedicated scanner worker pool and loads the initial ruleset.
   - `YaraXRulesMonitorHostedService` snapshots the initial disk fingerprint synchronously in `StartAsync` (preventing .NET 10+ `BackgroundService` startup races) and begins polling.
2. **Atomic staging & integrity checks**:
   - `YaraForgeRuleSyncService` downloads the zip archive to `*.tmp`, verifies the GitHub release SHA-256 digest, compiles with `yara_x_capi`, serializes to `.yrxc.tmp`, atomically moves `.yrxc` into place (`File.Move(..., overwrite: true)`), and finally atomically moves `yara-forge-manifest.json` last.
   - Hidden dotfiles and `*.tmp` files are ignored by the monitor so half-written files never trigger a reload.
3. **Mount-safe change detection & debouncing (`YaraXRulesMonitorHostedService`)**:
   - Uses a `PeriodicTimer` (`HotReload:PollInterval`, default `30s`) rather than `FileSystemWatcher`, which is unreliable across Docker bind mounts, Windows Nano Server volumes, SMB/CIFS, and NFS.
   - Builds a fingerprint over `yara-forge-manifest.json` and `.yrxc`/`.yar`/`.yara` files using path, byte length, `LastWriteTimeUtc`, `CreationTimeUtc`, plus a SHA-256 content hash for files `<= 64 KiB` (so same-length overwrites inside a coarse timestamp tick are still detected).
   - Skips ticks cleanly if a writer holds an exclusive lock (`IOException` / `UnauthorizedAccessException`) and retries on the next tick.
   - Waits `HotReload:DebounceDelay` (default `2s`) and confirms the fingerprint has stabilized before calling `Reload()`.
   - Keeps the last good ruleset live on compile/deserialization errors and remembers the failed fingerprint so errors log once instead of spamming every tick.
4. **Rule loading precedence (`YaraXRulesProvider`)**:
   - `CompiledRulesFilePath` ➡️ `yara-forge-manifest.json` + `.yrxc` in the rules directory ➡️ `.yar`/`.yara` source files in `RulesDirectory` + inline `RuleSources`.
   - In-process sync (`AutoUpdate` or `POST /api/v1/yarax/rules/sync`) hands the compiled `YaraXRules` directly to `SwapRules(...)`, and `YaraXRulesMonitorHostedService` listens to `RulesReloaded` to advance its baseline without reloading twice.
5. **Zero-downtime worker handoff & native lifetime safety**:

```mermaid
sequenceDiagram
    participant Disk as Mounted Folder / Sync
    participant Mon as YaraXRulesMonitorHostedService
    participant Prov as YaraXRulesProvider
    participant Worker as YaraXScannerSession (Worker Thread)
    participant Native as Native YR_RULES / YR_SCANNER

    Note over Prov,Native: Active: Snapshot v1 (refCount=1), Worker holds Scanner(v1) -> YR_RULES(v1)
    Disk->>Mon: New .yrxc + manifest.json stabilized
    Mon->>Prov: Reload()
    Prov->>Native: Deserialize/compile v2 (outside scan path)
    Note over Prov: On error: v1 stays active, exception logged
    Prov->>Prov: Install Snapshot v2 (CurrentVersion = 2)<br/>Release Snapshot v1 provider ref
    Prov-->>Mon: RulesReloaded(v2) -> update baseline

    Note over Worker,Native: In-flight scan on v1 continues uninterrupted<br/>(ScannerHandle holds DangerousAddRef on YR_RULES v1)
    Worker->>Native: Finish in-flight Scan(v1)

    Note over Worker: Next scan arrives
    Worker->>Prov: Lock-free check: CurrentVersion (2) != _loadedVersion (1)
    Worker->>Prov: AcquireRules() -> YaraXRulesLease(v2)
    Worker->>Native: Create Scanner(v2) [DangerousAddRef YR_RULES v2]
    Worker->>Native: Dispose old Scanner(v1) [DangerousRelease YR_RULES v1]
    Note over Native: Last worker disposes Scanner(v1) -> YR_RULES(v1) freed safely
    Worker->>Native: Scan(v2)
```

- Steady-state scans perform **one lock-free `Volatile.Read`** (`_rulesProvider.CurrentVersion == _loadedVersion`).
- Each worker lazily swaps its thread-affine `YaraXScanner` on its next scan via a short-lived `YaraXRulesLease`.
- Native `YR_RULES` memory is freed deterministically only after both the provider and the last worker scanner release their references — zero pauses, zero dropped scans, zero use-after-free.

### 🔒 Option A: External `RuleSync` CLI + Read-Only Mounted Folder

Install `AdaskoTheBeAsT.YaraX.RuleSync` as a `.NET` CLI tool (`yarax-rulesync`) or run it directly from source:

```powershell
# Install as a global .NET tool
dotnet tool install -g AdaskoTheBeAsT.YaraX.RuleSync

# Sync YARA Forge Core (or Extended / Full) into C:\yara-rules
yarax-rulesync --package Core --output C:\yara-rules

# Or run from source and trigger an immediate reload on a running WebApi
dotnet run --project src/AdaskoTheBeAsT.YaraX.RuleSync -- `
  --package Extended `
  --output C:\yara-rules `
  --notify-url http://127.0.0.1:8080/api/v1/yarax/rules/reload
```

#### 📋 All `AdaskoTheBeAsT.YaraX.RuleSync` (`yarax-rulesync`) CLI Options

| Option | Env Fallback | Default | Description |
| --- | --- | --- | --- |
| `-p, --package <Core\|Extended\|Full>` | `YARA_FORGE_PACKAGE` | `Core` | YARA Forge rule tier to download and compile. |
| `-o, --output <directory>` | `YARA_FORGE_OUTPUT` | `rules` | Target directory for `.yrxc` and `yara-forge-manifest.json`. |
| `--tag <release-tag>` | — | Latest | Pin a specific YARA Forge release tag (e.g. `20261129`). |
| `--token <github-token>` | `GITHUB_TOKEN` | — | Optional GitHub token for higher API rate limits. |
| `--force` | — | `false` | Force re-download and recompile even when SHA-256 matches. |
| `--keep-source` | — | `false` | Keep extracted `yara-rules-*.yar` alongside the `.yrxc`. |
| `--relaxed-regex` | — | `false` | Enable YARA-X relaxed regex syntax during compilation. |
| `--ignore-module <name>` | — | — | Ignore a YARA module during compilation (repeatable). |
| `--notify-url <url>` | — | — | Optional `POST` URL called after an update (e.g. `/api/v1/yarax/rules/reload`). |
| `--api-base-url <url>` | — | `https://api.github.com` | Override GitHub Releases API base URL (mirror/proxy). |
| `-?, -h, --help` | — | — | Show help and usage information. |
| `--version` | — | — | Show tool version information. |

### 🤖 Option B: Built-In Scheduled Updater + Writable Mounted Cache

```powershell
docker run --rm -p 127.0.0.1:8080:8080 `
  -e ASPNETCORE_ENVIRONMENT=Development `
  -v /yara-rules:/app/rules `
  -e YaraXConfiguration__YaraForge__AutoUpdate=true `
  -e YaraXConfiguration__YaraForge__Package=Core `
  -e YaraXConfiguration__YaraForge__UpdateInterval=06:00:00 `
  adaskothebeast/yarax-webapi:chiseled
```

Switch tiers or inspect status on the fly:

```powershell
# Inspect active version, rule count, and YARA Forge tag/SHA-256
curl.exe http://127.0.0.1:8080/api/v1/yarax/rules/status

# Switch to Extended on the fly (requires AutoUpdate or AllowOnDemandSync)
curl.exe -X POST "http://127.0.0.1:8080/api/v1/yarax/rules/sync?package=Extended"

# Force an immediate reload from the mounted directory
curl.exe -X POST http://127.0.0.1:8080/api/v1/yarax/rules/reload
```

---

## 📡 HTTP API Reference

| Method & Route | Auth Policy | Purpose | Notable Status Codes |
| --- | --- | --- | --- |
| `POST /api/v1/yarax/scan` | `YaraXScan` | Stream raw bytes (`application/octet-stream`). Optional query params: `includeTags`, `includeMetadata`, `includePatterns`, `fastScan`, `timeoutSeconds`, `maxMatchesPerPattern`. | `200`, `400`, `401`, `403`, `413`, `415`, `429`, `503` |
| `POST /api/v1/yarax/scan/bytes` | `YaraXScan` | Small JSON scan (`application/json`, `YaraXScanBytesRequest` with Base64 `data` + `options`, capped by `MaxJsonScanBytes`). | `200`, `400`, `401`, `403`, `413`, `415`, `429`, `503` |
| gRPC `adaskothebeast.yarax.v1.YaraXScanner` | `YaraXScan` | Optional HTTP/2 gRPC transport (`Grpc:Enabled=true`, optional dedicated `Grpc:Port`) exposing `ScanBytes`, `ScanStream`, `GetRulesInfo`, and `GetRulesStatus` with `yarax-error` status trailers. (`ScanReference` remains on the proto for wire compatibility and returns `StatusCode.Unimplemented` pointing to `AdaskoTheBeAsT.FileScan`.) | `OK`, `InvalidArgument`, `Unauthenticated`, `PermissionDenied`, `ResourceExhausted`, `DeadlineExceeded`, `Unavailable`, `Unimplemented` |
| `GET /api/v1/yarax/rules` | `YaraXScan` | Full metadata for every loaded rule (`YaraXRulesInfo`). | `200`, `401`, `403`, `429`, `503` |
| `GET /api/v1/yarax/rules/status` | `YaraXScan` | Lightweight active ruleset status: version, count, imports, `loadedAtUtc`, and `forgeManifest`. | `200`, `401`, `403`, `429`, `503` |
| `POST /api/v1/yarax/rules/reload` | `YaraXAdmin` | Reload rules immediately from disk / mounted folder. | `200`, `400`, `401`, `403`, `429`, `500` |
| `POST /api/v1/yarax/rules/sync` | `YaraXAdmin` | Sync & hot-swap YARA Forge (`?package=Core\|Extended\|Full&force=false&releaseTag=...`). | `200`, `400`, `401`, `403`, `409` (disabled), `429`, `500` |
| `GET /health/live` · `GET /health/ready` | Anonymous | Minimal plain-text (`Healthy`/`Degraded`/`Unhealthy`) liveness and worker-pool readiness probes. | `200`, `503` |
| `GET /api/v1/diagnostics` | `YaraXAdmin` | Live worker pool queue depth, throughput, and session diagnostics. | `200`, `401`, `403`, `429` |
| `GET /openapi/v1.json` | Config-gated | Built-in OpenAPI 3 specification (`OpenApi:Enabled=true`; disabled in Production by default, gated by `OpenApi:RequireAuthorization`). | `200`, `401`, `403`, `404` |

> 🔐 **Authentication & Security Posture:** Production fails closed (`Authentication:Enabled=true` using `Microsoft.Identity.Web` Entra ID JWT validation with `YaraX.Scan` / `YaraX.Admin` roles/scopes, HSTS/HTTPS redirection, strict `AllowedHosts`, rate limiting, security headers, and RFC 9457 `ProblemDetails`). Setting `Authentication:Enabled=false` is permitted **only** when `ASPNETCORE_ENVIRONMENT=Development` (used automatically by `appsettings.Development.json` for local plain-HTTP debugging and local Docker). Optional JWT revocation (`Authentication:EnableTokenBlacklist=true`) uses an in-memory `IDistributedCache` by default that can be swapped for Redis or SQL Server in multi-instance deployments.

### 🔍 Sample API Responses

**`POST /api/v1/yarax/scan`**

```json
{
  "isMatch": true,
  "matches": [
    {
      "identifier": "AdaskoTheBeAsT_YaraX_SmokeTest_Signature",
      "namespace": "default",
      "tags": ["smoke"],
      "metadata": [
        { "identifier": "author", "type": "String", "value": "AdaskoTheBeAsT" }
      ],
      "patterns": [
        { "identifier": "$marker", "matches": [{ "offset": 7, "length": 37 }] }
      ]
    }
  ]
}
```

**`GET /api/v1/yarax/rules/status`**

```json
{
  "version": 2,
  "ruleCount": 5081,
  "imports": ["pe", "elf", "macho", "math", "hash"],
  "loadedAtUtc": "2026-11-29T12:00:05.1234567+00:00",
  "sourceDescription": "YARA Forge (Core, 20261129): /app/rules/yara-forge-core.yrxc",
  "forgeManifest": {
    "package": "Core",
    "releaseTag": "20261129",
    "compiledFileName": "yara-forge-core.yrxc",
    "compiledSha256": "dfceb7ea0c10c70f76cc993bc5833c9224f9f724681143d5a10f016d0fee35ff",
    "ruleCount": 5081
  }
}
```

---

## 🐳 Docker Containers (Linux & Windows)

Microsoft retired Debian base image tags starting with .NET 10/11 and publishes Ubuntu (`11.0` / `11.0-resolute`), Ubuntu Chiseled (`11.0-resolute-chiseled`), Alpine (`11.0-alpine`), and Azure Linux (`11.0-azurelinux4.0`) runtime images. Because `lib/linux-x64/libyara_x_capi.so` is compiled on Debian 12 (`GLIBC <= 2.36`), it runs across Debian 12/13, Ubuntu 22.04+, Ubuntu Chiseled, and Azure Linux.

| Dockerfile | Target Base | Libc | Best For |
| --- | --- | --- | --- |
| `Dockerfile.chiseled` | Ubuntu Chiseled (distroless, non-root) | glibc | 🏆 **Smallest hardened Linux production image** |
| `Dockerfile.alpine` | Alpine Linux (non-root) | musl | 🏔️ Alpine-standardized clusters |
| `Dockerfile.debian` | Ubuntu glibc (shell + full ICU) | glibc | 🔧 Debugging / shell tooling inside container |
| `Dockerfile` | Windows Nano Server | Windows | 🪟 Windows container hosts |

```powershell
# 🏆 Linux — Ubuntu Chiseled (distroless, non-root, glibc)
docker build -f src/AdaskoTheBeAsT.YaraX.WebApi/Dockerfile.chiseled -t adaskothebeast/yarax-webapi:chiseled .
docker run --rm -p 127.0.0.1:8080:8080 -e ASPNETCORE_ENVIRONMENT=Development -v /yara-rules:/app/rules:ro adaskothebeast/yarax-webapi:chiseled

# 🏔️ Linux — Alpine musl (non-root)
docker build -f src/AdaskoTheBeAsT.YaraX.WebApi/Dockerfile.alpine -t adaskothebeast/yarax-webapi:alpine .
docker run --rm -p 127.0.0.1:8080:8080 -e ASPNETCORE_ENVIRONMENT=Development -v /yara-rules:/app/rules:ro adaskothebeast/yarax-webapi:alpine

# 🔧 Linux — Ubuntu glibc (shell + full ICU)
docker build -f src/AdaskoTheBeAsT.YaraX.WebApi/Dockerfile.debian -t adaskothebeast/yarax-webapi:debian .
docker run --rm -p 127.0.0.1:8080:8080 -e ASPNETCORE_ENVIRONMENT=Development -v /yara-rules:/app/rules:ro adaskothebeast/yarax-webapi:debian

# 🪟 Windows — Nano Server (Windows Docker engine; Windows NAT does not accept a host IP prefix on -p)
docker build -f src/AdaskoTheBeAsT.YaraX.WebApi/Dockerfile -t adaskothebeast/yarax-webapi:latest .
docker run --rm -p 8080:8080 -e ASPNETCORE_ENVIRONMENT=Development -v C:\yara-rules:C:\app\rules:ro adaskothebeast/yarax-webapi:latest

# ⚡ Dual-port REST (8080) + HTTP/2 gRPC (8081)
docker run --rm -p 127.0.0.1:8080:8080 -p 127.0.0.1:8081:8081 `
  -e ASPNETCORE_ENVIRONMENT=Development `
  -e Grpc__Enabled=true `
  -e Grpc__Port=8081 `
  -v /yara-rules:/app/rules:ro `
  adaskothebeast/yarax-webapi:chiseled
```

> 💡 For production container runs, omit `ASPNETCORE_ENVIRONMENT=Development` (or set `Production`) and supply `AllowedHosts`, `AzureAd__TenantId`, `AzureAd__ClientId`, `AzureAd__Audience`, and TLS/reverse-proxy settings (`Https__*`, `ForwardedHeaders__*`).
>
> Looking for the KEDA-ready async cloud worker container images (with Azure/AWS/GCP storage, 10 messaging brokers, and multi-engine scanning)? Use `adaskothebeast/filescan-worker` from **[AdaskoTheBeAsT.FileScan](https://github.com/AdaskoTheBeAsT/AdaskoTheBeAsT.FileScan)** — see the [v1.x -> v2.0.0 Migration Guide](#-migrating-from-v1x-to-v200).

---

## ⚙️ Configuration Reference

### Hosted Worker Pool (`AddYaraXInterop`)

```csharp
builder.Services.AddYaraXInterop(options =>
{
    options.RulesDirectory = "rules";
    options.WorkerCount = 4;
    options.QueueCapacity = 128;
    options.MaxFileBytes = 64L * 1024 * 1024;        // 64 MiB hard cap
    options.MaxInMemoryScanBytes = 4 * 1024 * 1024;  // >4 MiB spills directly to temp spool file
    options.MaxJsonScanBytes = 2 * 1024 * 1024;      // 2 MiB cap for JSON Base64 scan endpoint
    options.SpoolBudgetBytes = 512L * 1024 * 1024;   // 512 MiB total concurrent temp spool budget
    options.MaxConcurrentSpools = 32;
    options.HotReload.Enabled = true;
    options.HotReload.PollInterval = TimeSpan.FromSeconds(30);
    options.YaraForge.AutoUpdate = true;
    options.YaraForge.Package = YaraForgePackage.Core; // Core, Extended, or Full
});
```

Inject `IYaraXScannerService` to scan `ReadOnlyMemory<byte>`, files on disk, or `Stream` instances. Streams are **never disposed** by the scanner; payloads larger than `MaxInMemoryScanBytes` are spooled directly to a temporary file under bounded admission control and deleted right after scanning.

For in-process callers using a reusable `YaraXScanner`, `IsMatch` and `IsMatchFile` return a verdict without building match results. Use `ScanMatches` or `ScanFileMatches` to read selected fields from a scoped match view. `IdentifierEquals` and `NamespaceEquals` compare UTF-8 bytes directly. For a trusted native library, `rules.CreateScanner(useNativeExecutionGuard: false)` skips the Windows per-scan floating-point protection and error-dialog suppression. See the [three-package performance benchmarks](benchmarks/README.md).

### Key `YaraXConfiguration:*` Settings

| Setting (`YaraXConfiguration:*`) | Default | Description |
| --- | --- | --- |
| `MaxFileBytes` | `67108864` (64 MiB) | Maximum allowed payload size (up to 2 GiB). |
| `MaxInMemoryScanBytes` | `4194304` (4 MiB) | Threshold above which streams spill to disk instead of RAM. |
| `MaxJsonScanBytes` | `2097152` (2 MiB) | Maximum decoded payload size for `POST /api/v1/yarax/scan/bytes`. |
| `SpoolBudgetBytes` | `536870912` (512 MiB) | Aggregate disk budget across concurrent temp spool files. |
| `MaxConcurrentSpools` | `32` | Maximum concurrent active spool files before returning `503`. |
| `CleanupAbandonedSpoolFilesOnStartup` | `true` | Cleans orphaned temp spool files left by crashes on startup. |
| `HotReload:Enabled` | `true` | Enables background mounted-folder polling (`YaraXRulesMonitorHostedService`). |
| `HotReload:PollInterval` | `00:00:30` | Interval between directory/file fingerprint checks. |
| `HotReload:DebounceDelay` | `00:00:02` | Stabilization wait after detecting a change before calling `Reload()`. |
| `YaraForge:AutoUpdate` | `false` | Enables built-in startup and scheduled YARA Forge downloads (`YaraForgeRuleUpdaterHostedService`). |
| `YaraForge:AllowOnDemandSync` | `false` | Allows `POST /api/v1/yarax/rules/sync` even when scheduled `AutoUpdate` is disabled. |
| `YaraForge:Package` | `Core` | YARA Forge rule tier: `Core`, `Extended`, or `Full`. |
| `YaraForge:TargetDirectory` | `null` | Output directory for synced artifacts (defaults to `RulesDirectory`). |
| `YaraForge:SyncOnStartup` | `true` | Syncs on startup when `AutoUpdate` is `true` (blocks startup only if no cached package `.yrxc` exists yet). |
| `YaraForge:UpdateInterval` | `06:00:00` | Interval between scheduled YARA Forge update checks. |
| `YaraForge:ReleaseTag` | `null` | Optional pinned release tag (defaults to latest release). |
| `YaraForge:KeepSourceRuleFile` | `false` | Keeps the extracted `.yar` file alongside the compiled `.yrxc` and manifest. |
| `YaraForge:EnforceOutboundUrlValidation` | `true` | Restricts outbound YARA Forge calls/redirects to public HTTPS GitHub hosts (SSRF protection). |
| `YaraForge:MaxDownloadBytes` | `268435456` (256 MiB) | Maximum allowed YARA Forge archive download size. |

### Key `Grpc:*` Settings

| Setting | Default | Description |
| --- | --- | --- |
| `Grpc:Enabled` | `false` | Enables the gRPC `adaskothebeast.yarax.v1.YaraXScanner` service in `WebApi`. |
| `Grpc:Port` | `null` | Optional dedicated HTTP/2 (`h2c`) port (e.g. `8081`) for plain-HTTP dual-port Kestrel alongside `Grpc:HttpPort` (`8080`). |
| `Grpc:HttpPort` | `8080` | HTTP/1.1 REST + health probe port when `Grpc:Port` dual-port mode is active. |
| `Grpc:MaxReceiveMessageSizeBytes` | `null` | Overrides max incoming gRPC message size (defaults to `min(MaxInMemoryScanBytes, MaxFileBytes) + 64 KiB`). |
| `Grpc:MaxSendMessageSizeBytes` | `16777216` | Maximum outbound gRPC response message size (16 MiB). |

> 📊 **Optional OpenTelemetry:** Tracing (`AdaskoTheBeAsT.YaraX` + `AdaskoTheBeAsT.Interop.Execution` worker-pool spans), metrics (`yarax.scans.total`, `yarax.scan.duration`, `yarax.scan.bytes`, `yarax.spool.*`, and `ExecutionDiagnosticNames.SourceName` worker-pool counters), and log export are disabled by default (`OpenTelemetry:Enabled=false`). Enable with `OpenTelemetry:Enabled=true` and configure `OpenTelemetry:OtlpEndpoint` and/or `OpenTelemetry:AzureMonitorConnectionString`.

---

## 🔌 Typed HTTP & gRPC Clients & `IUploadScanner` Integration

### Typed HTTP Client (`IYaraXScannerClient`)

```csharp
builder.Services.AddYaraXHttpClient(options =>
{
    options.Url = "https://yarax.internal.example.com";
    options.Timeout = TimeSpan.FromSeconds(60);

    // Optional Microsoft Entra ID M2M authentication (leave Enabled = false for local Development)
    options.Authentication.Enabled = true;
    options.Authentication.UseManagedIdentity = true;
    options.Authentication.Scope = "api://<api-client-id>/.default";
});

// Supports ScanBytesAsync, ScanStreamAsync (leaves caller stream open), and rules status/reload/sync:
var scanResult = await httpClient.ScanStreamAsync(payloadStream);
```

### Typed gRPC Client (`IYaraXGrpcScannerClient`)

```csharp
builder.Services.AddYaraXGrpcClient(options =>
{
    options.Url = "http://127.0.0.1:8081"; // or https://yarax-grpc.internal.example.com
    options.Timeout = TimeSpan.FromSeconds(60);
    options.ChunkSizeBytes = 64 * 1024;

    // Optional Microsoft Entra ID M2M authentication (leave Enabled = false for local Development)
    options.Authentication.Enabled = true;
    options.Authentication.UseManagedIdentity = true;
    options.Authentication.Scope = "api://<api-client-id>/.default";
});

// Supports ScanBytesAsync, non-disposing chunked ScanStreamAsync, and rules queries.
```

### Drop-In Adapter for `AdaskoTheBeAsT.FileTransfer` (`IUploadScanner`)

`IYaraXScannerService` (in-process), `IYaraXScannerClient` (HTTP), and `IYaraXGrpcScannerClient` (gRPC) all multi-target `net11.0;net10.0` and leave caller streams open, making integration trivial (or use the ready-made `AdaskoTheBeAsT.FileTransfer.Scanner.FileScan` + `AdaskoTheBeAsT.FileScan.Engine.YaraX` packages):

```csharp
public sealed class YaraXUploadScanner(IYaraXScannerService scanner) : IUploadScanner
{
    public long MaximumFileBytes => scanner.MaximumFileBytes;

    public async Task<ScanVerdict> ScanAsync(Stream source, long length, CancellationToken cancellationToken)
    {
        if (length <= 0 || length > MaximumFileBytes)
        {
            return ScanVerdict.Incomplete;
        }

        try
        {
            var result = await scanner.ScanStreamAsync(source, length, cancellationToken: cancellationToken)
                .ConfigureAwait(false);
            return result.IsMatch ? ScanVerdict.Infected : ScanVerdict.Clean;
        }
        catch (YaraXPayloadTooLargeException)
        {
            return ScanVerdict.Incomplete;
        }
        catch (InvalidDataException)
        {
            return ScanVerdict.Incomplete;
        }
        catch (YaraXException)
        {
            return ScanVerdict.Unavailable;
        }
    }
}
```

---

## 🆕 Changes in v3.0.0

**v3.0.0** upgrades the underlying **`AdaskoTheBeAsT.Interop.*`** foundation to **`6.0.0`** and adopts the new v6 interop primitives across `AdaskoTheBeAsT.YaraX.Interop.Core` and `AdaskoTheBeAsT.YaraX.WebApi`.

- **No breaking changes to `AdaskoTheBeAsT.YaraX.*` surfaces:** public C# APIs, REST endpoints, gRPC contracts, and configuration schemas remain unchanged from `v2.0.0`.
- **Why v3.0.0 is a major version bump:** `AdaskoTheBeAsT.YaraX.Interop.Core` (and therefore `AdaskoTheBeAsT.YaraX.Interop` and `AdaskoTheBeAsT.YaraX.WebApi`) now depend transitively on **`AdaskoTheBeAsT.Interop.* 6.0.0`**. Solutions that also reference `AdaskoTheBeAsT.Interop.*` directly or through other packages must align those references to `6.0.0+`.
- **Native packages unchanged:** `AdaskoTheBeAsT.YaraX.Native` and `AdaskoTheBeAsT.YaraX.Native.<rid>` continue to be versioned independently to match upstream VirusTotal YARA-X (`1.25.0`).

### 1. Upgraded `AdaskoTheBeAsT.Interop` Dependencies

| Package | v2.0.0 | v3.0.0 | Project |
| --- | --- | --- | --- |
| `AdaskoTheBeAsT.Interop.Execution` | `3.1.0` | `6.0.0` | `Interop.Core` |
| `AdaskoTheBeAsT.Interop.Execution.Hosting` | `3.1.0` | `6.0.0` | `Interop.Core` |
| `AdaskoTheBeAsT.Interop.Threading` | `5.0.0` | `6.0.0` | `Interop.Core` |
| `AdaskoTheBeAsT.Interop.Unmanaged` | `5.1.0` | `6.0.0` | `Interop.Core` |
| `AdaskoTheBeAsT.Interop.Unmanaged.Generators` *(build-time only, `PrivateAssets="all"`)* | — | `6.0.0` | `Interop.Core` |
| `AdaskoTheBeAsT.Interop.Execution.AspNetCore` | `3.1.0` | `6.0.0` | `WebApi` |

### 2. Adopted `AdaskoTheBeAsT.Interop` v6 Native Interop & Runtime Primitives

- **Source-generated `[NativeApi]` bindings (`YaraXNativeApi`):** Replaced hand-written `UnmanagedLibrary.GetRequiredUnmanagedFunction` delegate lookups across the YARA-X C API with `[NativeApi(CallingConvention.Cdecl)]` / `[NativeExport]` source generation (`AdaskoTheBeAsT.Interop.Unmanaged.Generators`) for direct function-pointer invocation and better AOT compatibility.
- **Zero-allocation unmanaged callbacks (`YaraXCallbackMarshal`, `YaraXBlockScanner`):** Replaced per-call `GCHandle` allocations and pinned managed delegates with `[UnmanagedCallersOnly]` Cdecl function pointers backed by `NativeCallbackStateSlot<T>`, `NativeCallbackStatePool<T>`, and `NativeCallbackExceptionBoundary`.
- **Stack-based native execution frames (`YaraXCompiler`, `YaraXRules`, `YaraXScanner`, `YaraXBlockScanner`):** Switched from `NativeExecutionGuard.EnterScope()` to zero-allocation `NativeExecutionGuard.EnterFrame()`, with dedicated guarded/unguarded scan fast paths in `YaraXScanner`.
- **Hardened handle & native buffer lifetimes:**
  - `YaraXScannerHandle` now derives from `DependentSafeHandle` for atomic parent/child lifetime tracking against `YaraXRulesHandle`.
  - Scanner module data now uses `YaraXModuleDataBuffer` backed by `UnmanagedScratchBuffer` and `NativeUtf8Input.AllocateNullTerminated`.
  - Native UTF-8 slicing and null-character validation delegate to `NativeUtf8View` and `NativeUtf8Input.ValidateNoEmbeddedNull`.
- **Shared native library path resolution (`YaraXNativeLibrary`):** Consolidated platform filename formatting, RID/musl detection, probe-directory lookup, and load-and-bind handling onto `NativeLibraryPathResolver` and `UnmanagedLibrary.LoadAndBind`.
- **Shared versioned hot-reload provider (`YaraXRulesProvider`, `YaraXRulesLease`):** Replaced custom reference-counted snapshot locking with `VersionedResourceProvider<T>` and `VersionedResourceLease<T>` while preserving lock-free version checks, zero-downtime swaps, and the existing `IYaraXRulesProvider` / `RulesReloaded` contract.

### 3. Observability & Build / Tooling Updates

- **Worker-pool OpenTelemetry instrumentation (`WebApi`):** `OpenTelemetryExtensions` now registers `ExecutionDiagnosticNames.SourceName` as both an `ActivitySource` and a `Meter`, automatically exporting `AdaskoTheBeAsT.Interop.Execution` worker-pool traces and metrics alongside `YaraXTelemetry` when `OpenTelemetry:Enabled=true`.
- **Notices, analyzers, and test tooling:** Updated `THIRD-PARTY-NOTICES.txt` for `AdaskoTheBeAsT.Interop.* 6.0.0`, updated build-time Roslyn analyzers (`Meziantou.Analyzer` `3.0.367`, `Microsoft.CodeAnalysis.NetAnalyzers` `11.0.101`, `Microsoft.VisualStudio.Threading.Analyzers` `18.13.4`, `Roslynator.*` `5.1.1`, `SonarAnalyzer.CSharp` `10.38.0.16364`) and test packages (`Microsoft.NET.Test.Sdk` `18.13.0`, `xunit.v3` `4.0.4`, `xunit.analyzers` `2.4.0`, `xunit.runner.visualstudio` `4.0.2`), and resolved all SonarCloud Roslyn and ReSharper InspectCode findings.

### 4. Upgrading from v2.x to v3.0.0

1. Bump `AdaskoTheBeAsT.YaraX.*` packages (`Interop`, `Interop.Core`, `Contracts`, `Client.Http`, `Client.Grpc`, `RuleSync`) to `3.0.0` (keep `AdaskoTheBeAsT.YaraX.Native*` at `1.25.0+`).
2. If your solution also references `AdaskoTheBeAsT.Interop.*` directly or via other libraries, update those references to `6.0.0+`.
3. Rebuild and run your test suite — no `AdaskoTheBeAsT.YaraX.*` code or configuration changes are required.

---

## 🚀 Migrating from v1.x to v2.0.0

In **v2.0.0** ([ADR 0012](docs/adr/0012-slim-yarax-to-layer1-engine.md)), `AdaskoTheBeAsT.YaraX` is slimmed to a pure **Layer 1 scanning engine** with zero sibling repository dependencies. Cloud payload storage, message broker integrations, webhook delivery, storage-reference scanning, and the async worker host have moved to dedicated repositories:

- **Layer 0 — Storage:** [`AdaskoTheBeAsT.Storage`](https://github.com/AdaskoTheBeAsT/AdaskoTheBeAsT.Storage)
- **Layer 0 — Messaging:** [`AdaskoTheBeAsT.Messaging`](https://github.com/AdaskoTheBeAsT/AdaskoTheBeAsT.Messaging)
- **Layer 2 — Multi-Engine Platform:** [`AdaskoTheBeAsT.FileScan`](https://github.com/AdaskoTheBeAsT/AdaskoTheBeAsT.FileScan)

### 1. Drop-In Upgrade (No Code Changes Required)

If you use any of the core Layer 1 packages directly, upgrading from `1.x` to `2.0.0` is a drop-in version bump:

- `AdaskoTheBeAsT.YaraX.Interop` / `AdaskoTheBeAsT.YaraX.Interop.Core` (in-process scanning, worker pool, hot reload, YARA Forge sync)
- `AdaskoTheBeAsT.YaraX.Native` & `AdaskoTheBeAsT.YaraX.Native.<rid>` *(versioned independently to match upstream VirusTotal YARA-X, e.g. `1.25.0` — unchanged)*
- `AdaskoTheBeAsT.YaraX.Contracts`
- `AdaskoTheBeAsT.YaraX.Client.Http` (`ScanBytesAsync`, `ScanStreamAsync`, rules status/reload/sync)
- `AdaskoTheBeAsT.YaraX.Client.Grpc` (`ScanBytesAsync`, `ScanStreamAsync`, rules info/status)
- `AdaskoTheBeAsT.YaraX.RuleSync` (`yarax-rulesync` CLI)
- `AdaskoTheBeAsT.YaraX.WebApi` byte/stream endpoints (`POST /api/v1/yarax/scan`, `POST /api/v1/yarax/scan/bytes`, gRPC `ScanBytes`/`ScanStream`, rules endpoints, health probes)

### 2. Removed Packages & Exact Replacements

| Removed in v2.0.0 (`AdaskoTheBeAsT.YaraX.*`) | Replacement Package (`1.0.0+`) | Repository |
| --- | --- | --- |
| `AdaskoTheBeAsT.YaraX.Storage.Abstractions` | `AdaskoTheBeAsT.Storage.Abstractions` + `AdaskoTheBeAsT.FileScan.Abstractions` | `Storage` / `FileScan` |
| `AdaskoTheBeAsT.YaraX.Storage.FileSystem` | `AdaskoTheBeAsT.Storage.FileSystem` | `Storage` |
| `AdaskoTheBeAsT.YaraX.Storage.Azure` | `AdaskoTheBeAsT.Storage.AzureBlob` | `Storage` |
| `AdaskoTheBeAsT.YaraX.Storage.Aws` | `AdaskoTheBeAsT.Storage.AwsS3` | `Storage` |
| `AdaskoTheBeAsT.YaraX.Storage.GoogleCloud` | `AdaskoTheBeAsT.Storage.GoogleCloud` | `Storage` |
| `AdaskoTheBeAsT.YaraX.Messaging.Abstractions` | `AdaskoTheBeAsT.Messaging.Abstractions` | `Messaging` |
| `AdaskoTheBeAsT.YaraX.Messaging.AzureServiceBus` | `AdaskoTheBeAsT.Messaging.AzureServiceBus` | `Messaging` |
| `AdaskoTheBeAsT.YaraX.Messaging.AzureStorageQueue` | `AdaskoTheBeAsT.Messaging.AzureStorageQueue` | `Messaging` |
| `AdaskoTheBeAsT.YaraX.Messaging.AzureEventHubs` | `AdaskoTheBeAsT.Messaging.AzureEventHubs` | `Messaging` |
| `AdaskoTheBeAsT.YaraX.Messaging.AwsSqs` | `AdaskoTheBeAsT.Messaging.AwsSqs` | `Messaging` |
| `AdaskoTheBeAsT.YaraX.Messaging.AwsSns` | `AdaskoTheBeAsT.Messaging.AwsSns` | `Messaging` |
| `AdaskoTheBeAsT.YaraX.Messaging.AwsEventBridge` | `AdaskoTheBeAsT.Messaging.AwsEventBridge` | `Messaging` |
| `AdaskoTheBeAsT.YaraX.Messaging.GoogleCloudPubSub` | `AdaskoTheBeAsT.Messaging.GoogleCloudPubSub` | `Messaging` |
| `AdaskoTheBeAsT.YaraX.Messaging.Kafka` | `AdaskoTheBeAsT.Messaging.Kafka` | `Messaging` |
| `AdaskoTheBeAsT.YaraX.Messaging.RabbitMq` | `AdaskoTheBeAsT.Messaging.RabbitMq` | `Messaging` |
| `AdaskoTheBeAsT.YaraX.Messaging.RabbitMq.Streams` | `AdaskoTheBeAsT.Messaging.RabbitMq.Streams` | `Messaging` |
| `AdaskoTheBeAsT.YaraX.Verdict.Webhook` | `AdaskoTheBeAsT.Messaging.Webhook` | `Messaging` |
| `AdaskoTheBeAsT.YaraX.Worker` (app & Docker images) | `AdaskoTheBeAsT.FileScan.Worker` (`adaskothebeast/filescan-worker`) | `FileScan` |

### 3. Removed WebApi Endpoints & Configuration Changes

| v1.x Surface | v2.0.0 Behavior | Replacement |
| --- | --- | --- |
| `POST /api/v1/yarax/scan/reference` | **Removed** from `AdaskoTheBeAsT.YaraX.WebApi`. | Deploy `AdaskoTheBeAsT.FileScan.WebApi` (`adaskothebeast/filescan-webapi`) with `AdaskoTheBeAsT.FileScan.Engine.YaraX` and call `POST /api/v1/scan/reference` (or use `AdaskoTheBeAsT.FileScan.Client.Http`). |
| gRPC `YaraXScanner.ScanReference` | Retained in `yarax_scanner.proto` for wire compatibility; returns `StatusCode.Unimplemented`. | Switch reference-scanning callers to `AdaskoTheBeAsT.FileScan.Client.Grpc` against `AdaskoTheBeAsT.FileScan.WebApi`. |
| `YaraXPayloadStores:*` config section | **Removed** from `AdaskoTheBeAsT.YaraX.WebApi`. | Configure payload stores (`FileSystem`, `AzureBlob`, `AwsS3`, `GoogleCloud`, etc.) in `AdaskoTheBeAsT.FileScan.WebApi` or `AdaskoTheBeAsT.FileScan.Worker`. |

### 4. Recommended Migration Steps

1. **In-process or byte/stream HTTP/gRPC callers:** Bump `AdaskoTheBeAsT.YaraX.*` references to `2.0.0` (keep `AdaskoTheBeAsT.YaraX.Native*` at `1.25.0+`), rebuild, and run your test suite.
2. **Sidecar / reference-scan WebApi deployments:** Switch your container image from `adaskothebeast/yarax-webapi` to `adaskothebeast/filescan-webapi` (with the YARA-X engine enabled) and migrate callers from `IYaraXScannerClient.ScanReferenceAsync` to `IFileScanClient` (`AdaskoTheBeAsT.FileScan.Client.Http` / `Client.Grpc`).
3. **Async queue-driven workers:** Replace `adaskothebeast/yarax-worker` with `adaskothebeast/filescan-worker` and replace `YaraX.Storage.*` / `YaraX.Messaging.*` / `YaraX.Verdict.Webhook` references with the corresponding `AdaskoTheBeAsT.Storage.*` and `AdaskoTheBeAsT.Messaging.*` packages.

---

## 🏛️ Architecture & ADRs

`AdaskoTheBeAsT.YaraX` focuses strictly on the Layer 1 native scanning engine (`IYaraXScannerService`, `YaraXSpoolAdmissionGate`, and zero-downtime hot reload in `AdaskoTheBeAsT.YaraX.Interop.Core`), standalone REST + gRPC byte/stream scanning (`WebApi`), and typed clients (`Client.Http`, `Client.Grpc`). Architectural decisions are recorded in [`docs/adr/`](docs/adr/README.md):

```mermaid
flowchart LR
    subgraph Consumers["Callers & Layer 2 Platforms"]
        InProc["In-Process Host<br/>AddYaraXInterop()"]
        FileScan["AdaskoTheBeAsT.FileScan<br/>(Layer 2 Multi-Engine,<br/>Reference Scans & Workers)"]
        HttpClient["AdaskoTheBeAsT.YaraX.Client.Http<br/>& HTTP Callers"]
        GrpcClient["AdaskoTheBeAsT.YaraX.Client.Grpc<br/>ScanBytes, ScanStream"]
    end

    subgraph WebApi["YaraX.WebApi (Optional Standalone Host)"]
        Rest["REST (8080)<br/>POST /scan, /scan/bytes<br/>GET/POST /rules/*"]
        Grpc["gRPC (8081)<br/>ScanBytes, ScanStream<br/>GetRulesInfo, GetRulesStatus"]
    end

    subgraph Core["Layer 1 Core Engine (Interop.Core + Native.<rid>)"]
        Service["IYaraXScannerService<br/>RAM <= 4 MiB | Local Spool > 4 MiB<br/>Thread-Affine Worker Pool"]
        Rules["YaraXRulesProvider<br/>Zero-Downtime Hot Reload<br/>& YARA Forge Sync"]
        Native["VirusTotal YARA-X 1.25.0<br/>(8 RIDs: Win / Linux glibc / Alpine / macOS)"]
    end

    InProc --> Service
    FileScan --> Service
    FileScan --> HttpClient
    FileScan --> GrpcClient
    HttpClient --> Rest
    GrpcClient --> Grpc
    Rest --> Service
    Grpc --> Service

    Rules --> Service
    Service --> Native
```

| ADR | Decision | Status |
| --- | --- | --- |
| [ADR 0001](docs/adr/0001-modular-package-topology-and-aot-contracts.md) | Modular package topology, multi-targeting, and AOT-friendly contracts | Accepted |
| [ADR 0002](docs/adr/0002-process-pinned-native-interop-and-cross-platform-binaries.md) | Process-pinned native interop and multi-platform container binaries | Accepted |
| [ADR 0003](docs/adr/0003-thread-affine-worker-pool-and-direct-to-spool-pipeline.md) | Thread-affine worker pool and bounded direct-to-spool scan pipeline | Accepted |
| [ADR 0004](docs/adr/0004-zero-downtime-hot-reload-and-yara-forge-sync.md) | Zero-downtime hot reload and precompiled YARA Forge synchronization | Accepted |
| [ADR 0005](docs/adr/0005-owasp-hardened-webapi-and-entra-id-auth.md) | OWASP-hardened Web API, fail-closed Entra ID auth, and strict body limits | Accepted |
| [ADR 0006](docs/adr/0006-resilient-typed-http-client-and-observability.md) | Stream-safe resilient HTTP client and zero-dependency core telemetry | Accepted |
| [ADR 0007](docs/adr/0007-reference-payload-stores-local-mount-and-grpc-transport.md) | Reference-based payload stores and gRPC transport *(reference stores superseded by ADR 0012)* | Superseded (in part) |
| [ADR 0008](docs/adr/0008-async-multicloud-worker-and-verdict-callbacks.md) | Async multi-cloud scanning worker and verdict delivery *(moved to `FileScan` by ADR 0012)* | Superseded by 0012 |
| [ADR 0009](docs/adr/0009-split-interop-core-and-per-rid-native-packages.md) | Split `Interop.Core` and per-RID native NuGet packages (amends ADR 0001) | Accepted |
| [ADR 0010](docs/adr/0010-multi-platform-native-build-pipeline-and-yarax-versioning.md) | Multi-platform native build pipeline and upstream YARA-X versioning (amends ADR 0002) | Accepted |
| [ADR 0011](docs/adr/0011-decoupled-messaging-packages-and-broker-ecosystem.md) | Decoupled messaging packages and broker ecosystem *(extracted to `Messaging` & `FileScan` by ADR 0012)* | Superseded by 0012 |
| [ADR 0012](docs/adr/0012-slim-yarax-to-layer1-engine.md) | Slim `AdaskoTheBeAsT.YaraX` to a pure Layer 1 engine (`v2.0.0`) | Accepted |

See [`docs/adr/README.md`](docs/adr/README.md) for the full ADR index and history.

---

## 🧱 Native Library Packaging & Compatibility

Native `yara_x_capi` binaries are split into per-RID NuGet packages (`BSD-3-Clause`) versioned directly from upstream `VirusTotal/yara-x` (`YARAX_VERSION`, e.g. `1.25.0`), decoupled from managed library releases:

- **Batteries-included (all platforms):** install `AdaskoTheBeAsT.YaraX.Interop` (meta-package referencing `AdaskoTheBeAsT.YaraX.Interop.Core` + `AdaskoTheBeAsT.YaraX.Native`).
- **Minimal single-RID deployment (smallest restore/image footprint):** install `AdaskoTheBeAsT.YaraX.Interop.Core` (`MIT`) together with only the required `AdaskoTheBeAsT.YaraX.Native.<rid>` package(s).

| Target | Native NuGet Package | Path in Repo | NuGet Runtime Path | Runtime Dependencies |
| --- | --- | --- | --- | --- |
| 🪟 Windows x64 | `AdaskoTheBeAsT.YaraX.Native.win-x64` | `lib/windows-x64/yara_x_capi.dll` | `runtimes/win-x64/native/yara_x_capi.dll` | `api-ms-win-core-synch-l1-2-0.dll`, `bcryptprimitives.dll`, `kernel32.dll`, `ntdll.dll` (Nano Server compatible) |
| 🪟 Windows ARM64 | `AdaskoTheBeAsT.YaraX.Native.win-arm64` | `lib/windows-arm64/yara_x_capi.dll` | `runtimes/win-arm64/native/yara_x_capi.dll` | Core Windows API sets (`+crt-static`, Nano Server compatible) |
| 🐧 Linux glibc x64 | `AdaskoTheBeAsT.YaraX.Native.linux-x64` | `lib/linux-x64/libyara_x_capi.so` | `runtimes/linux-x64/native/libyara_x_capi.so` | `libgcc_s.so.1`, `libm.so.6`, `libc.so.6` (`GLIBC <= 2.36`, built on Debian 12 Bookworm) |
| 🐧 Linux glibc ARM64 | `AdaskoTheBeAsT.YaraX.Native.linux-arm64` | `lib/linux-arm64/libyara_x_capi.so` | `runtimes/linux-arm64/native/libyara_x_capi.so` | `libgcc_s.so.1`, `libm.so.6`, `libc.so.6` (`GLIBC <= 2.36`, built on Debian 12 Bookworm) |
| 🏔️ Alpine musl x64 | `AdaskoTheBeAsT.YaraX.Native.linux-musl-x64` | `lib/linux-musl-x64/libyara_x_capi.so` | `runtimes/linux-musl-x64/native/libyara_x_capi.so` | `libgcc_s.so.1`, `libc.musl-x86_64.so.1` (preinstalled in `aspnet:11.0-alpine`) |
| 🏔️ Alpine musl ARM64 | `AdaskoTheBeAsT.YaraX.Native.linux-musl-arm64` | `lib/linux-musl-arm64/libyara_x_capi.so` | `runtimes/linux-musl-arm64/native/libyara_x_capi.so` | `libgcc_s.so.1`, `libc.musl-aarch64.so.1` (preinstalled in `aspnet:11.0-alpine`) |
| 🍎 macOS ARM64 | `AdaskoTheBeAsT.YaraX.Native.osx-arm64` | `lib/osx-arm64/libyara_x_capi.dylib` | `runtimes/osx-arm64/native/libyara_x_capi.dylib` | System macOS libraries only (`@rpath/libyara_x_capi.dylib`, `MACOSX_DEPLOYMENT_TARGET=14.0`) |
| 🍎 macOS x64 | `AdaskoTheBeAsT.YaraX.Native.osx-x64` | `lib/osx-x64/libyara_x_capi.dylib` | `runtimes/osx-x64/native/libyara_x_capi.dylib` | System macOS libraries only (`@rpath/libyara_x_capi.dylib`, `MACOSX_DEPLOYMENT_TARGET=14.0`) |

> ⚠️ **Process-Pinned Native Engine:** YARA-X embeds a process-wide `wasmtime` engine with global signal/VEH handlers, so `YaraXNativeLibrary` keeps the loaded native library process-pinned via `AdaskoTheBeAsT.Interop.Unmanaged.PinnedLibraryCache`. On Linux, `YaraXNativeLibrary` automatically detects Alpine/musl vs glibc across both `x64` and `ARM64` and picks the matching `.so`.

### Building & Updating Native Packages

- **All 8 platforms via GitHub Actions (manual):** run `.github/workflows/build-native.yml` (`workflow_dispatch`). It reads the repository variable `YARAX_VERSION` (e.g. `v1.25.0`) for the upstream `VirusTotal/yara-x` tag and `YARAX_NATIVE_PACKAGE_VERSION` (optional; falls back to `YARAX_VERSION` without leading `v`, e.g. `1.25.0`) for the NuGet release version. It builds and ABI-verifies all 8 platforms in parallel, runs a Linux `Interop.Test` smoke test, packs all 9 `AdaskoTheBeAsT.YaraX.Native*` packages, optionally publishes them to NuGet.org via OIDC Trusted Publishing, and can automatically open a PR updating `<YaraXNativePackageVersion>` in `AdaskoTheBeAsT.YaraX.Interop.csproj`.
- **Sync `AdaskoTheBeAsT.YaraX.Interop.csproj` with the latest published native version:**
  ```powershell
  # Query NuGet.org for the latest AdaskoTheBeAsT.YaraX.Native version (verifies all 8 RID packages)
  .\scripts\update-native-package-version.ps1

  # Or pin directly from a YARA-X release tag / YARAX_VERSION environment variable
  .\scripts\update-native-package-version.ps1 -Version v1.25.0
  ```
- **Rebuild the local Linux x64 native binaries via Docker:**
  ```powershell
  .\scripts\build-native-linux.ps1 -Version v1.25.0
  ```

---

## 🛠️ Local Development

```powershell
# Clean build (all 26 projects across net10.0, net11.0 & netstandard2.0 native packages)
dotnet build AdaskoTheBeAsT.YaraX.slnx --no-incremental

# Run the full xUnit v3 + Reqnroll + Alba test suite (unit + integration, zero external containers needed)
dotnet test --solution AdaskoTheBeAsT.YaraX.slnx

# Format code (dotnet format + ReSharper cleanupcode + StyleCop layout fixers)
.\format.ps1
```

---

## 📄 License

The C# adapter is licensed under MIT. The bundled YARA-X native libraries are licensed under BSD 3-Clause.

| Package | NuGet License Expression | Contents |
| --- | --- | --- |
| `AdaskoTheBeAsT.YaraX.Contracts` | `MIT` | Original C# contracts and AOT JSON serializer context. |
| `AdaskoTheBeAsT.YaraX.Client.Http` | `MIT` | Original C# typed HTTP client and auth/resilience handlers. |
| `AdaskoTheBeAsT.YaraX.Client.Grpc` | `MIT` | Original C# typed gRPC client, protobuf contract, and Entra ID auth helpers. |
| `AdaskoTheBeAsT.YaraX.Interop.Core` | `MIT` | Original pure-managed C# wrapper (`AdaskoTheBeAsT.YaraX.Interop.dll`), worker pool, hot reload, and YARA Forge sync (zero bundled binaries). |
| `AdaskoTheBeAsT.YaraX.Native.<rid>` (8 packages) | `BSD-3-Clause` | Precompiled VirusTotal YARA-X C API native library for one RID (`win-x64`, `win-arm64`, `linux-x64`, `linux-arm64`, `linux-musl-x64`, `linux-musl-arm64`, `osx-arm64`, `osx-x64`) + `THIRD-PARTY-NOTICES.txt`. |
| `AdaskoTheBeAsT.YaraX.Native` | `BSD-3-Clause` | Meta-package referencing all per-RID `AdaskoTheBeAsT.YaraX.Native.<rid>` packages + `THIRD-PARTY-NOTICES.txt`. |
| `AdaskoTheBeAsT.YaraX.Interop` | `MIT AND BSD-3-Clause` | Convenience meta-package referencing `AdaskoTheBeAsT.YaraX.Interop.Core` (`MIT`) + `AdaskoTheBeAsT.YaraX.Native` (`BSD-3-Clause`) + `THIRD-PARTY-NOTICES.txt`. |
| `AdaskoTheBeAsT.YaraX.RuleSync` | `MIT AND BSD-3-Clause` | Standalone `.NET` CLI tool (`MIT`) + bundled YARA-X native binaries (`BSD-3-Clause`) + `THIRD-PARTY-NOTICES.txt`. |

See [`LICENSE`](LICENSE) for the MIT license text covering the original C# code, and [`THIRD-PARTY-NOTICES.txt`](THIRD-PARTY-NOTICES.txt) for the full YARA-X BSD 3-Clause copyright notice, conditions, disclaimer, and notices for other bundled components.

> **Compatibility & Non-Endorsement:** YARA-X and VirusTotal are named solely to describe compatibility. This project is an independent wrapper and is not affiliated with, sponsored by, or endorsed by VirusTotal or the YARA-X authors.
