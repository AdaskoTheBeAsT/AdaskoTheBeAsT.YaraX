# 0001: Modular package topology, multi-targeting, and AOT-friendly contracts

- **Status:** Accepted
- **Date:** 2026-11-30

## Context

Consumers integrate VirusTotal YARA-X in very different ways: some embed native scanning directly in a .NET worker or CLI, others deploy a hardened standalone microservice behind Microsoft Entra ID, others call that microservice over HTTP from an upload pipeline such as `AdaskoTheBeAsT.FileTransfer`, and air-gapped environments pre-sync rules via a separate CLI tool. Shipping everything in one package would force HTTP clients to pull native Rust binaries (~20+ MiB across OS runtimes) and ASP.NET Core dependencies, and would complicate licensing because the managed C# wrapper is `MIT` while VirusTotal's bundled `yara_x_capi` binaries are `BSD-3-Clause`.

## Decision

Split the solution into five focused projects with strict dependency, TFM, and licensing boundaries:

| Project | TFMs | Artifact | License | Responsibility |
| --- | --- | --- | --- | --- |
| `AdaskoTheBeAsT.YaraX.Contracts` | `net10.0;net11.0` | NuGet Library | `MIT` | Zero-dependency DTOs (`YaraXScanResult`, `YaraXScanOptions`, `YaraXRulesStatus`, `YaraForgeManifest`), `YaraForgePackage`, and source-generated `YaraXJsonSerializerContext` for AOT/trimming safety. |
| `AdaskoTheBeAsT.YaraX.Interop` | `net10.0;net11.0` | NuGet Library | `MIT AND BSD-3-Clause` | Native `yara_x_capi` bindings, bundled x64 native binaries (`win-x64`, `linux-x64`, `linux-musl-x64`), `THIRD-PARTY-NOTICES.txt`, worker pool, hot-reloadable rules provider, spool gate, and YARA Forge sync service. |
| `AdaskoTheBeAsT.YaraX.Client.Http` | `net10.0;net11.0` | NuGet Library | `MIT` | Typed resilient HTTP client (`IYaraXScannerClient`), `NonDisposingStreamContent`, Entra ID M2M token provider, and source-generated client JSON context. Zero native binary dependency. |
| `AdaskoTheBeAsT.YaraX.RuleSync` | `net11.0` | `.NET` Tool (`yarax-rulesync`) | `MIT AND BSD-3-Clause` | `System.CommandLine` CLI reusing `YaraForgeRuleSyncService` to download, SHA-256 verify, and precompile YARA Forge bundles into `.yrxc` for air-gapped mounts. |
| `AdaskoTheBeAsT.YaraX.WebApi` | `net11.0` | Container / App (non-packable) | Deployable | Hardened ASP.NET Core Minimal API (`/api/v1/yarax/...`) with Entra ID auth, rate limiting, Kestrel limits, probes, and optional OpenTelemetry. |

```mermaid
flowchart TB
    Contracts["AdaskoTheBeAsT.YaraX.Contracts<br/>(MIT · net10.0;net11.0 · AOT JSON)<br/>Zero external deps"]
    Interop["AdaskoTheBeAsT.YaraX.Interop<br/>(MIT AND BSD-3-Clause · net10.0;net11.0)<br/>Native x64 binaries + Worker Pool + Hot Reload"]
    Client["AdaskoTheBeAsT.YaraX.Client.Http<br/>(MIT · net10.0;net11.0)<br/>Resilient HTTP Client + Entra M2M"]
    WebApi["AdaskoTheBeAsT.YaraX.WebApi<br/>(Deployable ASP.NET Core · net11.0)<br/>REST API + Hardening + OTel"]
    RuleSync["AdaskoTheBeAsT.YaraX.RuleSync<br/>(MIT AND BSD-3-Clause · .NET Tool)<br/>yarax-rulesync CLI"]

    Contracts --> Interop
    Contracts --> Client
    Contracts --> WebApi
    Interop --> WebApi
    Interop --> RuleSync
```

Shared quality gates are centralized in `Directory.Build.props` (Roslyn, SonarAnalyzer, StyleCop, Meziantou, SecurityCodeScan, Puma Security, AsyncFixer, IDisposableAnalyzers, ParallelChecker) and enforced via `.\format.ps1` and deterministic builds (`DeterministicBuild.targets`).

## Alternatives Considered

1. **Single monolithic package:** Forces HTTP-only consumers (such as `AdaskoTheBeAsT.FileTransfer.Scanner.YaraX`) to carry native Rust binaries and ASP.NET Core references, and mixes `MIT` and `BSD-3-Clause` licensing for pure-managed callers. Rejected.
2. **Reflection-based `System.Text.Json` without source generation:** Prevents NativeAOT/trimming compatibility and makes strict unmapped-property rejection inconsistent between server and client. Rejected.

## Consequences

- Pure-managed callers (`Contracts` + `Client.Http`) take zero native binaries and remain `MIT`-only while multi-targeting `net10.0` and `net11.0`.
- `WebApi` and `RuleSync` share identical compilation, verification, and hot-reload logic via `Interop`.
- Future extensions (gRPC transport, local/cloud payload stores, async worker hosts in ADRs 0007 and 0008) plug into `Contracts` and `Interop` without inflating existing packages.
