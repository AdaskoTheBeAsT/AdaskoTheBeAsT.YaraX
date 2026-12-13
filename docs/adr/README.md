# Architecture Decision Records (ADRs)

This directory records architectural decisions for **AdaskoTheBeAsT.YaraX** — why each package boundary, native lifetime guarantee, worker pool invariant, hot-reload mechanism, security posture, transport, and Layer 1 engine boundary exists, what alternatives were considered, and what trade-offs are accepted.

## ADR Index

| ADR | Title | Status | Area |
| --- | --- | --- | --- |
| [0001](0001-modular-package-topology-and-aot-contracts.md) | Modular package topology, multi-targeting, and AOT-friendly contracts | Accepted | Packaging & Contracts |
| [0002](0002-process-pinned-native-interop-and-cross-platform-binaries.md) | Process-pinned native interop and multi-platform container binaries | Accepted | Native Interop & Containers |
| [0003](0003-thread-affine-worker-pool-and-direct-to-spool-pipeline.md) | Thread-affine worker pool and bounded direct-to-spool scan pipeline | Accepted | Scanning Engine & Memory |
| [0004](0004-zero-downtime-hot-reload-and-yara-forge-sync.md) | Zero-downtime hot reload and precompiled YARA Forge synchronization | Accepted | Rules Lifecycle & Hot Reload |
| [0005](0005-owasp-hardened-webapi-and-entra-id-auth.md) | OWASP-hardened Web API, fail-closed Entra ID auth, and strict body limits | Accepted | Web API Security |
| [0006](0006-resilient-typed-http-client-and-observability.md) | Stream-safe resilient HTTP client and zero-dependency core telemetry | Accepted | Client SDK & Telemetry |
| [0007](0007-reference-payload-stores-local-mount-and-grpc-transport.md) | Reference-based payload stores, read-only local mount fast path, and gRPC transport | Superseded (in part) by 0012 | Transport, Storage & gRPC |
| [0008](0008-async-multicloud-worker-and-verdict-callbacks.md) | Async multi-cloud scanning worker (Azure, AWS, GCP) and verdict delivery (amended by 0011) | Superseded by 0012 | Worker, Cloud Stores & Callbacks |
| [0009](0009-split-interop-core-and-per-rid-native-packages.md) | Split Interop.Core and per-RID native NuGet packages (amends ADR 0001) | Accepted | Packaging & Licensing |
| [0010](0010-multi-platform-native-build-pipeline-and-yarax-versioning.md) | Multi-platform native build pipeline and upstream YARA-X versioning (amends ADR 0002) | Accepted | Native CI & Versioning |
| [0011](0011-decoupled-messaging-packages-and-broker-ecosystem.md) | Decoupled messaging abstractions, per-broker packages, and open broker ecosystem (amends 0008) | Superseded by 0012 | Messaging & Broker Ecosystem |
| [0012](0012-slim-yarax-to-layer1-engine.md) | Slim AdaskoTheBeAsT.YaraX to a pure Layer 1 engine (`v2.0.0`, moves Worker & Storage/Messaging to `FileScan`/`Storage`/`Messaging`) | Accepted | Layer 1 Engine Scope |

## Architecture Overview (v2.0.0 Layer 1 Scope)

Starting in **v2.0.0** (ADR 0012), `AdaskoTheBeAsT.YaraX` focuses strictly on the Layer 1 scanning engine (`IYaraXScannerService`, `YaraXSpoolAdmissionGate`, `YaraXRulesProvider`, and `YaraXTelemetry` in `AdaskoTheBeAsT.YaraX.Interop.Core`), standalone byte/stream REST + gRPC scanning (`YaraX.WebApi`), and typed clients (`Client.Http`, `Client.Grpc`). Multi-engine orchestration, storage-reference scanning, and KEDA async workers live in `AdaskoTheBeAsT.FileScan` on top of Layer 0 `AdaskoTheBeAsT.Storage` and `AdaskoTheBeAsT.Messaging`:

```mermaid
flowchart LR
    subgraph Consumers["Callers & Layer 2 Platforms"]
        InProc["In-Process Host<br/>AddYaraXInterop()"]
        FileScan["AdaskoTheBeAsT.FileScan<br/>(Multi-Engine, Reference Scans & Worker)"]
        HttpClient["AdaskoTheBeAsT.YaraX.Client.Http"]
        GrpcClient["AdaskoTheBeAsT.YaraX.Client.Grpc"]
    end

    subgraph WebApi["YaraX.WebApi (ADRs 0005, 0007, 0012)"]
        Rest["REST (8080)<br/>POST /scan, /scan/bytes<br/>GET/POST /rules/*"]
        Grpc["gRPC (8081)<br/>ScanBytes, ScanStream<br/>GetRulesInfo, GetRulesStatus"]
    end

    subgraph Core["Core Engine (ADRs 0001-0004, 0006, 0009-0010)"]
        Engine["IYaraXScannerService<br/>Spool Gate + Thread-Affine Worker Pool<br/>+ Zero-Downtime YARA Forge Hot Reload"]
        Native["Process-Pinned YARA-X 1.25.0<br/>(8 RIDs: Win / Linux glibc / Alpine / macOS)"]
    end

    InProc --> Engine
    FileScan --> Engine
    FileScan --> HttpClient
    FileScan --> GrpcClient
    HttpClient --> Rest
    GrpcClient --> Grpc
    Rest --> Engine
    Grpc --> Engine
    Engine --> Native
```

## Status Definitions

- **Accepted**: Implemented and enforced as a repository invariant.
- **Proposed**: Design agreed in principle and ready for review or incremental implementation.
- **Superseded**: Replaced by a newer ADR (linked in the status line).

## Rollout History

1. **ADRs 0001–0006 — Core Interop, Worker Pool, Hot Reload, WebApi, and HTTP Client:** Established the process-pinned YARA-X wrapper, direct-to-spool worker pool, zero-downtime YARA Forge hot reload, hardened REST WebApi, and resilient typed HTTP client.
2. **ADRs 0007–0008 — gRPC Transport, Reference Stores, and Async Worker (v1.x):** Added gRPC transport (`Client.Grpc`), reference payload stores, and async cloud worker prototyping.
3. **ADRs 0009–0010 — `Interop.Core` + 8 Per-RID Native Packages:** Split pure-managed `Interop.Core` (`MIT`) from 8 upstream-versioned `Native.<rid>` packages (`BSD-3-Clause`) plus `Native` / `Interop` meta-packages and automated 8-platform native CI builds.
4. **ADR 0011 — Decoupled Messaging & Storage Prototyping (v1.x):** Separated pure payload stores from 10 broker adapters before extracting both into standalone Layer 0 repositories.
5. **ADR 0012 — v2.0.0 Layer 1 Engine Slimming (Current):** Removed duplicated Layer 0/Layer 2 storage, messaging, webhook, reference-scan, and worker packages from `AdaskoTheBeAsT.YaraX` (now hosted in `AdaskoTheBeAsT.Storage`, `AdaskoTheBeAsT.Messaging`, and `AdaskoTheBeAsT.FileScan`), leaving `AdaskoTheBeAsT.YaraX` `v2.0.0` with zero sibling repository dependencies.
