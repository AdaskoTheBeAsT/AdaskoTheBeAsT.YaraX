# Architecture Decision Records (ADRs)

This directory records architectural decisions for **AdaskoTheBeAsT.YaraX** — why each package boundary, native lifetime guarantee, worker pool invariant, hot-reload mechanism, security posture, transport, and cloud worker pattern exists, what alternatives were considered, and what trade-offs are accepted.

## ADR Index

| ADR | Title | Status | Area |
| --- | --- | --- | --- |
| [0001](0001-modular-package-topology-and-aot-contracts.md) | Modular package topology, multi-targeting, and AOT-friendly contracts | Accepted | Packaging & Contracts |
| [0002](0002-process-pinned-native-interop-and-cross-platform-binaries.md) | Process-pinned native interop and multi-platform container binaries | Accepted | Native Interop & Containers |
| [0003](0003-thread-affine-worker-pool-and-direct-to-spool-pipeline.md) | Thread-affine worker pool and bounded direct-to-spool scan pipeline | Accepted | Scanning Engine & Memory |
| [0004](0004-zero-downtime-hot-reload-and-yara-forge-sync.md) | Zero-downtime hot reload and precompiled YARA Forge synchronization | Accepted | Rules Lifecycle & Hot Reload |
| [0005](0005-owasp-hardened-webapi-and-entra-id-auth.md) | OWASP-hardened Web API, fail-closed Entra ID auth, and strict body limits | Accepted | Web API Security |
| [0006](0006-resilient-typed-http-client-and-observability.md) | Stream-safe resilient HTTP client and zero-dependency core telemetry | Accepted | Client SDK & Telemetry |
| [0007](0007-reference-payload-stores-local-mount-and-grpc-transport.md) | Reference-based payload stores, read-only local mount fast path, and gRPC transport | Accepted | Transport, Storage & gRPC |
| [0008](0008-async-multicloud-worker-and-verdict-callbacks.md) | Async multi-cloud scanning worker (Azure, AWS, GCP) and verdict delivery | Accepted | Worker, Cloud Stores & Callbacks |
| [0009](0009-split-interop-core-and-per-rid-native-packages.md) | Split Interop.Core and per-RID native NuGet packages (amends 0001) | Accepted | Packaging & Licensing |
| [0010](0010-multi-platform-native-build-pipeline-and-yarax-versioning.md) | Multi-platform native build pipeline and upstream YARA-X versioning (amends 0002) | Accepted | Native CI & Versioning |

## Architecture Overview

Every integration across ADRs 0001–0008 converges on the exact same core engine (`IYaraXScannerService`, `YaraXSpoolAdmissionGate`, `YaraXRulesProvider`, and `YaraXTelemetry` in `AdaskoTheBeAsT.YaraX.Interop`):

```mermaid
flowchart LR
    subgraph Callers["Callers (AdaskoTheBeAsT.FileTransfer & Services)"]
        SyncCaller["Sync UploadPipeline<br/>(HTTP / gRPC / Sidecar)"]
        AsyncCaller["Async Quarantine Flow<br/>(202 Accepted + SignalR Hub)"]
    end

    subgraph SyncPath["Sync Surface (ADRs 0005 & 0007 Accepted)"]
        Rest["WebApi REST (8080)<br/>/scan, /scan/bytes, /scan/reference"]
        Grpc["WebApi gRPC (8081 · ADR 0007)<br/>ScanBytes, ScanStream, ScanReference"]
        Mount["Storage.FileSystem (ADR 0007)<br/>:ro Sidecar Mount (zero-copy mmap)<br/>or Network Mount (StreamToSpool)"]
    end

    subgraph AsyncPath["Async Multi-Cloud Worker (ADR 0008 Accepted)"]
        JobQ["Cloud Job Queue<br/>Service Bus / SQS / Pub/Sub"]
        Worker["AdaskoTheBeAsT.YaraX.Worker<br/>(KEDA scaled, read-only store auth)"]
        CloudStore["Cloud Quarantine Store<br/>Azure Blob / AWS S3 / GCS"]
        VerdictQ["Verdict Topic/Queue<br/>(or optional Webhook Sink)"]
    end

    subgraph Core["Core Engine (ADRs 0001-0004 & 0006 Accepted)"]
        Engine["IYaraXScannerService<br/>Spool Gate + Thread-Affine Worker Pool<br/>+ Zero-Downtime YARA Forge Hot Reload"]
        Native["Process-Pinned YARA-X 1.25.0<br/>(Windows / Linux glibc / Alpine musl)"]
    end

    SyncCaller -->|"Client.Http (ADR 0006)"| Rest
    SyncCaller -->|"Client.Grpc (ADR 0007)"| Grpc
    Rest --> Mount
    Grpc --> Mount
    Rest --> Engine
    Grpc --> Engine
    Mount --> Engine

    AsyncCaller -.->|"1. StoreAsync"| CloudStore
    AsyncCaller -.->|"2. Publish YaraXScanJob"| JobQ
    JobQ -.->|"3. Pull + renew lock"| Worker
    CloudStore -.->|"4. Pinned read (ETag/Version/Gen)"| Worker
    Worker -.-> Engine
    Worker -.->|"5. Publish YaraXScanJobResult"| VerdictQ
    VerdictQ -.->|"6. Promote/Reject + SignalR"| AsyncCaller

    Engine --> Native
```

## Status Definitions

- **Accepted**: Implemented and enforced as a repository invariant.
- **Proposed**: Design agreed in principle and ready for review or incremental implementation.
- **Superseded**: Replaced by a newer ADR (linked in the status line).

## Rollout Sequence (Completed)

1. **ADR 0007 — Completed (`ScanReference`, `Storage.FileSystem`, & gRPC transport):** Added `YaraXScanReferenceRequest` / `YaraXReferenceScanResult` to `Contracts`, shipped `Storage.Abstractions`, `Storage.FileSystem` (`StreamToSpool` default + opt-in `DirectLocalFileMmap` for read-only sidecar mounts), `POST /api/v1/yarax/scan/reference`, gRPC `adaskothebeast.yarax.v1.YaraXScanner` on optional dual-port Kestrel HTTP/2, and `AdaskoTheBeAsT.YaraX.Client.Grpc`.
2. **ADR 0008 — Completed (`Worker`, Multi-Cloud Providers, & `Verdict.Webhook`):** Added `YaraXScanJob`, `YaraXScanJobResult`, `YaraXScanVerdict`, and `YaraXJobFailureCode` to `Contracts`; extended `Storage.Abstractions` with `IYaraXScanJobSource`, `IYaraXVerdictSink`, `IYaraXPostScanAction`, and `YaraXScanJobProcessor`; shipped modular `Storage.Azure` (Blob + Service Bus / Storage Queue + Event Grid), `Storage.Aws` (S3 + SQS + SNS + EventBridge), `Storage.GoogleCloud` (GCS + Pub/Sub), and `Verdict.Webhook` (HMAC-SHA256 / Entra ID + SSRF guard); and shipped headless `AdaskoTheBeAsT.YaraX.Worker` with provider-scoped builds (`YaraXWorkerProviders=azure|aws|gcp|webhook|none|all`) and hardened Dockerfiles.
