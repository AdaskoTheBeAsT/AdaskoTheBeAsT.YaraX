# 0008: Async multi-cloud scanning worker (Azure, AWS, GCP) and verdict delivery

- **Status:** Accepted (package topology amended by [ADR 0011](0011-decoupled-messaging-packages-and-broker-ecosystem.md))
- **Date:** 2026-12-01

> **Amendment Note ([ADR 0011](0011-decoupled-messaging-packages-and-broker-ecosystem.md)):** Messaging contracts (`IYaraXScanJobSource`, `IYaraXVerdictSink`) and broker adapters originally grouped inside `Storage.Abstractions` and `Storage.{Azure,Aws,GoogleCloud}` have been extracted into `AdaskoTheBeAsT.YaraX.Messaging.Abstractions` and 10 dedicated `AdaskoTheBeAsT.YaraX.Messaging.*` broker packages (Azure Service Bus, Azure Storage Queue, Azure Event Hubs, AWS SQS, AWS SNS, AWS EventBridge, Google Cloud Pub/Sub, Apache Kafka, RabbitMQ, and RabbitMQ Streams). `Storage.Azure`, `Storage.Aws`, and `Storage.GoogleCloud` now contain only `IYaraXPayloadStore` and opt-in post-scan tagging. All worker security, TOCTOU pinning, lock-renewal, and verdict-delivery invariants in this ADR remain unchanged.

## Context

Synchronous HTTP and gRPC scanning (ADR 0005, ADR 0007) fits small-to-medium uploads and co-located sidecar deployments well, especially when `AdaskoTheBeAsT.FileTransfer` enforces pre-publish scanning (FileTransfer ADR 0001). However, synchronous scanning reaches practical limits in cloud deployments when:

1. **Files are very large (100 MiB to 2 GiB):** Holding an inbound client HTTP connection open across upload, quarantine transfer, queue wait, and scan triggers gateway/proxy timeouts and ties up web server concurrency slots.
2. **Uploads arrive in bursts:** Synchronous endpoints must shed load via `429 Too Many Requests` or `503 Service Unavailable` (`YaraXStagingBusyException`) once `QueueCapacity` or `SpoolBudgetBytes` is saturated, and non-seekable upload streams cannot be retried automatically.
3. **Clients upload directly to cloud quarantine storage (presigned URL / SAS):** Files land straight in Azure Blob Storage, Amazon S3, or Google Cloud Storage without passing through an application API tier at all.

Because `AdaskoTheBeAsT.FileTransfer` already ships independent storage packages for Azure Blob (`Storage.AzureBlob`), Amazon S3 (`Storage.S3`), and Google Cloud Storage (`Storage.GoogleCloud`) alongside real-time user progress via `UploadProgressHub` (SignalR), `AdaskoTheBeAsT.YaraX` needs a companion asynchronous worker architecture that:

- Works symmetrically across **Azure, AWS, and Google Cloud** without pulling all three cloud SDKs into core packages or single-cloud container images.
- Preserves strict **process isolation and least privilege** (matching FileTransfer ADR 0008): the native YARA-X scanner sandbox must not hold application database credentials, SignalR internals, or unnecessary storage write/delete rights.
- Provides reliable, idempotent **verdict delivery back to `AdaskoTheBeAsT.FileTransfer`** (and optionally other subscribers such as SIEM/audit pipelines).

## Decision

Introduce a decoupled, queue-driven **`AdaskoTheBeAsT.YaraX.Worker`** host backed by modular per-cloud storage/messaging provider packages, using a **broker verdict queue/topic** as the primary callback mechanism and an **optional authenticated webhook sink** as a secondary delivery option.

### 1. Modular Package & Container Topology

Follow the same strict dependency isolation as ADR 0001 and `AdaskoTheBeAsT.FileTransfer` ADR 0002:

- **`AdaskoTheBeAsT.YaraX.Contracts` (AOT-safe, zero cloud deps):**
  - Adds `YaraXScanJob`, `YaraXScanJobResult`, `YaraXScanVerdict`, and `YaraXJobFailureCode`, registered in `YaraXJsonSerializerContext`.
- **`AdaskoTheBeAsT.YaraX.Storage.Abstractions`:**
  - Extends ADR 0007's `IYaraXPayloadStore` with worker pipeline abstractions:
    - `IYaraXScanJobSource` (queue/subscription pull, lock renewal, ack/abandon/dead-letter)
    - `IYaraXVerdictSink` (publishes `YaraXScanJobResult` to a verdict queue/topic or webhook)
    - `IYaraXPostScanAction` (optional opt-in side-effect such as writing object scan tags)
- **Cloud provider packages (one per hyperscaler, independent NuGet packages):**
  - `AdaskoTheBeAsT.YaraX.Storage.Azure`: Azure Blob Storage (`IYaraXPayloadStore`), Azure Service Bus Queue / Azure Storage Queue (`IYaraXScanJobSource`), Service Bus Topic/Queue verdict sink (`IYaraXVerdictSink`), optional Event Grid `BlobCreated` adapter, and optional Blob Index Tag post-scan action. Authenticates via `DefaultAzureCredential` (Managed Identity / AKS Workload Identity).
  - `AdaskoTheBeAsT.YaraX.Storage.Aws`: Amazon S3 (`IYaraXPayloadStore`), Amazon SQS (`IYaraXScanJobSource`), SQS/SNS/EventBridge verdict sink (`IYaraXVerdictSink`), optional S3 Event Notification adapter, and optional S3 Object Tag post-scan action. Authenticates via IAM Role / IRSA / EKS Pod Identity.
  - `AdaskoTheBeAsT.YaraX.Storage.GoogleCloud`: Google Cloud Storage (`IYaraXPayloadStore`), Cloud Pub/Sub pull subscription (`IYaraXScanJobSource`), Cloud Pub/Sub verdict sink (`IYaraXVerdictSink`), optional `OBJECT_FINALIZE` adapter, and optional GCS custom metadata post-scan action. Authenticates via Workload Identity Federation / ADC.
- **`AdaskoTheBeAsT.YaraX.Verdict.Webhook`:**
  - Optional `IYaraXVerdictSink` posting `YaraXScanJobResult` to a **server-configured** callback endpoint with Microsoft Entra ID M2M bearer tokens or HMAC-SHA256 request signing and outbound SSRF validation (reusing the `YaraForgeOutboundValidationHandler` pattern).
- **`AdaskoTheBeAsT.YaraX.Worker` (deployable headless host):**
  - Runs `IYaraXScannerService`, `YaraXRulesMonitorHostedService`, `YaraForgeRuleUpdaterHostedService`, OpenTelemetry, and minimal `/health/live` + `/health/ready` probes (no public upload ingress).
  - Supports provider-scoped build flags / Dockerfiles (e.g. Azure-only, AWS-only, GCP-only) so hardened Ubuntu Chiseled / Alpine images only bundle the cloud SDK actually deployed.

```mermaid
flowchart LR
    subgraph Shared["Cloud-Agnostic Core"]
        Contracts["YaraX.Contracts<br/>YaraXScanJob / YaraXScanJobResult<br/>(zero cloud deps)"]
        Abs["YaraX.Storage.Abstractions<br/>IYaraXPayloadStore<br/>IYaraXScanJobSource<br/>IYaraXVerdictSink"]
        Interop["YaraX.Interop<br/>IYaraXScannerService<br/>SpoolGate + Hot Reload"]
    end

    subgraph Providers["Optional Provider Packages (1 per cloud)"]
        Az["Storage.Azure<br/>Blob + Service Bus / Queue<br/>Managed Identity"]
        Aws["Storage.Aws<br/>S3 + SQS / SNS<br/>IRSA / Pod Identity"]
        Gcp["Storage.GoogleCloud<br/>GCS + Pub/Sub<br/>Workload Identity"]
        Hook["Verdict.Webhook<br/>Allowlisted HTTPS + Entra / HMAC"]
    end

    subgraph Runtime["AdaskoTheBeAsT.YaraX.Worker (Cloud-Scoped Image)"]
        Loop["Worker Consumer Loop<br/>(bounded by WorkerCount & SpoolBudget)<br/>Scaled via KEDA on queue depth"]
        Probes["/health/live & /health/ready<br/>+ OpenTelemetry"]
    end

    Contracts --> Abs
    Abs --> Az
    Abs --> Aws
    Abs --> Gcp
    Abs --> Hook

    Az -.->|"Azure image"| Loop
    Aws -.->|"AWS image"| Loop
    Gcp -.->|"GCP image"| Loop
    Hook -.->|"optional sink"| Loop

    Loop --> Interop
    Loop --- Probes
```

### 2. Multi-Cloud Mapping

All three cloud implementations share identical worker orchestration and security invariants:

| Layer | Azure | AWS | Google Cloud (GCP) |
| --- | --- | --- | --- |
| **Quarantine Store** | Azure Blob Storage | Amazon S3 | Google Cloud Storage |
| **Job Queue** | Service Bus Queue (or Storage Queue) | Amazon SQS (+ DLQ) | Cloud Pub/Sub Pull Subscription (+ DLQ) |
| **Direct-Upload Event (optional)** | Event Grid (`BlobCreated`) | S3 Notifications / EventBridge | GCS Pub/Sub (`OBJECT_FINALIZE`) |
| **Verdict Delivery (primary)** | Service Bus Topic / Queue | SNS Topic / SQS Queue / EventBridge | Cloud Pub/Sub Topic |
| **TOCTOU Pinning** | `VersionId` / `ETag` (`If-Match`) | `VersionId` / `ETag` (`If-Match`) | `Generation` (monotonic `int64`) |
| **Workload Auth** | Managed Identity / Workload Identity | IAM Role / IRSA / Pod Identity | Workload Identity / ADC |
| **Autoscaling** | KEDA Azure Service Bus / Queue scaler | KEDA AWS SQS scaler | KEDA GCP Pub/Sub scaler |

### 3. Decoupled Job & Verdict Contracts (Zero PII, Zero `FileTransfer` Coupling)

`YaraX.Worker` knows nothing about `FileTransfer`, upload tables, user IDs, or SignalR. Both sides communicate strictly via AOT-safe contract records:

```csharp
public enum YaraXScanVerdict
{
    Clean = 0,
    Infected = 1,
    Incomplete = 2,
    Failed = 3,
}

public sealed record YaraXScanJob
{
    public required string JobId { get; init; }           // Caller-generated idempotency key
    public string? CorrelationId { get; init; }           // Distributed trace / correlation ID
    public required string StoreName { get; init; }       // Server-allowlisted store alias
    public required string ObjectKey { get; init; }       // Blob / S3 key / GCS object name
    public string? ExpectedVersion { get; init; }         // ETag, VersionId, or GCS Generation
    public long? ExpectedLength { get; init; }            // Verified before download and after scan
    public YaraXScanOptions? Options { get; init; }
    public string? ReplySinkName { get; init; }           // Optional server-allowlisted verdict sink alias
}

public sealed record YaraXScanJobResult
{
    public required string JobId { get; init; }
    public string? CorrelationId { get; init; }
    public required string StoreName { get; init; }
    public required string ObjectKey { get; init; }
    public string? ScannedVersion { get; init; }          // Exact version/ETag/generation read
    public long ScannedBytes { get; init; }
    public required YaraXScanVerdict Verdict { get; init; }
    public long RulesVersion { get; init; }
    public YaraXScanResult? ScanResult { get; init; }     // Present for Clean / Infected
    public string? FailureCode { get; init; }             // Sanitized code for Incomplete / Failed
    public DateTimeOffset CompletedAtUtc { get; init; }
}
```

### 4. How `YaraX.Worker` Communicates Back to `AdaskoTheBeAsT.FileTransfer`

```mermaid
sequenceDiagram
    participant Client
    participant FT as FileTransfer API
    participant QStore as Quarantine Store
    participant JobQ as Scan Job Queue
    participant Worker as YaraX.Worker
    participant ResQ as Verdict Topic/Queue
    participant Final as Final Storage

    Client->>FT: Upload file (HTTP / Tus / gRPC)
    FT->>QStore: StoreAsync (quarantine)
    QStore-->>FT: StorageReceipt(Id, Version)
    FT->>JobQ: Publish YaraXScanJob(JobId, Store, Id, Version, Length)
    FT-->>Client: 202 Accepted (OperationId, PendingScan)

    JobQ->>Worker: Deliver YaraXScanJob (+ renew lock)
    Worker->>QStore: GetMetadata + OpenRead(pinned Version)
    Worker->>Worker: ScanStreamAsync (RAM <= 4 MiB or local spool)
    Worker->>ResQ: Publish YaraXScanJobResult(JobId, ScannedVersion, Verdict)
    Worker->>JobQ: Ack / Complete message

    ResQ->>FT: Result consumer receives YaraXScanJobResult
    FT->>FT: Verify ScannedVersion == Version & ScannedBytes == Length
    alt Verdict == Clean
        FT->>Final: Promote / copy pinned object to final storage
        FT->>QStore: Delete quarantine object
        FT-->>Client: SignalR UploadProgressHub (Completed)
    else Infected / Incomplete / Failed
        FT->>QStore: Delete or retain quarantined object
        FT-->>Client: SignalR UploadProgressHub (Rejected / Failed)
    end
```

Key design choices in this feedback loop:

1. **Verdict Queue / Topic is the primary return channel:**
   - Survives `FileTransfer` rolling restarts and transient outages without blocking `YaraX.Worker` scan slots.
   - Requires **zero inbound network ingress** from `YaraX.Worker` back to `FileTransfer` and eliminates arbitrary callback-URL SSRF.
   - Supports fan-out (for example, `FileTransfer` consumes verdicts to promote/reject uploads while a security/SIEM consumer independently subscribes to `Infected` verdicts).
2. **Explicit job publication is preferred over raw storage events when `FileTransfer` owns the upload:**
   - Publishing `YaraXScanJob` right after `QuarantineStorage.StoreAsync` returns `StorageReceipt(Id, Version)` gives `YaraX.Worker` the exact `JobId`, `ExpectedVersion`, `ExpectedLength`, and `YaraXScanOptions` without stuffing metadata into object headers.
   - Raw bucket-event adapters (`BlobCreated`, `s3:ObjectCreated:*`, `OBJECT_FINALIZE`) remain supported as an optional `IYaraXScanJobSource` for direct client-to-bucket upload pipelines.
3. **Least-privilege security boundary:**
   - By default, `YaraX.Worker` holds **read-only** permissions on quarantine stores (`Storage Blob Data Reader`, `s3:GetObject` / `s3:GetObjectVersion`, `storage.objects.get`), receive/complete on the job queue, and publish on the verdict topic/queue.
   - `FileTransfer` owns all business state, object promotion to final `IUploadStorage`, quarantine deletion, and user-scoped SignalR notifications (`UploadProgressHub`).
   - Optional `IYaraXPostScanAction` (e.g. writing `yarax-verdict=clean|infected` object tags for cloud ABAC read-denial policies) is disabled by default and requires explicit opt-in.
4. **TOCTOU protection end-to-end:**
   - Versioning (Azure Blob Versioning, S3 Versioning, GCS object `Generation`) must be enabled on quarantine buckets/containers.
   - `YaraX.Worker` pins reads with `If-Match` / `VersionId` / `Generation` and echoes `ScannedVersion` and `ScannedBytes` in `YaraXScanJobResult`.
   - `FileTransfer` must refuse promotion unless `Verdict == Clean`, `ScannedVersion == Receipt.Version`, and `ScannedBytes == ExpectedLength`.
5. **Multi-pod SignalR and disconnect recovery in `FileTransfer`:**
   - Because any `FileTransfer` replica may consume `YaraXScanJobResult`, deployments using `UploadProgressHub` with async scanning must configure a SignalR backplane (Redis or Azure SignalR Service) and provide a `GET` upload-status query endpoint so clients can recover after disconnects.

### 5. Reliability, Backpressure, Lock Renewal & Observability

1. **Bounded pull concurrency:** `YaraX.Worker` limits in-flight jobs to `min(WorkerCount, MaxConcurrentSpools)` and checks `YaraXSpoolAdmissionGate` before downloading, so spikes sit safely in the cloud queue instead of causing `429`/`503` failures.
2. **Active message lock / visibility renewal:** While downloading and scanning large payloads, the job source keeps the message lease alive (Service Bus auto-lock renewal, SQS `ChangeMessageVisibility` heartbeat, Pub/Sub ack-deadline extension) up to a bounded maximum processing deadline.
3. **Transient retry vs. terminal verdict (poison-pill protection):**
   - **Transient faults** (`YaraXStagingBusyException`, cloud storage 429/5xx, transient network errors): abandon/nack with backoff up to `MaxDeliveryCount`, then dead-letter (DLQ).
   - **Terminal faults** (object missing, version mismatch, `YaraXPayloadTooLargeException`, `ScanTimeout`, unknown store/invalid key): emit a terminal `YaraXScanJobResult` (`Incomplete` or `Failed` with sanitized `FailureCode`) to `IYaraXVerdictSink` and **ack/complete** the job so poison files never loop forever. (If publishing the verdict itself fails transiently, abandon so the verdict is not lost.)
4. **Quarantine TTL safety net:** Quarantine buckets/containers must configure a cloud lifecycle expiration rule (typically 24 to 72 hours) to reap orphaned objects from abandoned uploads or DLQ items.
5. **Distributed tracing:** Propagate W3C `traceparent` / `tracestate` via broker message headers (`ApplicationProperties` / `MessageAttributes` / `Attributes`) into `YaraXTelemetry.ActivitySource` so a single OpenTelemetry trace spans upload receipt, queue wait, YARA-X scan, verdict delivery, and final promotion.

```mermaid
flowchart TD
    Pull["Pull YaraXScanJob from Broker<br/>(start lock / visibility heartbeat)"]
    Fetch["GetMetadata + OpenRead pinned to ExpectedVersion<br/>-> ScanStreamAsync"]
    Outcome{"Scan Outcome"}
    Success["Clean or Infected"]
    Terminal["Terminal Error<br/>(Missing / Version Mismatch / > MaxFileBytes / ScanTimeout)"]
    Transient["Transient Error<br/>(StagingBusy / Storage 429 or 5xx / Network)"]
    PubOk["Publish YaraXScanJobResult<br/>(Clean / Infected) to Verdict Sink"]
    PubTerm["Publish YaraXScanJobResult<br/>(Incomplete / Failed) to Verdict Sink"]
    Ack["Ack / Complete Job Message"]
    Abandon["Abandon / Nack with Backoff"]
    MaxDel{"DeliveryCount ><br/>MaxDeliveryCount?"}
    DLQ["Move to Dead-Letter Queue (DLQ)<br/>+ Quarantine TTL cleans object"]

    Pull --> Fetch
    Fetch --> Outcome
    Outcome --> Success
    Outcome --> Terminal
    Outcome --> Transient
    Success --> PubOk
    PubOk -->|Published| Ack
    PubOk -->|Sink transient fault| Abandon
    Terminal --> PubTerm
    PubTerm -->|Published| Ack
    PubTerm -->|Sink transient fault| Abandon
    Transient --> Abandon
    Abandon --> MaxDel
    MaxDel -->|No| Pull
    MaxDel -->|Yes| DLQ
```

## Alternatives Considered

1. **Have `YaraX.Worker` write verdicts directly into `FileTransfer`'s database:** Violates service boundaries, leaks application DB credentials into the native Rust scanner sandbox (contradicting FileTransfer ADR 0008), couples schemas, and still cannot trigger SignalR updates or final storage promotion. Rejected.
2. **Webhook-only callbacks (no verdict queue):** Tightly couples worker scan capacity to `FileTransfer` availability during rollouts, requires exposing an internal HTTP endpoint, and prevents SIEM/audit fan-out. Kept only as an optional `IYaraXVerdictSink` (`Verdict.Webhook`), not the default.
3. **Have `YaraX.Worker` directly promote clean objects and delete infected objects by default:** Requires granting write/delete permissions across both quarantine and production storage buckets to the untrusted-payload scanner process. Rejected as default; object tagging / promotion remains opt-in.
4. **Single monolithic worker image bundling Azure, AWS, and GCP SDKs:** Bloats container images, expands CVE/SBOM footprint, and complicates audits. Rejected in favor of one provider package per cloud and cloud-scoped container builds.
5. **Rely solely on cloud-managed malware scanners (Defender for Storage, GuardDuty Malware Protection):** Cannot execute custom YARA-X rulesets or YARA Forge tiers with deterministic hot-reload control and carries per-GB SaaS pricing. Complementary, not a replacement.

## Consequences

- Handles up to 2 GiB files and spiky multi-cloud upload traffic reliably across Azure, AWS, and GCP without reverse-proxy timeouts, double-hop bandwidth through app APIs, or `429`/`503` storms.
- Preserves strict least privilege and sandbox isolation: `YaraX.Worker` stays read-only on quarantine storage, holds zero PII or DB credentials, and can serve multiple callers beyond `AdaskoTheBeAsT.FileTransfer`.
- Reuses `IYaraXScannerService`, `YaraXSpoolAdmissionGate`, YARA Forge hot reload, and OpenTelemetry instrumentation unchanged across both `WebApi` and `Worker`.
- Introduces eventual consistency on the async path: `FileTransfer` must add a `PendingScan` upload state, a durable result consumer, idempotent promotion/cleanup, a SignalR backplane for scaled-out `UploadProgressHub` notifications, and quarantine bucket lifecycle rules.
- Adds cloud messaging infrastructure (job queue, DLQ, verdict topic/queue) and KEDA scaling configuration per deployed cloud environment.
