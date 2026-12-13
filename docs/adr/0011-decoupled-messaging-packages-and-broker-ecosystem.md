# 0011: Decoupled messaging abstractions, per-broker packages, and open broker ecosystem

- **Status:** Accepted (amends [ADR 0008](0008-async-multicloud-worker-and-verdict-callbacks.md))
- **Date:** 2026-12-06

## Context

[ADR 0008](0008-async-multicloud-worker-and-verdict-callbacks.md) introduced the async `AdaskoTheBeAsT.YaraX.Worker` architecture with one provider package per hyperscaler (`Storage.Azure`, `Storage.Aws`, `Storage.GoogleCloud`) bundling both object storage (`IYaraXPayloadStore`) and that cloud's messaging SDKs (`IYaraXScanJobSource`, `IYaraXVerdictSink`), while placing `IYaraXScanJobSource` and `IYaraXVerdictSink` inside `AdaskoTheBeAsT.YaraX.Storage.Abstractions`.

As adoption expands to hybrid cloud, on-premises, and open-source broker architectures, coupling object storage with messaging brokers creates four practical problems:

1. **Unnecessary transitive SDKs for storage-only consumers:** Hosts such as `WebApi` or `ScanReference` callers that only need `IYaraXPayloadStore` (Azure Blob, S3, or GCS) pulled in Service Bus, Storage Queues, SQS, SNS, EventBridge, and Pub/Sub client libraries.
2. **Coarse-grained cloud bundles:** Even within one cloud, a worker using Amazon S3 + SQS did not need AWS SNS or EventBridge SDKs, and an Azure Blob + Service Bus deployment did not need Azure Storage Queues or Event Hubs SDKs.
3. **Cross-cloud and open-broker combinations:** Real deployments frequently pair cloud object storage (or `Storage.FileSystem` sidecar volumes) with **Apache Kafka**, **RabbitMQ (AMQP 0-9-1)**, **RabbitMQ Streams**, or **Azure Event Hubs**, without wanting unrelated cloud queue SDKs in the container image.
4. **Heavyweight coupling on verdict-only packages:** `AdaskoTheBeAsT.YaraX.Verdict.Webhook` previously referenced `Storage.Abstractions` (and transitively `Interop.Core`), even though a push-only verdict sink only depends on `Contracts` and messaging abstractions.

## Decision

Extract messaging contracts into a dedicated **`AdaskoTheBeAsT.YaraX.Messaging.Abstractions`** package, purify `Storage.*` packages to focus solely on payload stores and opt-in post-scan object tagging, ship **one NuGet package per messaging broker SDK (10 broker packages total)**, and support fine-grained provider selection in `AdaskoTheBeAsT.YaraX.Worker` backed by opt-in Testcontainers integration tests.

### 1. Layered Package Topology (Full Split)

```mermaid
flowchart TB
    Contracts["AdaskoTheBeAsT.YaraX.Contracts<br/>(MIT · zero cloud/broker deps)"]
    MsgAbs["AdaskoTheBeAsT.YaraX.Messaging.Abstractions<br/>IYaraXScanJobSource · IYaraXScanJobLease<br/>IYaraXVerdictSink · IYaraXVerdictSinkResolver"]
    InteropCore["AdaskoTheBeAsT.YaraX.Interop.Core<br/>(MIT · pure managed YARA-X)"]
    StorageAbs["AdaskoTheBeAsT.YaraX.Storage.Abstractions<br/>IYaraXPayloadStore · IYaraXPostScanAction<br/>IYaraXReferenceScannerService · YaraXScanJobProcessor"]

    subgraph StoragePkgs["Pure Payload Stores (zero queue SDKs)"]
        SFs["Storage.FileSystem"]
        SAz["Storage.Azure<br/>(Blob + index tags)"]
        SAws["Storage.Aws<br/>(S3 + object tags)"]
        SGcp["Storage.GoogleCloud<br/>(GCS + metadata)"]
    end

    subgraph CloudBrokers["Cloud Messaging Packages (1 per SDK)"]
        AzSb["Messaging.AzureServiceBus"]
        AzSq["Messaging.AzureStorageQueue"]
        AzEh["Messaging.AzureEventHubs"]
        AwsSqs["Messaging.AwsSqs"]
        AwsSns["Messaging.AwsSns"]
        AwsEb["Messaging.AwsEventBridge"]
        GcpPs["Messaging.GoogleCloudPubSub"]
    end

    subgraph OpenBrokers["Open Broker & Webhook Packages"]
        Kafka["Messaging.Kafka<br/>(Confluent.Kafka)"]
        Rmq["Messaging.RabbitMq<br/>(RabbitMQ.Client)"]
        RmqS["Messaging.RabbitMq.Streams<br/>(RabbitMQ.Stream.Client)"]
        Hook["Verdict.Webhook<br/>(push-only · no Interop.Core)"]
    end

    MsgAbs --> Contracts
    InteropCore --> Contracts
    StorageAbs --> MsgAbs
    StorageAbs --> InteropCore

    SFs --> StorageAbs
    SAz --> StorageAbs
    SAws --> StorageAbs
    SGcp --> StorageAbs

    AzSb --> MsgAbs
    AzSq --> MsgAbs
    AzEh --> MsgAbs
    AwsSqs --> MsgAbs
    AwsSns --> MsgAbs
    AwsEb --> MsgAbs
    GcpPs --> MsgAbs
    Kafka --> MsgAbs
    Rmq --> MsgAbs
    RmqS --> MsgAbs
    Hook --> MsgAbs
```

Key architectural invariants:

- **`AdaskoTheBeAsT.YaraX.Messaging.Abstractions`** (`MIT`, `net10.0;net11.0`) references **only `AdaskoTheBeAsT.YaraX.Contracts`** (zero native, interop, or storage dependencies). It owns `IYaraXScanJobSource`, `IYaraXScanJobLease`, `IYaraXVerdictSink`, `IYaraXVerdictSinkResolver`, `YaraXVerdictPublishContext`, `YaraXTransientBrokerException`, `YaraXVerdictSinkNotFoundException`, `YaraXBrokerHeaderNames`, and `YaraXScanJobSerializer`.
- **`AdaskoTheBeAsT.YaraX.Storage.Abstractions`** references `Messaging.Abstractions` and `Interop.Core`, keeping `IYaraXPayloadStore`, `IYaraXPayloadStoreResolver`, `IYaraXPostScanAction`, `IYaraXReferenceScannerService`, and `YaraXScanJobProcessor` cleanly together.
- **`AdaskoTheBeAsT.YaraX.Storage.Azure`**, **`Storage.Aws`**, and **`Storage.GoogleCloud`** are pure payload stores (`IYaraXPayloadStore` + opt-in `IYaraXPostScanAction`) with **zero messaging or queue SDK dependencies**.
- **`AdaskoTheBeAsT.YaraX.Verdict.Webhook`** references only `Messaging.Abstractions` (dropping `Storage.Abstractions` and `Interop.Core`) and remains push-only.

### 2. Supported Messaging Broker Ecosystem (10 Packages)

| Package | Underlying SDK | Roles | Notes |
| --- | --- | --- | --- |
| `AdaskoTheBeAsT.YaraX.Messaging.AzureServiceBus` | `Azure.Messaging.ServiceBus` | Job Source + Verdict Sink | Event Grid `BlobCreated` + explicit `YaraXScanJob`, auto lock renewal, DLQ, W3C `traceparent`. |
| `AdaskoTheBeAsT.YaraX.Messaging.AzureStorageQueue` | `Azure.Storage.Queues` | Job Source + Verdict Sink | Event Grid `BlobCreated` + explicit job, visibility timeout renewal, dedicated `AzureStorageQueueVerdictSink`. |
| `AdaskoTheBeAsT.YaraX.Messaging.AzureEventHubs` | `Azure.Messaging.EventHubs` + `.Processor` | Job Source + Verdict Sink | Partitioned consumer via `EventProcessorClient` + Blob checkpointing, producer verdict batching. |
| `AdaskoTheBeAsT.YaraX.Messaging.AwsSqs` | `AWSSDK.SQS` | Job Source + Verdict Sink | S3 / SNS / EventBridge envelope unwrapping + explicit job, `ChangeMessageVisibility` renewal, FIFO support. |
| `AdaskoTheBeAsT.YaraX.Messaging.AwsSns` | `AWSSDK.SimpleNotificationService` | Verdict Sink | Publishes `YaraXScanJobResult` to SNS topics with message attributes and FIFO deduplication/group support. |
| `AdaskoTheBeAsT.YaraX.Messaging.AwsEventBridge` | `AWSSDK.EventBridge` | Verdict Sink | Emits structured `YaraXScanJobResult` events to custom or default EventBridge buses. |
| `AdaskoTheBeAsT.YaraX.Messaging.GoogleCloudPubSub` | `Google.Cloud.PubSub.V1` | Job Source + Verdict Sink | GCS `OBJECT_FINALIZE` + explicit job, streaming pull ack-deadline extension, ordering-key verdict publishing. |
| `AdaskoTheBeAsT.YaraX.Messaging.Kafka` | `Confluent.Kafka` | Job Source + Verdict Sink | Manual offset commits on ack, configurable `AutoOffsetReset`, SASL/TLS settings, W3C headers, DLQ topic forwarding. |
| `AdaskoTheBeAsT.YaraX.Messaging.RabbitMq` | `RabbitMQ.Client` | Job Source + Verdict Sink | Async v7 AMQP 0-9-1 channel API, manual `BasicAck`/`BasicNack`, prefetch QoS, persistent delivery, DLX routing. |
| `AdaskoTheBeAsT.YaraX.Messaging.RabbitMq.Streams` | `RabbitMQ.Stream.Client` | Job Source + Verdict Sink | High-throughput append-only RabbitMQ Streams protocol (port 5552), server-side offset tracking, NAT/container endpoint resolution (`ResolveToConfiguredEndpoint`). |

Brokers intentionally out of scope for the initial release (may be reconsidered later based on demand): Redis Streams, NATS/JetStream, ActiveMQ Artemis, Apache Pulsar, MQTT, IBM MQ, and Solace PubSub+.

### 3. Coarse & Fine-Grained `YaraXWorkerProviders` Scoping

`AdaskoTheBeAsT.YaraX.Worker.csproj` and all four Worker Dockerfiles (`Dockerfile.chiseled`, `Dockerfile.alpine`, `Dockerfile.debian`, `Dockerfile`) accept comma-, semicolon-, or plus-delimited tokens in `YaraXWorkerProviders` (build arg `YARAX_WORKER_PROVIDERS`):

- **Coarse bundle tokens:** `all` (default), `azure`, `aws`, `gcp` (`googlecloud`), `kafka`, `rabbitmq`, `rabbitmq-streams` (`rabbitmqstreams`), `webhook`, `none`.
- **Fine-grained package tokens:** `azure-storage`, `azure-servicebus`, `azure-storagequeue`, `azure-eventhubs`, `aws-s3`, `aws-sqs`, `aws-sns`, `aws-eventbridge`, `gcp-storage`, `gcp-pubsub`.

This allows building minimal, single-purpose worker images such as `YARAX_WORKER_PROVIDERS=aws-s3,kafka,webhook` or `YARAX_WORKER_PROVIDERS=azure-storage,azure-servicebus` without shipping unrelated SDKs.

### 4. Opt-In Testcontainers & Reqnroll BDD Integration Verification

Every messaging, cloud storage, and worker component is verified with fast, zero-Docker unit tests (`test/unit/AdaskoTheBeAsT.YaraX.*.Test`) plus dedicated Reqnroll BDD integration test projects under `test/integ/`:

- **10 per-broker `Messaging.*.IntegrationTest` projects (`net11.0;net10.0`):** Dedicated 1:1 Reqnroll feature/step projects for `Kafka`, `RabbitMq`, `RabbitMq.Streams`, `AzureStorageQueue`, `AzureServiceBus`, `AzureEventHubs`, `AwsSqs`, `AwsSns`, `AwsEventBridge`, and `GoogleCloudPubSub`, so each project pulls only its own Testcontainers module and broker SDK.
- **4 `Storage.*.IntegrationTest` projects (`net11.0;net10.0`):** Always-on `Storage.FileSystem` (`StreamToSpool` + `DirectLocalFileMmap` against real native YARA-X) plus 3 cloud Testcontainers suites for `Storage.Azure` (Azurite Blob ETag pinning + Blob index tags), `Storage.Aws` (LocalStack S3 VersionId pinning + S3 object tags), and `Storage.GoogleCloud` (`fake-gcs-server` generation pinning + GCS object metadata).
- **Standalone always-on protocol & host integration suites:** `Verdict.Webhook` (real Kestrel HMAC/retry/400/SSRF on `net11.0;net10.0`), `Client.Http` (real Kestrel REST/Bearer/401 refresh/503 retry/ProblemDetails on `net11.0;net10.0`), `Client.Grpc` (real Kestrel HTTP/2 unary + multi-chunk streaming/retry/token refresh on `net11.0;net10.0`), `RuleSync` (real Kestrel mock YARA Forge + reload + native `.yrxc` compilation on `net11.0`), `Interop`, `WebApi`, and `Worker` (always-on Alba FileSystem + native YARA-X + HMAC webhook pipeline plus `@container` RabbitMQ + Azurite + native YARA-X + Blob tags + HMAC webhook E2E on `net11.0`).
- **Opt-in `@container` Reqnroll guard (`YARAX_RUN_CONTAINER_TESTS=true`):** A shared `[BeforeScenario("container", Order = 0)]` hook (`test/integ/Shared/ContainerTestHooks.cs`) invokes xUnit v3 `Assert.SkipUnless` when `YARAX_RUN_CONTAINER_TESTS` is not `true`, keeping PR `ci.yml` and local `dotnet test` fast with zero Docker dependency.
- **Dedicated matrix workflow (`.github/workflows/messaging-integration-tests.yml`):** Runs all 13 multi-targeted container projects across **both `net10.0` and `net11.0`** plus `Worker.IntegrationTest` on `net11.0` in parallel on `workflow_dispatch`, weekly schedule, and `main` pushes touching messaging, storage, webhook, worker, or integration test code.

## Alternatives Considered

1. **Keep messaging adapters inside `Storage.Azure`, `Storage.Aws`, and `Storage.GoogleCloud` and add only open-broker packages:** Leaves storage-only consumers pulling queue SDKs and prevents fine-grained cloud builds (e.g., S3 + Kafka without SQS/SNS/EventBridge). Rejected.
2. **One `Messaging.Cloud` or `Messaging.All` package per hyperscaler:** Still forces Service Bus consumers to pull Event Hubs and Storage Queues SDKs, or SQS consumers to pull SNS and EventBridge SDKs. Rejected in favor of 1 package per broker SDK.
3. **Run all Testcontainers suites unconditionally on every PR build:** Adds several minutes of container pulls and emulator startup latency (especially SQL-backed Azure Service Bus and Event Hubs emulators) to routine PRs. Rejected in favor of opt-in `YARAX_RUN_CONTAINER_TESTS=true` + dedicated matrix workflow.

## Consequences

- `Storage.Azure`, `Storage.Aws`, and `Storage.GoogleCloud` become lightweight, pure storage adapters suitable for both `WebApi` reference scanning and `Worker` deployments.
- `AdaskoTheBeAsT.YaraX.Worker` supports any combination of payload store and messaging broker (cloud-native, cross-cloud, or open-source) with minimal container SBOMs via `YARAX_WORKER_PROVIDERS`.
- `Verdict.Webhook` drops its transitive dependency on `Interop.Core`, making it usable in lightweight verdict-forwarding services.
- Existing consumers referencing messaging types directly from `Storage.Azure`, `Storage.Aws`, or `Storage.GoogleCloud` migrate by adding the matching `AdaskoTheBeAsT.YaraX.Messaging.*` package reference.
