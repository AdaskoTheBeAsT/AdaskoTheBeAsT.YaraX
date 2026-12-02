# 0007: Reference-based payload stores, read-only local mount fast path, and gRPC transport

- **Status:** Accepted
- **Date:** 2026-12-01

## Context

`AdaskoTheBeAsT.YaraX.WebApi` currently accepts scan payloads over HTTP on two endpoints:

- `POST /api/v1/yarax/scan` (`application/octet-stream`): streams directly into memory up to `MaxInMemoryScanBytes` (4 MiB) or into a private temp spool file up to `MaxFileBytes` (default 64 MiB, max 2 GiB), gated by `YaraXSpoolAdmissionGate` (`SpoolBudgetBytes`, `MaxConcurrentSpools`).
- `POST /api/v1/yarax/scan/bytes` (`application/json`): Base64-encoded JSON body capped at `EffectiveMaxJsonScanBytes` (2 MiB).

Inside VirusTotal YARA-X, full-fidelity scanning (`yrx_scanner_scan` and `yrx_scanner_scan_file`) requires either a contiguous memory buffer or a local file that Rust can memory-map (`mmap`). Incremental block mode (`YaraXBlockScanner` / `yrx_scanner_scan_block`) disables format modules (`pe`, `elf`, `hash`), `filesize`, and cross-block matches, making it unsuitable as a general replacement for YARA Forge rulesets (`Core`, `Extended`, `Full`).

When integrated with `AdaskoTheBeAsT.FileTransfer` (`UploadPipeline` + `UploadStaging`, per FileTransfer ADR 0001 and ADR 0008), two concrete inefficiencies and protocol limitations appear on the synchronous scan path:

1. **Double-spooling and local loopback copying in sidecar deployments:** `FileTransfer` already writes each incoming upload to an immutable, GUID-keyed file under `UploadStaging` (`upload-{guid}/{fileKey}`) and closes the writer before calling `IUploadScanner.ScanAsync`. In co-located deployments (such as `FileTransfer`'s `compose.yaml` or Kubernetes sidecar pods), `YaraXUploadScanner` reads that staged file off disk, streams it over HTTP to `YaraX.WebApi`, and `YaraXScannerService` writes it to a second temp spool file before `mmap`-scanning it.
2. **Service-to-service protocol friction over HTTP:**
   - Small payloads sent via `/scan/bytes` incur +33% Base64 encoding overhead.
   - Stream scans pass `YaraXScanOptions` via query string parameters (`BuildScanStreamUri`) rather than a strongly typed binary header.
   - There is no reference-based scan contract (`ScanReference`) capable of scanning an already-staged local file or cloud object without pushing bytes over the API request body.

## Decision

Introduce a cloud-agnostic payload store abstraction, a hardened local/mounted filesystem store with a zero-copy sidecar fast path, an HTTP reference scan endpoint, and a parallel gRPC transport (server + typed client), while preserving the existing HTTP endpoints and keeping `AdaskoTheBeAsT.YaraX.Contracts` and `AdaskoTheBeAsT.YaraX.Interop` free of transport and cloud SDK bloat.

### 1. New Package & Contract Boundaries

Add three focused packages alongside the existing solution topology:

- **`AdaskoTheBeAsT.YaraX.Contracts` (extended, zero external deps, AOT-safe):**
  - `YaraXScanReferenceRequest`: `{ StoreName, ObjectKey, ExpectedVersion?, ExpectedLength?, Options? }`
  - `YaraXReferenceScanResult`: wraps `YaraXScanResult` plus `{ StoreName, ObjectKey, ScannedVersion?, RulesVersion }`
  - Registered in `YaraXJsonSerializerContext` with strict camelCase / `UnmappedMemberHandling.Disallow` compatibility.
- **`AdaskoTheBeAsT.YaraX.Storage.Abstractions`:**
  - Defines `IYaraXPayloadStore`, `IYaraXPayloadStoreResolver`, `YaraXPayloadMetadata`, `YaraXPayloadReadMode`, and `IYaraXReferenceScannerService` (orchestrating metadata checks, version pinning, local fast path vs. safe spool streaming, and telemetry).
- **`AdaskoTheBeAsT.YaraX.Storage.FileSystem`:**
  - Implements `IYaraXPayloadStore` for server-configured mounted directories with strict path jailing and explicit read mode selection (`StreamToSpool` vs. opt-in `DirectLocalFileMmap`).
- **`AdaskoTheBeAsT.YaraX.Client.Grpc`:**
  - Mirrors `AdaskoTheBeAsT.YaraX.Client.Http`: bundles the `.proto` contract, generated client, `IYaraXGrpcScannerClient` (or shared transport-agnostic client abstraction), Entra ID bearer interceptor, and standard gRPC resilience/deadline handling.

### 2. Server-Allowlisted Payload Store Abstraction (`IYaraXPayloadStore`)

Callers **never** supply raw filesystem paths, UNC shares, or arbitrary URLs/SAS links. Every store is registered server-side under a logical `StoreName` alias (eliminating SSRF, path traversal, and confused-deputy vectors by construction):

```csharp
public enum YaraXPayloadReadMode
{
    /// <summary>Default crash-safe mode: read sequentially into RAM or local TempDirectory spool via ScanStreamAsync.</summary>
    StreamToSpool = 0,

    /// <summary>Opt-in zero-copy mode for trusted node-local immutable volumes only (emptyDir / local SSD / Docker volume).</summary>
    DirectLocalFileMmap = 1,
}

public sealed record YaraXPayloadMetadata(
    long Length,
    string? Version = null,
    string? ContentSha256 = null);

public interface IYaraXPayloadStore
{
    string StoreName { get; }

    YaraXPayloadReadMode ReadMode { get; }

    Task<YaraXPayloadMetadata> GetMetadataAsync(
        string objectKey,
        CancellationToken cancellationToken = default);

    Task<(Stream Stream, YaraXPayloadMetadata Metadata)> OpenReadAsync(
        string objectKey,
        string? expectedVersion = null,
        CancellationToken cancellationToken = default);

    /// <summary>
    /// Returns a validated canonical local path ONLY when ReadMode == DirectLocalFileMmap.
    /// Remote or network-mounted stores must always return false.
    /// </summary>
    bool TryResolveTrustedLocalPath(
        string objectKey,
        out string fullPath);
}
```

```mermaid
flowchart TB
    subgraph Callers["Callers (e.g. AdaskoTheBeAsT.FileTransfer)"]
        FT["UploadApi / YaraXUploadScanner"]
        Svc["Internal Microservices"]
    end

    subgraph SharedVol["Shared Sidecar Volume (optional)"]
        Stg["UploadStaging dir<br/>api: rw  |  yarax: ro"]
    end

    subgraph WebApi["AdaskoTheBeAsT.YaraX.WebApi (Kestrel)"]
        HTTP["Port 8080 (HTTP/1.1)<br/>POST /scan, /scan/bytes, /scan/reference<br/>GET /health/live, /health/ready"]
        GRPC["Port 8081 (HTTP/2 h2c / ALPN)<br/>gRPC YaraXScanner<br/>ScanBytes, ScanStream, ScanReference"]
        RefSvc["YaraXReferenceScannerService"]
        Resolver["IYaraXPayloadStoreResolver<br/>(Server-Allowlisted StoreName)"]
        FsStore["Storage.FileSystem<br/>(Path Jail + Reparse-Point Guard)"]
    end

    subgraph Core["AdaskoTheBeAsT.YaraX.Interop"]
        ScannerSvc["IYaraXScannerService<br/>(YaraXSpoolAdmissionGate + Worker Pool)"]
        Spool["Local TempDirectory Spool<br/>(payloads > 4 MiB)"]
        Native["YARA-X Native Engine<br/>yrx_scanner_scan / yrx_scanner_scan_file"]
    end

    FT -->|"1. write immutable file"| Stg
    FT -->|"2. ScanReference (store + key)"| GRPC
    FT -.->|"or HTTP ScanReference / ScanStream"| HTTP
    Svc -->|"ScanBytes / ScanStream / ScanReference"| GRPC

    HTTP --> RefSvc
    GRPC --> RefSvc
    HTTP -->|"ScanStream / ScanBytes"| ScannerSvc
    GRPC -->|"Pipe adapter -> ScanStream"| ScannerSvc

    RefSvc --> Resolver
    Resolver --> FsStore
    FsStore -->|"DirectLocalFileMmap<br/>(trusted local :ro volume)"| ScannerSvc
    FsStore -->|"StreamToSpool<br/>(SMB / NFS / remote store)"| ScannerSvc
    Stg -.->|"read-only access"| FsStore

    ScannerSvc -->|"<= 4 MiB in RAM"| Native
    ScannerSvc -->|"> 4 MiB spooled"| Spool
    Spool -->|"mmap scan_file"| Native
```

Execution flow inside `YaraXReferenceScannerService.ScanReferenceAsync`:

1. Resolve `StoreName` from `IYaraXPayloadStoreResolver` (unknown store -> `400 Bad Request` / `InvalidArgument`).
2. Validate `YaraXScanOptions` against server ceilings (`ScanTimeoutSeconds`, `MaxMatchesPerPattern`).
3. Call `GetMetadataAsync(objectKey)` before transferring any bytes:
   - Missing object -> `404 Not Found` / `NotFound`.
   - `ExpectedVersion` mismatch -> `409 Conflict` / `FailedPrecondition`.
   - `ExpectedLength` mismatch -> `400 Bad Request` / `InvalidArgument`.
   - `Metadata.Length > MaxFileBytes` -> `413 Payload Too Large` / `ResourceExhausted`.
4. Dispatch scan according to `store.ReadMode`:
   - If `DirectLocalFileMmap` and `TryResolveTrustedLocalPath` succeeds: verify the file length and call `IYaraXScannerService.ScanFileAsync(fullPath, options, ct)` directly (zero copy, zero second spool).
   - Otherwise (`StreamToSpool`): call `OpenReadAsync(objectKey, expectedVersion, ct)` and pass `(stream, metadata.Length)` straight into `IYaraXScannerService.ScanStreamAsync(...)`, reusing `MaxInMemoryScanBytes`, `YaraXSpoolAdmissionGate`, and local spool cleanup unchanged.
5. Verify `result.ScannedBytes == metadata.Length` (and `== ExpectedLength` when supplied) before returning `YaraXReferenceScanResult`.

```mermaid
flowchart TD
    Req["ScanReferenceRequest<br/>(StoreName, ObjectKey, ExpectedVersion?, ExpectedLength?)"]
    Resolve{"StoreName in<br/>server allowlist?"}
    Meta["store.GetMetadataAsync(ObjectKey)<br/>+ path/symlink containment check"]
    Exist{"Exists & Version/Length<br/>valid & <= MaxFileBytes?"}
    Mode{"store.ReadMode"}
    Mmap["DirectLocalFileMmap<br/>ScanFileAsync(trustedLocalPath)<br/>Zero-copy mmap"]
    Stream["StreamToSpool<br/>OpenReadAsync(pinnedVersion)<br/>-> ScanStreamAsync (RAM or local spool)"]
    Verify{"ScannedBytes ==<br/>Metadata.Length?"}
    Ok["200 OK / gRPC OK<br/>YaraXReferenceScanResult"]
    Err400["400 / InvalidArgument"]
    ErrGate["404 NotFound / 409 Conflict<br/>413 PayloadTooLarge"]
    ErrInc["Incomplete / InvalidData"]

    Req --> Resolve
    Resolve -->|No| Err400
    Resolve -->|Yes| Meta
    Meta --> Exist
    Exist -->|No| ErrGate
    Exist -->|Yes| Mode
    Mode -->|DirectLocalFileMmap| Mmap
    Mode -->|StreamToSpool| Stream
    Mmap --> Verify
    Stream --> Verify
    Verify -->|Yes| Ok
    Verify -->|No| ErrInc
```

### 3. Mounted Drive Policy & Security Invariants (`Storage.FileSystem`)

Because OS-level mounts hide critical reliability differences, `Storage.FileSystem` enforces explicit configuration per store alias:

| Mount Type | Configured `ReadMode` | Behavior |
| --- | --- | --- |
| Node-local SSD / Kubernetes `emptyDir` / Docker named volume mounted `:ro` into `yarax` | `DirectLocalFileMmap` (opt-in) | Zero-copy `yrx_scanner_scan_file` (`mmap`). Producer must guarantee immutability during scan (write-and-close or atomic rename). |
| Network mount (SMB, NFS, Azure Files, AWS EFS, GCP Filestore) | `StreamToSpool` (**required**) | Sequential `FileStream` copy into RAM or local `TempDirectory` spool via `ScanStreamAsync`. Prevents uncatchable `SIGBUS` / `STATUS_IN_PAGE_ERROR` crashes on network blips or remote truncation. |
| FUSE object-store mounts (`BlobFuse2`, Mountpoint for S3, `gcsfuse`) | **Unsupported / Discouraged** | Breaks unprivileged Ubuntu Chiseled containers (`cap_drop: ALL`, non-root) and obscures ETag/VersionId semantics. Use native SDK stores (ADR 0008). |

Mandatory filesystem containment checks on every `objectKey`:

- Normalize separators and reject empty keys, leading `/` or `\`, rooted paths, Windows drive prefixes (`C:`), UNC paths (`\\server\share`), control characters / null bytes, `..` traversal segments, and NTFS alternate data streams (`:`).
- Resolve `Path.GetFullPath(Path.Combine(rootFullPath, relativeKey))` and confirm it remains strictly under `rootFullPath + Path.DirectorySeparatorChar`.
- Inspect **every directory segment from `rootFullPath` to the target file** and reject any `FileAttributes.ReparsePoint` (symlinks, directory junctions, mount points) to block symlink escape attacks.
- Reject non-regular files (directories, FIFOs, devices).

#### Sidecar Integration Note for `AdaskoTheBeAsT.FileTransfer`

- In `compose.yaml` / Kubernetes sidecar pods, mount `FileTransfer`'s staging volume `:rw` on `UploadApi` and **`:ro`** on `yarax` (fully compatible with `read_only: true`, `cap_drop: ALL`, `no-new-privileges:true`, and Ubuntu Chiseled).
- `UploadStaging` already creates immutable GUID-keyed files (`upload-{guid}/{fileKey}`) and closes the writer prior to `LockForRead()`.
- Because `FileTransfer`'s `.UseParallelScanners()` wraps the staged file in `ConcurrentStreamViews` (FileTransfer ADR 0007), `source` is not guaranteed to be a raw `FileStream`. `FileTransfer` should expose an optional `IStagedUploadScanner` interface (or staged key metadata) so `YaraXUploadScanner` can invoke `ScanReference` cleanly in both sequential and parallel scanner modes, falling back automatically to `ScanStream` when no shared mount is configured.

### 4. HTTP Reference Endpoint

Add a versioned endpoint to `YaraXEndpoints`:

- `POST /api/v1/yarax/scan/reference` (`application/json`, `YaraXScanReferenceRequest` -> `YaraXReferenceScanResult`)
- Protected by `YaraXAuthConstants.ScanPolicy` and `ScanRateLimitPolicy`, bounded by Kestrel's small default JSON body limit (`DefaultMaxRequestBodySize`, 64 KiB).
- Domain exception mapping in `YaraXExceptionHandler`:
  - Unknown store / invalid key -> `400 Bad Request`
  - Object not found -> `404 Not Found`
  - Version / ETag mismatch -> `409 Conflict`
  - `YaraXPayloadTooLargeException` -> `413 Payload Too Large`
  - `YaraXStagingBusyException` / `ScanTimeout` -> `503 Service Unavailable`

### 5. gRPC Transport (`adaskothebeast.yarax.v1.YaraXScanner`)

Add an optional gRPC endpoint inside `AdaskoTheBeAsT.YaraX.WebApi` (enabled via `Grpc:Enabled`) and a matching `AdaskoTheBeAsT.YaraX.Client.Grpc` package:

```protobuf
syntax = "proto3";
package adaskothebeast.yarax.v1;
option csharp_namespace = "AdaskoTheBeAsT.YaraX.Grpc.V1";

service YaraXScanner {
  // Small binary payloads (<= MaxInMemoryScanBytes) without JSON Base64 overhead.
  rpc ScanBytes (ScanBytesRequest) returns (ScanResponse);

  // Large payloads streamed in 64-128 KiB chunks with typed leading header.
  rpc ScanStream (stream ScanStreamRequest) returns (ScanResponse);

  // Zero-copy local sidecar mount or configured remote object store reference.
  rpc ScanReference (ScanReferenceRequest) returns (ScanReferenceResponse);

  rpc GetRulesInfo (GetRulesInfoRequest) returns (RulesInfoResponse);
  rpc GetRulesStatus (GetRulesStatusRequest) returns (RulesStatusResponse);
}

message ScanStreamRequest {
  oneof payload {
    ScanStreamHeader header = 1; // Must be the first message.
    bytes chunk = 2;             // Subsequent binary chunks (64-128 KiB).
  }
}
```

Key gRPC design and hosting rules:

1. **Stream bridging without duplication:** `ScanStream` wraps `IAsyncStreamReader<ScanStreamRequest>` in a bounded `System.IO.Pipelines.Pipe` / `Stream` adapter enforcing:
   - First message must be `header`; subsequent messages must be `chunk` (otherwise `InvalidArgument`).
   - Cumulative bytes must never exceed `MaxFileBytes` (otherwise `ResourceExhausted`) and must match `expected_length` when declared.
   - Feeds directly into `IYaraXScannerService.ScanStreamAsync(...)`, reusing the in-memory cutoff, `YaraXSpoolAdmissionGate`, worker pool, and telemetry.
2. **Kestrel dual-port HTTP/2 hosting (`GrpcSettings`):**
   - Over TLS, REST (HTTP/1.1 + HTTP/2) and gRPC (HTTP/2) can share a port via ALPN (`HttpProtocols.Http1AndHttp2`).
   - Over plain HTTP (`h2c`, typical for internal Kubernetes sidecars and Docker Compose networks), Kestrel cannot negotiate HTTP/1.1 and HTTP/2 on the same unencrypted port. Configure a dedicated gRPC listener port (default e.g. `8081`, `HttpProtocols.Http2`) while keeping `8080` (`HttpProtocols.Http1`) for REST and `/health/live`, `/health/ready`.
3. **Security and error parity:**
   - Apply `[Authorize(Policy = YaraXAuthConstants.ScanPolicy)]` and `ScanRateLimitPolicy` to gRPC methods.
   - Keep `MaxReceiveMessageSize` tight (e.g. `MaxInMemoryScanBytes + 64 KiB`, default ~4 MiB) so no single protobuf frame can allocate huge LOH buffers.
   - Map domain exceptions via a gRPC server interceptor to canonical status codes + a sanitized `yarax-error` metadata trailer:
     - Invalid options/key/store -> `InvalidArgument`
     - Missing object -> `NotFound`
     - Version/ETag mismatch -> `FailedPrecondition`
     - Payload > `MaxFileBytes` or rate-limited -> `ResourceExhausted`
     - `YaraXStagingBusyException` -> `Unavailable`
     - `ScanTimeout` -> `DeadlineExceeded`

## Alternatives Considered

1. **Mount cloud buckets with FUSE (`BlobFuse2`, Mountpoint for S3, `gcsfuse`) instead of `IYaraXPayloadStore`:** Requires elevated container capabilities / FUSE device access, violating the hardened non-root Ubuntu Chiseled container model, and loses clean HTTP status codes and ETag/VersionId pinning. Rejected.
2. **Allow direct `yrx_scanner_scan_file` (`mmap`) over SMB/NFS network mounts:** Exposes the Rust/CLR host process to uncatchable `SIGBUS` / `STATUS_IN_PAGE_ERROR` crashes on transient network errors or remote file modification. Rejected; network mounts must use `StreamToSpool`.
3. **Stream chunks directly into `YaraXBlockScanner` (`yrx_scanner_scan_block`):** Drops `pe`, `elf`, `hash`, `filesize`, and cross-block matches required by YARA Forge rulesets. Rejected for general scanning.
4. **Replace HTTP endpoints with gRPC:** Breaks simple `curl`/non-gRPC callers and environments behind HTTP/1.1-only gateways. Rejected; keep REST and add gRPC as an opt-in high-throughput internal transport.
5. **Accept raw file paths or arbitrary SAS/HTTP URLs in `ScanReference`:** Introduces path traversal, NTLM hash leakage (`\\attacker\share`), and SSRF risks. Rejected in favor of server-configured `StoreName` allowlists.

## Consequences

- Zero-copy, zero-network-transfer synchronous scanning when `AdaskoTheBeAsT.FileTransfer` and `AdaskoTheBeAsT.YaraX.WebApi` run as sidecars with a read-only shared staging volume (`emptyDir` / Docker volume), while keeping `cap_drop: ALL` and `read_only: true`.
- Strongly typed, Base64-free binary gRPC transport for internal microservice callers on separate nodes, reusing 100% of `IYaraXScannerService` spooling, admission budgeting, and worker pool logic.
- Clean foundation (`IYaraXPayloadStore` + `ScanReference`) that cloud object stores (Azure Blob, AWS S3, GCS) plug into directly in ADR 0008 without touching `AdaskoTheBeAsT.YaraX.Interop`.
- Additional operational surface: deployments enabling plain-HTTP gRPC must expose and route a dedicated HTTP/2 port (and configure L7 HTTP/2 load balancing in Kubernetes when scaling beyond sidecar loopback).
- `DirectLocalFileMmap` places an explicit immutability contract on the producer; misconfiguring a network mount as `DirectLocalFileMmap` risks native process crashes, so `StreamToSpool` remains the safe default.
