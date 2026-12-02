# 0006: Stream-safe resilient HTTP client and zero-dependency core telemetry

- **Status:** Accepted
- **Date:** 2026-11-30

## Context

Callers such as `AdaskoTheBeAsT.FileTransfer` (`YaraXUploadScanner`, FileTransfer ADR 0008) hand `Stream` instances backed by private staged files that must remain open after scanning so subsequent pipeline steps (storage upload or parallel scanners) can read them. Standard `HttpClient` `StreamContent` disposes the caller's stream upon completion, and naive retry policies either buffer gigabyte streams into RAM or crash when attempting to replay a non-seekable stream after a transient failure or `401` token refresh.

At the same time, `AdaskoTheBeAsT.YaraX.Interop` is consumed by apps that may or may not use OpenTelemetry. Taking direct `OpenTelemetry.*` package dependencies in `Interop` would bloat library consumers and create version conflicts.

## Decision

1. **Large-stream-safe typed HTTP client (`AdaskoTheBeAsT.YaraX.Client.Http`):**
   - Expose `IYaraXScannerClient` (`ScanStreamAsync`, `ScanBytesAsync`, `GetRulesInfoAsync`, `GetRulesStatusAsync`, `ReloadRulesAsync`, `SyncYaraForgeRulesAsync`) backed by source-generated `YaraXClientJsonSerializerContext`.
   - Stream uploads via `NonDisposingStreamContent` (80 KiB pooled buffer copy, explicit `Content-Length` propagation, **never** disposes the caller's `Stream`).
   - Apply `Microsoft.Extensions.Http.Resilience` standard resilience with **selective retry gating** (`YaraXHttpRequestOptions.AllowRetryKey`):
     - Enabled for idempotent `GET` requests (`/rules`, `/rules/status`) and seekable scan payloads `<= MaxRetryableContentBytes` (default 4 MiB).
     - Disabled for non-seekable streams, large payloads (`> 4 MiB`), and non-idempotent admin POSTs (`/rules/reload`, `/rules/sync`) so large uploads are never buffered in client memory.
   - Provide `YaraXBearerTokenHandler` + `YaraXEntraTokenProvider` supporting custom `AccessTokenProvider` delegates, `TokenCredential`, Managed/Workload Identity (`DefaultAzureCredential` / `ManagedIdentityCredential`), and MSAL `client_credentials` with proactive early refresh (`ProactiveRefreshMargin`) and one-shot `401` retry when the request is replayable.
   - Parse RFC 9457 `ProblemDetails` (`YaraXProblemDetails`) into structured `HttpRequestException` messages with preserved `HttpStatusCode`.
2. **Zero-dependency core instrumentation (`YaraXTelemetry` + opt-in `OpenTelemetryExtensions`):**
   - Emit all traces and metrics from `AdaskoTheBeAsT.YaraX.Interop` using BCL-only `System.Diagnostics.ActivitySource` (`"AdaskoTheBeAsT.YaraX"`) and `System.Diagnostics.Metrics.Meter` (`"AdaskoTheBeAsT.YaraX"`):
     - Counters & Histograms: `yarax.scans.total`, `yarax.scan.duration`, `yarax.scan.bytes`, `yarax.rules.reloads.total`, `yarax.forge.syncs.total`.
     - Observable Gauges (registered by `YaraXSpoolAndMetricsHostedService`): `yarax.rules.version`, `yarax.rules.count`, worker pool queue/active metrics, and spool utilization (`yarax.spool.*`).
   - Keep `OpenTelemetry.*` and `Azure.Monitor.OpenTelemetry.AspNetCore` strictly inside `AdaskoTheBeAsT.YaraX.WebApi`, disabled by default (`OpenTelemetry:Enabled=false`), with configurable sampling ratio, OTLP exporter, and/or Azure Monitor export.

```mermaid
flowchart LR
    subgraph Client["AdaskoTheBeAsT.YaraX.Client.Http"]
        Caller["Caller (e.g. FileTransfer YaraXUploadScanner)<br/>Caller-owned Stream (not disposed)"]
        ClientSvc["YaraXScannerClient<br/>NonDisposingStreamContent + AllowRetryKey"]
        Res["HttpStandardResilienceHandler<br/>Retries ONLY if GET or seekable <= 4 MiB"]
        AuthH["YaraXBearerTokenHandler<br/>YaraXEntraTokenProvider (proactive refresh)"]
    end

    subgraph Server["AdaskoTheBeAsT.YaraX.WebApi + Interop"]
        Api["WebApi / IYaraXScannerService"]
        Tel["YaraXTelemetry (BCL only)<br/>ActivitySource + Meter<br/>yarax.scans.*, yarax.spool.*, yarax.rules.*"]
        Otel["Optional OpenTelemetry SDK<br/>(OpenTelemetry:Enabled=true)"]
    end

    subgraph Sinks["Telemetry Backends"]
        Otlp["OTLP Collector"]
        AzMon["Azure Monitor / App Insights"]
    end

    Caller --> ClientSvc --> Res --> AuthH -->|"HTTPS + Bearer"| Api
    Api --> Tel
    Tel -.->|"zero overhead when disabled"| Otel
    Otel -.-> Otlp
    Otel -.-> AzMon
```

## Alternatives Considered

1. **Use standard `StreamContent` and default unconditional HTTP retries:** Disposes caller streams unexpectedly and forces full-stream buffering in RAM for retries. Rejected.
2. **Reference `OpenTelemetry.*` packages directly in `AdaskoTheBeAsT.YaraX.Interop`:** Pulls heavy telemetry graphs into every in-process consumer and causes version conflicts in host applications. Rejected in favor of BCL `ActivitySource`/`Meter`.

## Consequences

- `YaraXScannerClient` drops directly into `AdaskoTheBeAsT.FileTransfer` (`IUploadScanner`) without stream-lifetime bugs or hidden memory buffering.
- Any .NET host (including `WebApi`, `Worker`, or third-party apps) can subscribe to `"AdaskoTheBeAsT.YaraX"` traces and metrics without taking forced exporter dependencies.
- Large stream uploads (`> MaxRetryableContentBytes`) are not retried automatically at the HTTP layer; durable retry for very large payloads is addressed by the queue-backed worker in ADR 0008.
