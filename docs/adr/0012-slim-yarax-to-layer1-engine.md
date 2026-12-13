# ADR 0012: Slim AdaskoTheBeAsT.YaraX to a Pure Layer 1 Engine

- **Status:** Accepted
- **Date:** 2026-12-09
- **Supersedes (in part):** ADR 0007 (reference payload stores in WebApi), ADR 0008 (async worker & cloud stores in YaraX), ADR 0011 (messaging broker wiring in YaraX)

## Context

Following the extraction of Layer 0 foundational repositories (`AdaskoTheBeAsT.Messaging` and `AdaskoTheBeAsT.Storage`) and the introduction of the Layer 2 multi-engine scanning platform (`AdaskoTheBeAsT.FileScan`), `AdaskoTheBeAsT.YaraX` duplicated the worker host, cloud payload store adapters, reference-scanning pipeline, and broker consumer/verdict loop that `AdaskoTheBeAsT.FileScan` already orchestrates across ClamAV, YARA-X, and future engines.

Keeping both `AdaskoTheBeAsT.YaraX.Worker` and `AdaskoTheBeAsT.FileScan.Worker` (and `YaraX.Storage.Abstractions` alongside `FileScan.Abstractions`) created ambiguous deployment guidance, redundant maintenance across Layer 0 upgrades, and unnecessary `Messaging`/`Storage` dependencies on a single-engine repository.

## Decision

1. **Pure Layer 1 Engine Scope:** `AdaskoTheBeAsT.YaraX` focuses strictly on VirusTotal YARA-X native interop, zero-downtime hot reload, YARA Forge rule synchronization, lightweight REST + gRPC byte/stream scanning (`AdaskoTheBeAsT.YaraX.WebApi`), and typed clients (`AdaskoTheBeAsT.YaraX.Client.Http`, `AdaskoTheBeAsT.YaraX.Client.Grpc`).
2. **Removed Layer 2 Duplication:**
   - Removed `AdaskoTheBeAsT.YaraX.Worker`, `AdaskoTheBeAsT.YaraX.Storage.Abstractions`, their unit/integration test suites, and `.github/workflows/messaging-integration-tests.yml`.
   - Removed all `AdaskoTheBeAsT.Messaging.*`, `AdaskoTheBeAsT.Storage.*`, and `Testcontainers.*` dependencies from `Directory.Build.props`, `YaraX.WebApi`, and Dockerfiles.
   - Removed `/api/v1/yarax/scan/reference` from `YaraX.WebApi`.
3. **Wire Compatibility Preserved:** `AdaskoTheBeAsT.YaraX.Contracts`, `yarax_scanner.proto`, `AdaskoTheBeAsT.YaraX.Client.Http` (already published on NuGet.org at `1.1.0`), and `AdaskoTheBeAsT.YaraX.Client.Grpc` retain their existing public surface; gRPC `ScanReference` returns `StatusCode.Unimplemented` directing callers to `AdaskoTheBeAsT.FileScan`.

## Consequences

- `AdaskoTheBeAsT.YaraX` builds and tests completely standalone with zero sibling repository dependencies.
- `AdaskoTheBeAsT.FileScan` is the single Layer 2 platform for multi-engine orchestration, storage-reference scanning, async cloud worker processing, and verdict callbacks.
