# 0005: OWASP-hardened Web API, fail-closed Entra ID auth, and strict body limits

- **Status:** Accepted
- **Date:** 2026-11-30

## Context

`AdaskoTheBeAsT.YaraX.WebApi` processes untrusted binary payloads (potential malware) and exposes administrative rule-management endpoints (`/rules/reload`, `/rules/sync`, `/diagnostics`). Exposing such a service without fail-closed authentication, per-endpoint body caps, content-type gating, rate limiting, and sanitized error handling violates OWASP API Security Top 10 (API1, API2, API4, API5, API8) and opens denial-of-service or privilege-escalation vectors.

## Decision

Harden `AdaskoTheBeAsT.YaraX.WebApi` around defense-in-depth defaults that fail closed in Production:

1. **Fail-closed Microsoft Entra ID JWT authentication (`AuthenticationExtensions`):**
   - Validate JWT Bearer tokens via `Microsoft.Identity.Web` (`AddMicrosoftIdentityWebApi`) with `MapInboundClaims = false`, `RequireHttpsMetadata = true`, strict `TenantId` issuer pinning (plus `tid` claim check), `ValidateAudience = true`, tight `ClockSkew` (`<= 2m`), `AllowV1Tokens = false`, and optional `AllowedClientIds` allowlist.
   - Enforce separate authorization policies: `YaraXScan` (`YaraX.Scan` / `YaraX.Admin` roles or scopes) for scan and rule-read routes, and `YaraXAdmin` (`YaraX.Admin`) for `/rules/reload`, `/rules/sync`, and `/diagnostics`.
   - Hard-block `Authentication:Enabled=false` outside `ASPNETCORE_ENVIRONMENT=Development` via both startup guardrail and `ValidateOnStart()`.
   - Support optional JWT revocation via `TokenBlacklistMiddleware` backed by `IDistributedCache` (in-memory by default, replaceable with Redis/SQL Server across replicas).
2. **Tight global Kestrel ceiling + per-endpoint security gate (`KestrelAndHostingExtensions` + `EndpointSecurityLimitsMiddleware`):**
   - Keep Kestrel's global `MaxRequestBodySize` at `64 KiB` (`DefaultMaxRequestBodySize`), strip the `Server` header (`AddServerHeader = false`), and enforce strict connection, header size (`32 KiB`), header count (`100`), and request timeout (`DefaultExecutionTimeoutSeconds + 5s`) limits.
   - Run `EndpointSecurityLimitsMiddleware` **before** Minimal API parameter/JSON binding:
     - Enforce exact `RequiredContentTypeMetadata` (`application/octet-stream` for `/scan`, `application/json` for `/scan/bytes`), returning `415 Unsupported Media Type` before reading the body.
     - Relax `IHttpMaxRequestBodySizeFeature.MaxRequestBodySize` strictly for annotated scan endpoints (`MaxFileBytes` for `/scan`, Base64-adjusted `MaxJsonScanBytes + 16 KiB` for `/scan/bytes`), rejecting oversized `Content-Length` immediately with `413 Payload Too Large`.
   - Harden JSON deserialization with `MaxDepth = 16`, `UnmappedMemberHandling.Disallow`, and source-generated `YaraXJsonSerializerContext`.
3. **Partitioned rate limiting (`RateLimitingExtensions`):**
   - Apply partitioned fixed-window + concurrency limiters (`ScanRateLimitPolicy`: 120 req/60s, concurrency 16, queue 8; `AdminRateLimitPolicy`: 10 req/60s, queue 0) keyed by authenticated caller identity (`CallerIdentityMiddleware`), returning `429 Too Many Requests` with `Retry-After`.
4. **Sanitized errors, headers, proxies, and probes:**
   - Return RFC 9457 `ProblemDetails` enriched with `traceId` and `correlationId` (`CorrelationIdMiddleware`) through `YaraXExceptionHandler` -> `ExecutionExceptionHandler` -> `GlobalFallbackExceptionHandler`, never leaking internal stack traces or filesystem paths.
   - Apply strict API security headers (`NetEscapades.AspNetCore.SecurityHeaders`), `ApiNoCacheMiddleware`, explicit-only `ForwardedHeaders` (`KnownProxies`/`KnownNetworks` never cleared to trust all), explicit non-wildcard CORS (disabled by default), config-gated OpenAPI (disabled in Production by default), sanitized log values (`LogEntrySanitizer`), and minimal anonymous plain-text `/health/live` & `/health/ready` probes.

```mermaid
flowchart LR
    Req["Incoming HTTP Request"]
    Kestrel["Kestrel Limits<br/>64 KiB default body · no Server header<br/>timeouts · conn/header caps"]
    Edge["Edge Middleware<br/>ForwardedHeaders · CorrelationId · ExceptionHandlers<br/>HSTS/HTTPS · SecurityHeaders · NoCache · RequestTimeouts"]
    Auth["AuthN & Caller Identity<br/>Entra ID JWT (fail-closed) + Optional TokenBlacklist<br/>CallerIdentityMiddleware"]
    Rate["Rate Limiter<br/>Scan (120/m, conc 16) | Admin (10/m)"]
    AuthZ["AuthZ Policy<br/>YaraXScan | YaraXAdmin"]
    Gate["EndpointSecurityLimitsMiddleware<br/>Exact Content-Type (415) & Per-Endpoint Body Cap (413)<br/>BEFORE Minimal API binding"]
    Handler["Versioned Endpoint (/api/v1/yarax/*)<br/>or Anonymous /health/live, /health/ready"]

    Req --> Kestrel --> Edge --> Auth --> Rate --> AuthZ --> Gate --> Handler
```

## Alternatives Considered

1. **Raise Kestrel's global `MaxRequestBodySize` to 64 MiB–2 GiB:** Exposes every non-scan endpoint (including JSON/admin routes) to huge request bodies. Rejected in favor of 64 KiB default + metadata-driven per-endpoint limits.
2. **Allow `Authentication:Enabled=false` in Production via config flag:** Creates a high-severity misconfiguration footgun. Rejected; disabled auth is strictly restricted to `Development`.
3. **Clear `KnownProxies`/`KnownNetworks` when `ForwardedHeaders:Enabled=true`:** Allows clients to spoof `X-Forwarded-For` and bypass rate limits. Rejected.

## Consequences

- Production containers fail closed at startup if Entra ID settings are missing or insecurely disabled.
- Malformed media types and oversized payloads are rejected with `415`/`413` before allocating buffers or touching the scanner worker pool.
- Local development remains frictionless via `ASPNETCORE_ENVIRONMENT=Development` (`appsettings.Development.json`), while Production deployments must supply explicit `AllowedHosts`, `AzureAd:*`, and reverse-proxy/TLS settings.
