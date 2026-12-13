Feature: HttpClientIntegration
  AdaskoTheBeAsT.YaraX.Client.Http communicates over real HTTP sockets with Bearer token authentication and 401 refresh,
  preserves caller stream ownership, retries transient 503 responses, and maps RFC 7807 ProblemDetails errors.

  Scenario: YaraXScannerClient executes rules, reload, sync, bytes, non-disposing stream, and reference scans over real Kestrel with Bearer auth
    Given a real Kestrel YARA-X REST endpoint requiring refreshed Bearer tokens
    When I execute GetRulesInfo, GetRulesStatus, ReloadRules, SyncYaraForgeRules, ScanBytes, ScanStream, and ScanReference via AddYaraXHttpClient
    Then all responses deserialize accurately, the caller stream stays open, and token refresh recovers from an initial 401

  Scenario: YaraXScannerClient retries transient 503 errors and surfaces RFC 7807 ProblemDetails on 422 without retrying
    Given a real Kestrel YARA-X REST endpoint with transient 503 on rules status and 422 ProblemDetails on reference scan
    When I call GetRulesStatusAsync and ScanReferenceAsync through AddYaraXHttpClient
    Then GetRulesStatusAsync succeeds after retry and ScanReferenceAsync throws HttpRequestException containing the ProblemDetails without retrying
