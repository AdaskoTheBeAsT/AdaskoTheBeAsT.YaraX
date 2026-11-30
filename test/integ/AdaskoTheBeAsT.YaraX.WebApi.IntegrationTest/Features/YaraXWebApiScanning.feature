Feature: YaraXWebApiScanning
  The YARA-X Web API scans byte arrays and streams, exposes compiled rule metadata, works with the typed HTTP client, and enforces limits.

  Scenario: Rules endpoint returns the compiled smoke-test rule
    Given a running YaraX WebApi Alba host with default rules
    When I request the compiled rules list
    Then the HTTP status code is 200
    And the compiled rules list includes 'AdaskoTheBeAsT_YaraX_SmokeTest_Signature'

  Scenario: Stream scan endpoint distinguishes clean and matching payloads with option overrides
    Given a running YaraX WebApi Alba host with default rules
    When I post a clean octet-stream payload to '/api/v1/yarax/scan'
    Then the HTTP status code is 200
    And the scan verdict is clean
    When I post a smoke-marker octet-stream payload to '/api/v1/yarax/scan?includeTags=false&includeMetadata=false&includePatterns=true'
    Then the HTTP status code is 200
    And the scan matches 'AdaskoTheBeAsT_YaraX_SmokeTest_Signature' with pattern '$marker' and without tags or metadata

  Scenario: JSON bytes scan endpoint matches the smoke-test marker
    Given a running YaraX WebApi Alba host with default rules
    When I post a smoke-marker JSON bytes payload to '/api/v1/yarax/scan/bytes'
    Then the HTTP status code is 200
    And the scan verdict is a match

  Scenario: Typed YaraXScannerClient communicates end-to-end with the Alba hosted WebApi
    Given a running YaraX WebApi Alba host with default rules
    When I call the WebApi through YaraXScannerClient for rules, bytes, and stream scanning
    Then the typed client receives rules, matches both payloads, and leaves the caller stream open

  Scenario: Oversized payload and invalid scan options return expected ProblemDetails status codes
    Given a running YaraX WebApi Alba host with maximum file size 32 bytes
    When I post a 128 byte octet-stream payload to '/api/v1/yarax/scan'
    Then the HTTP status code is 413
    When I post a small octet-stream payload to '/api/v1/yarax/scan?timeoutSeconds=-5'
    Then the HTTP status code is 400
