Feature: YaraXScannerService
  The hosted YARA-X worker pool service scans bytes, files, and streams safely while validating limits and startup configuration.

  Scenario: Hosted scanner service scans bytes, files, streams, and concurrent workloads without disposing caller streams
    Given a hosted YaraX scanner service with inline rule and 64 byte in-memory limit
    When I scan matching bytes, a matching disk file, a small stream, a spooled large stream, and 20 concurrent payloads
    Then all expected matches succeed, caller streams remain open, and the temp spool directory is clean

  Scenario: Hosted scanner service validates expected stream length and maximum file bytes
    Given a hosted YaraX scanner service with a 32 byte maximum file limit
    When I exercise stream length mismatches and oversized payloads
    Then empty streams succeed while mismatched lengths throw InvalidDataException and oversized payloads throw YaraXPayloadTooLargeException

  Scenario: Invalid YaraXConfiguration fails options validation on host startup
    Given a hosted YaraX scanner service configured without any rule sources
    When I attempt to start the host
    Then startup fails with OptionsValidationException
