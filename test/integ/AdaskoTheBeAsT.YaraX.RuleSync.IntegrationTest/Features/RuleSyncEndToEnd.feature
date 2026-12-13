Feature: RuleSyncEndToEnd
  AdaskoTheBeAsT.YaraX.RuleSync downloads, verifies, compiles YARA Forge archives into binary .yrxc files,
  honors idempotency and --force, notifies reload endpoints, and enforces SHA-256 and SSRF protections.

  Scenario: RuleSync CLI downloads a release archive, compiles a working .yrxc bundle, preserves source, and notifies reload endpoint
    Given a real Kestrel mock YARA Forge and reload server serving a valid Core release
    When I execute RuleSync CLI with keep-source and notify-url enabled
    Then RuleSync exits with zero, writes valid compiled rules and manifest, notifies reload once, and the compiled bundle detects the marker

  Scenario: RuleSync CLI skips unchanged digests on repeat runs and recompiles when --force is passed
    Given a real Kestrel mock YARA Forge and reload server serving a valid Core release
    When I execute RuleSync CLI initially, run it again without force, and then run it with force
    Then the archive is downloaded twice and the reload endpoint is notified twice

  Scenario: RuleSync CLI rejects tampered SHA-256 digests and blocks loopback HTTP when default outbound validation is active
    Given a real Kestrel mock YARA Forge server serving a release with a tampered SHA-256 digest
    When I execute RuleSync CLI against the tampered release and also with default outbound URL validation
    Then both invocations exit non-zero, no compiled bundle is written, and default outbound validation blocks requests before hitting Kestrel
