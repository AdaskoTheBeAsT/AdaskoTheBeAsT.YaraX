Feature: YaraXHotReloadAndForge
  Live YARA-X rule reloading and YARA Forge package synchronization update active scanners without downtime.

  Scenario: Manual reload swaps live worker rules and keeps previous snapshot on compile failure
    Given a hosted YaraX scanner service backed by a temporary rules directory with version 1 rules
    When I replace the rules with version 2 and trigger a manual reload
    Then concurrent scans reflect version 2 rules
    When I write broken YARA syntax and attempt a manual reload
    Then the manual reload fails with YaraXException while version 2 rules remain active

  Scenario: Mounted folder background monitor automatically hot-reloads updated rules
    Given a hosted YaraX scanner service monitoring a temporary rules directory with version 1 rules
    When the mounted rule file is overwritten externally with version 2 rules
    Then the background monitor automatically reloads the scanner to version 2 rules

  Scenario: YARA Forge sync downloads, caches, repairs, switches tiers, and rejects tampered digests
    Given a YARA Forge sync service backed by a mock release feed for tag '20261129'
    When I synchronize Core, re-sync cached Core, repair a corrupted compiled rule file, switch to Extended, switch to Full keeping source, and attempt a tampered Core sync
    Then caching avoids duplicate downloads, tier switches swap live rules, source retention works, and tampered digests are rejected without overwriting Full

  Scenario: Auto-update hosted service syncs YARA Forge rules on startup into an empty directory
    Given a hosted YaraX scanner service with startup YARA Forge auto-update for tier Extended on an empty directory
    When the host starts
    Then the Extended manifest is loaded and scans match the synced startup rule
