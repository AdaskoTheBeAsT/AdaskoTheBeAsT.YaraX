Feature: YaraXWebApiRulesManagement
  The YARA-X Web API supports rule status inspection, zero-downtime manual reloads, and optional on-demand YARA Forge synchronization.

  Scenario: Rules status, on-the-fly reload, and disabled sync conflict work against a mounted rules directory
    Given a running YaraX WebApi Alba host using a temporary rules directory with version 1 rules and on-demand sync disabled
    When I inspect the rules status and scan for 'WEBAPI-V1-TOKEN'
    Then the rules version is 1 with 1 rule and the scan is a match
    When I update the mounted rule file to version 2 and POST '/api/v1/yarax/rules/reload'
    Then the reloaded rules version is 2, 'WEBAPI-V2-TOKEN' matches, and 'WEBAPI-V1-TOKEN' does not match
    When I POST '/api/v1/yarax/rules/sync?package=Core'
    Then the HTTP status code is 409

  Scenario: On-demand YARA Forge sync compiles, swaps live rules, and rejects invalid package names
    Given a running YaraX WebApi Alba host with on-demand YARA Forge sync enabled for package Full and tag '20261129'
    When I trigger YARA Forge sync for package Full
    Then the sync updates and reloads Full tag '20261129', status reports the Full manifest, and 'WEBAPI-FORGE-FULL-TOKEN' matches
    When I POST '/api/v1/yarax/rules/sync?package=UnknownTier'
    Then the HTTP status code is 400
