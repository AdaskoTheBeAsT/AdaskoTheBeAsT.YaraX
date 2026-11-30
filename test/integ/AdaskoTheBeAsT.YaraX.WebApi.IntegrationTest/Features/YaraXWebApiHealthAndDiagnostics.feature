Feature: YaraXWebApiHealthAndDiagnostics
  The YARA-X Web API exposes minimal health probes, versioned diagnostics, removed root banner, and config-gated OpenAPI metadata.

  Scenario Outline: Health, readiness, and versioned diagnostics endpoints return HTTP 200 in Development mode
    Given a running YaraX WebApi Alba host
    When I send a GET request to '<path>'
    Then the HTTP status code is 200

    Examples:
      | path                |
      | /health/live        |
      | /health/ready       |
      | /api/v1/diagnostics |

  Scenario: Root path does not disclose a product banner
    Given a running YaraX WebApi Alba host
    When I send a GET request to '/'
    Then the HTTP status code is 404

  Scenario: OpenAPI document exposes versioned YARA-X scanning endpoints in Development mode
    Given a running YaraX WebApi Alba host
    When I send a GET request to '/openapi/v1.json'
    Then the HTTP status code is 200
    And the response text contains 'yarax/scan'
