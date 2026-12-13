Feature: GrpcClientIntegration
  AdaskoTheBeAsT.YaraX.Client.Grpc communicates over real Kestrel HTTP2 gRPC sockets with Bearer authentication,
  streams multi-chunk payloads without disposing caller streams, retries transient UNAVAILABLE and UNAUTHENTICATED unary RPCs,
  and propagates terminal RpcException status codes.

  Scenario: YaraXGrpcScannerClient executes rules, bytes, multi-chunk streaming, and reference scans over real Kestrel HTTP2
    Given a real Kestrel HTTP2 gRPC YARA-X server requiring Bearer authentication
    When I execute GetRulesInfo, GetRulesStatus, ScanBytes, multi-chunk ScanStream, and ScanReference via AddYaraXGrpcClient
    Then all gRPC responses deserialize accurately, multiple chunks are reassembled, and the caller stream stays open

  Scenario: YaraXGrpcScannerClient retries transient UNAVAILABLE, refreshes tokens on UNAUTHENTICATED, and propagates NotFound
    Given a real Kestrel HTTP2 gRPC YARA-X server injecting UNAVAILABLE, initial UNAUTHENTICATED, and NOT_FOUND faults
    When I execute GetRulesInfo, ScanBytes, and ScanReference via AddYaraXGrpcClient
    Then GetRulesInfo succeeds after retry, ScanBytes succeeds after token refresh, and ScanReference throws RpcException NotFound
