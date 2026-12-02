using System;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using AdaskoTheBeAsT.YaraX.Contracts;

namespace AdaskoTheBeAsT.YaraX.Client.Grpc;

/// <summary>
/// Typed gRPC client for <c>adaskothebeast.yarax.v1.YaraXScanner</c>.
/// </summary>
public interface IYaraXGrpcScannerClient
{
    /// <summary>
    /// Gets metadata about the currently active compiled YARA-X ruleset.
    /// </summary>
    /// <param name="cancellationToken">Cancellation token.</param>
    /// <returns>Active rules metadata.</returns>
    Task<YaraXRulesInfo> GetRulesInfoAsync(CancellationToken cancellationToken = default);

    /// <summary>
    /// Gets current rules status and health diagnostics.
    /// </summary>
    /// <param name="cancellationToken">Cancellation token.</param>
    /// <returns>Rules status diagnostics.</returns>
    Task<YaraXRulesStatus> GetRulesStatusAsync(CancellationToken cancellationToken = default);

    /// <summary>
    /// Scans an in-memory byte buffer using unary gRPC <c>ScanBytes</c>.
    /// </summary>
    /// <param name="data">Payload bytes to scan.</param>
    /// <param name="options">Optional per-scan overrides.</param>
    /// <param name="cancellationToken">Cancellation token.</param>
    /// <returns>The scan result.</returns>
    Task<YaraXScanResult> ScanBytesAsync(
        ReadOnlyMemory<byte> data,
        YaraXScanOptions? options = null,
        CancellationToken cancellationToken = default);

    /// <summary>
    /// Scans a stream over client-streaming gRPC <c>ScanStream</c> without disposing <paramref name="source"/>.
    /// </summary>
    /// <param name="source">Readable payload stream. The caller retains ownership and disposal responsibility.</param>
    /// <param name="expectedLength">Optional expected payload byte length. Inferred from seekable streams when omitted.</param>
    /// <param name="options">Optional per-scan overrides.</param>
    /// <param name="cancellationToken">Cancellation token.</param>
    /// <returns>The scan result.</returns>
    Task<YaraXScanResult> ScanStreamAsync(
        Stream source,
        long? expectedLength = null,
        YaraXScanOptions? options = null,
        CancellationToken cancellationToken = default);

    /// <summary>
    /// Scans a payload stored in a server-configured payload store via unary gRPC <c>ScanReference</c>.
    /// </summary>
    /// <param name="request">Reference scan request containing store name, object key, and optional version pin.</param>
    /// <param name="cancellationToken">Cancellation token.</param>
    /// <returns>The reference scan result including payload metadata and read mode.</returns>
    Task<YaraXReferenceScanResult> ScanReferenceAsync(
        YaraXScanReferenceRequest request,
        CancellationToken cancellationToken = default);
}
