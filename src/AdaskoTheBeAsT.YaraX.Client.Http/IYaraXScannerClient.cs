using System;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using AdaskoTheBeAsT.YaraX.Contracts;

namespace AdaskoTheBeAsT.YaraX.Client.Http;

public interface IYaraXScannerClient
{
    Task<YaraXRulesInfo> GetRulesInfoAsync(CancellationToken cancellationToken = default);

    Task<YaraXRulesStatus> GetRulesStatusAsync(CancellationToken cancellationToken = default);

    Task<YaraXRulesStatus> ReloadRulesAsync(CancellationToken cancellationToken = default);

    Task<YaraForgeSyncResult> SyncYaraForgeRulesAsync(
        YaraForgePackage? package = null,
        bool force = false,
        string? releaseTag = null,
        CancellationToken cancellationToken = default);

    Task<YaraXScanResult> ScanBytesAsync(
        ReadOnlyMemory<byte> data,
        YaraXScanOptions? options = null,
        CancellationToken cancellationToken = default);

    /// <summary>
    /// Scans the supplied <paramref name="source"/> stream over HTTP without disposing it.
    /// When <paramref name="expectedLength"/> is provided, verifies that the stream supplies exactly that many bytes.
    /// </summary>
    Task<YaraXScanResult> ScanStreamAsync(
        Stream source,
        long? expectedLength = null,
        YaraXScanOptions? options = null,
        CancellationToken cancellationToken = default);

    Task<YaraXReferenceScanResult> ScanReferenceAsync(
        YaraXScanReferenceRequest request,
        CancellationToken cancellationToken = default);
}
