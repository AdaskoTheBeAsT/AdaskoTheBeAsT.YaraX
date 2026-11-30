using System;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using AdaskoTheBeAsT.YaraX.Contracts;

namespace AdaskoTheBeAsT.YaraX.Interop;

public interface IYaraXScannerService
{
    long MaximumFileBytes { get; }

    YaraXRulesInfo GetRulesInfo();

    YaraXRulesStatus GetRulesStatus();

    YaraXRulesStatus ReloadRules();

    Task<YaraXScanResult> ScanBytesAsync(
        ReadOnlyMemory<byte> data,
        YaraXScanOptions? options = null,
        CancellationToken cancellationToken = default);

    Task<YaraXScanResult> ScanFileAsync(
        string filePath,
        YaraXScanOptions? options = null,
        CancellationToken cancellationToken = default);

    /// <summary>
    /// Scans the supplied <paramref name="source"/> stream without disposing it.
    /// When <paramref name="expectedLength"/> is provided, verifies that the stream supplies exactly that many bytes.
    /// </summary>
    Task<YaraXScanResult> ScanStreamAsync(
        Stream source,
        long? expectedLength = null,
        YaraXScanOptions? options = null,
        CancellationToken cancellationToken = default);
}
