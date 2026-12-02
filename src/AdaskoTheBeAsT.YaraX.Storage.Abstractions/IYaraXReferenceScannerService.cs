using System.Threading;
using System.Threading.Tasks;
using AdaskoTheBeAsT.YaraX.Contracts;

namespace AdaskoTheBeAsT.YaraX.Storage.Abstractions;

public interface IYaraXReferenceScannerService
{
    Task<YaraXReferenceScanResult> ScanReferenceAsync(
        YaraXScanReferenceRequest request,
        CancellationToken cancellationToken = default);
}
