using System.Threading;
using System.Threading.Tasks;

namespace AdaskoTheBeAsT.YaraX.Storage.Abstractions;

public interface IYaraXScanJobProcessor
{
    Task<YaraXJobProcessingOutcome> ProcessAsync(
        IYaraXScanJobLease lease,
        CancellationToken cancellationToken = default);
}
