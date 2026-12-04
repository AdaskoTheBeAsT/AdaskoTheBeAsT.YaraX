using System.Threading;
using System.Threading.Tasks;
using AdaskoTheBeAsT.YaraX.Contracts;

namespace AdaskoTheBeAsT.YaraX.Storage.Abstractions;

/// <summary>
/// Optional, opt-in post-scan side effect (such as writing cloud object scan tags).
/// Disabled by default to preserve read-only least privilege on quarantine stores.
/// </summary>
public interface IYaraXPostScanAction
{
    string ActionName { get; }

    bool CanHandle(string storeName);

    Task ExecuteAsync(
        YaraXScanJob job,
        YaraXScanJobResult result,
        CancellationToken cancellationToken = default);
}
