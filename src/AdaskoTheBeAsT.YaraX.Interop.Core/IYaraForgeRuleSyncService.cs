using System.Threading;
using System.Threading.Tasks;
using AdaskoTheBeAsT.YaraX.Contracts;

namespace AdaskoTheBeAsT.YaraX.Interop;

public interface IYaraForgeRuleSyncService
{
    Task<YaraForgeSyncResult> SyncAsync(
        YaraForgeSyncRequest? request = null,
        CancellationToken cancellationToken = default);
}
