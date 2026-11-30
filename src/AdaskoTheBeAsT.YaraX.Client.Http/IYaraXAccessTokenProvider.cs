using System.Threading;
using System.Threading.Tasks;

namespace AdaskoTheBeAsT.YaraX.Client.Http;

/// <summary>
/// Acquires bearer access tokens for outgoing <see cref="YaraXScannerClient"/> HTTP requests.
/// </summary>
public interface IYaraXAccessTokenProvider
{
    ValueTask<string> GetAccessTokenAsync(
        bool forceRefresh = false,
        CancellationToken cancellationToken = default);
}
