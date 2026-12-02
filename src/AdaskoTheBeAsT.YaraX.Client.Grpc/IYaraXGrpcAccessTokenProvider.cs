using System.Threading;
using System.Threading.Tasks;

namespace AdaskoTheBeAsT.YaraX.Client.Grpc;

/// <summary>
/// Provides OAuth 2.0 bearer access tokens for outgoing gRPC requests to the YARA-X scanner service.
/// </summary>
public interface IYaraXGrpcAccessTokenProvider
{
    /// <summary>
    /// Acquires an access token for the configured authentication settings, or returns <see langword="null"/> when
    /// authentication is disabled.
    /// </summary>
    /// <param name="forceRefresh">When <see langword="true"/>, bypasses cached tokens and acquires a fresh token.</param>
    /// <param name="cancellationToken">Cancellation token.</param>
    /// <returns>The bearer token string, or <see langword="null"/> if authentication is disabled.</returns>
    ValueTask<string?> GetAccessTokenAsync(
        bool forceRefresh = false,
        CancellationToken cancellationToken = default);
}
