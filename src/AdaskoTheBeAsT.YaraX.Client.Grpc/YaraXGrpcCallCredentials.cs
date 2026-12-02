using System;
using Grpc.Core;

namespace AdaskoTheBeAsT.YaraX.Client.Grpc;

/// <summary>
/// Helpers for creating gRPC <see cref="CallCredentials"/> backed by <see cref="IYaraXGrpcAccessTokenProvider"/>.
/// </summary>
public static class YaraXGrpcCallCredentials
{
    /// <summary>
    /// Creates gRPC <see cref="CallCredentials"/> that attaches an <c>Authorization: Bearer &lt;token&gt;</c> header
    /// acquired asynchronously from <paramref name="tokenProvider"/>.
    /// </summary>
    /// <param name="tokenProvider">Access token provider.</param>
    /// <returns>A <see cref="CallCredentials"/> instance suitable for secure gRPC channels.</returns>
    public static CallCredentials CreateBearerCredentials(IYaraXGrpcAccessTokenProvider tokenProvider)
    {
        ArgumentNullException.ThrowIfNull(tokenProvider);

        return CallCredentials.FromInterceptor(async (
            context,
            metadata) =>
        {
            var token = await tokenProvider
                .GetAccessTokenAsync(forceRefresh: false, context.CancellationToken)
                .ConfigureAwait(false);
            if (!string.IsNullOrWhiteSpace(token))
            {
                metadata.Add("authorization", $"Bearer {token}");
            }
        });
    }
}
