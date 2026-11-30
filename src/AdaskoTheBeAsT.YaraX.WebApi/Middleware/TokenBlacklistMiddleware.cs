using System;
using System.Security.Cryptography;
using System.Text;
using System.Threading.Tasks;
using AdaskoTheBeAsT.YaraX.WebApi.Security;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Caching.Distributed;
using Microsoft.Extensions.Logging;

namespace AdaskoTheBeAsT.YaraX.WebApi.Middleware;

/// <summary>
/// Optional token revocation check backed by <see cref="IDistributedCache"/>.
/// Hashes <c>jti</c> or bearer tokens with SHA-256 so raw bearer tokens are never persisted or logged.
/// </summary>
internal sealed class TokenBlacklistMiddleware(
    RequestDelegate next,
    ILogger<TokenBlacklistMiddleware> logger,
    IDistributedCache? distributedCache = null,
    IProblemDetailsService? problemDetailsService = null)
{
    private const string CacheKeyPrefix = "yarax:revoked:jwt:";

    private readonly RequestDelegate _next = next ?? throw new ArgumentNullException(nameof(next));

    private readonly ILogger<TokenBlacklistMiddleware> _logger =
        logger ?? throw new ArgumentNullException(nameof(logger));

    public static string ComputeRevocationCacheKey(string tokenOrJti)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(tokenOrJti);
        var hash = SHA256.HashData(Encoding.UTF8.GetBytes(tokenOrJti.Trim()));
        return CacheKeyPrefix + Convert.ToHexStringLower(hash);
    }

    public async Task InvokeAsync(HttpContext context)
    {
        ArgumentNullException.ThrowIfNull(context);

        if (distributedCache is null
            || context.User.Identity?.IsAuthenticated != true)
        {
            await _next(context).ConfigureAwait(false);
            return;
        }

        var keyMaterial = ExtractRevocationKeyMaterial(context);
        if (string.IsNullOrWhiteSpace(keyMaterial))
        {
            await _next(context).ConfigureAwait(false);
            return;
        }

        var cacheKey = ComputeRevocationCacheKey(keyMaterial);
        var revoked = await distributedCache.GetAsync(cacheKey, context.RequestAborted).ConfigureAwait(false);
        if (revoked is null)
        {
            await _next(context).ConfigureAwait(false);
            return;
        }

        var correlationId = context.Items.TryGetValue(YaraXAuthConstants.CorrelationIdItemKey, out var value)
            ? value?.ToString() ?? string.Empty
            : string.Empty;
        WebApiLogMessages.LogRevokedTokenRejected(_logger, correlationId);

        context.Response.StatusCode = StatusCodes.Status401Unauthorized;
        if (problemDetailsService is not null)
        {
            var written = await problemDetailsService.TryWriteAsync(
                    new ProblemDetailsContext
                    {
                        HttpContext = context,
                        ProblemDetails = new ProblemDetails
                        {
                            Status = StatusCodes.Status401Unauthorized,
                            Title = "Unauthorized.",
                            Detail = "The access token has been revoked.",
                        },
                    })
                .ConfigureAwait(false);
            if (written)
            {
                return;
            }
        }

        await TypedResults.Problem(
                statusCode: StatusCodes.Status401Unauthorized,
                title: "Unauthorized.",
                detail: "The access token has been revoked.")
            .ExecuteAsync(context)
            .ConfigureAwait(false);
    }

    private static string? ExtractRevocationKeyMaterial(HttpContext context)
    {
        var jti = context.User.FindFirst("jti")?.Value;
        if (!string.IsNullOrWhiteSpace(jti))
        {
            return jti;
        }

        var authorization = context.Request.Headers.Authorization.ToString();
        const string bearerPrefix = "Bearer ";
        if (authorization.StartsWith(bearerPrefix, StringComparison.OrdinalIgnoreCase))
        {
            var rawToken = authorization[bearerPrefix.Length..].Trim();
            if (!string.IsNullOrWhiteSpace(rawToken))
            {
                return rawToken;
            }
        }

        return null;
    }
}
