using System;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Http;
using Microsoft.Net.Http.Headers;

namespace AdaskoTheBeAsT.YaraX.WebApi.Middleware;

/// <summary>
/// Applies <c>Cache-Control: no-store</c> and <c>Pragma: no-cache</c> to all <c>/api/*</c> responses
/// so scan verdicts and diagnostics are never cached by intermediaries or proxies.
/// </summary>
internal sealed class ApiNoCacheMiddleware(RequestDelegate next)
{
    private readonly RequestDelegate _next = next ?? throw new ArgumentNullException(nameof(next));

    public Task InvokeAsync(HttpContext context)
    {
        ArgumentNullException.ThrowIfNull(context);

        if (context.Request.Path.StartsWithSegments("/api", StringComparison.OrdinalIgnoreCase))
        {
            context.Response.OnStarting(
                static state =>
                {
                    var httpContext = (HttpContext)state;
                    httpContext.Response.Headers[HeaderNames.CacheControl] = "no-store";
                    httpContext.Response.Headers[HeaderNames.Pragma] = "no-cache";
                    httpContext.Response.Headers[HeaderNames.Expires] = "0";
                    return Task.CompletedTask;
                },
                context);
        }

        return _next(context);
    }
}
