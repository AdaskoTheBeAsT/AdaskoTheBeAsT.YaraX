using System;
using System.Threading.Tasks;
using AdaskoTheBeAsT.YaraX.Interop;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Options;
using Microsoft.Net.Http.Headers;

namespace AdaskoTheBeAsT.YaraX.WebApi.Middleware;

/// <summary>
/// Enforces per-endpoint body size ceilings and strict <c>Content-Type</c> requirements BEFORE Minimal API
/// parameter/JSON binding runs, keeping Kestrel's global body limit small for all other endpoints.
/// </summary>
internal sealed class EndpointSecurityLimitsMiddleware(
    RequestDelegate next,
    IOptions<YaraXConfiguration> yaraXOptions,
    IProblemDetailsService? problemDetailsService = null)
{
    private const long JsonFramingOverheadBytes = 16L * 1024L;

    private readonly RequestDelegate _next = next ?? throw new ArgumentNullException(nameof(next));

    private readonly YaraXConfiguration _config =
        (yaraXOptions ?? throw new ArgumentNullException(nameof(yaraXOptions))).Value;

    public static long ComputeMaxJsonRequestBodyBytes(YaraXConfiguration config)
    {
        ArgumentNullException.ThrowIfNull(config);
        var effectiveMaxJsonBytes = config.EffectiveMaxJsonScanBytes;
        var base64Length = ((effectiveMaxJsonBytes + 2L) / 3L) * 4L;
        return base64Length + JsonFramingOverheadBytes;
    }

    public async Task InvokeAsync(HttpContext context)
    {
        ArgumentNullException.ThrowIfNull(context);

        var endpoint = context.GetEndpoint();
        if (endpoint is null)
        {
            await _next(context).ConfigureAwait(false);
            return;
        }

        var requiredContentType = endpoint.Metadata.GetMetadata<RequiredContentTypeMetadata>();
        if (requiredContentType is not null
            && !HasMatchingMediaType(context.Request, requiredContentType.RequiredMediaType))
        {
            await WriteProblemAsync(
                    context,
                    problemDetailsService,
                    StatusCodes.Status415UnsupportedMediaType,
                    "Unsupported media type.",
                    $"This endpoint requires Content-Type '{requiredContentType.RequiredMediaType}'.")
                .ConfigureAwait(false);
            return;
        }

        var bodyLimitMetadata = endpoint.Metadata.GetMetadata<YaraXEndpointBodyLimitMetadata>();
        if (bodyLimitMetadata is not null)
        {
            var maxBodyBytes = bodyLimitMetadata.Kind switch
            {
                YaraXEndpointBodyLimitKind.StreamScan => _config.MaxFileBytes,
                YaraXEndpointBodyLimitKind.JsonScan => ComputeMaxJsonRequestBodyBytes(_config),
                _ => _config.MaxFileBytes,
            };

            var bodySizeFeature = context.Features.Get<IHttpMaxRequestBodySizeFeature>();
            if (bodySizeFeature is { IsReadOnly: false })
            {
                bodySizeFeature.MaxRequestBodySize = maxBodyBytes;
            }

            if (context.Request.ContentLength.HasValue
                && context.Request.ContentLength.Value > maxBodyBytes)
            {
                var detail = bodyLimitMetadata.Kind == YaraXEndpointBodyLimitKind.JsonScan
                    ? "JSON scan payload exceeds MaxJsonScanBytes. Use POST /api/v1/yarax/scan with application/octet-stream for larger payloads."
                    : "Request body exceeds the configured maximum scan size.";
                await WriteProblemAsync(
                        context,
                        problemDetailsService,
                        StatusCodes.Status413PayloadTooLarge,
                        "Payload too large.",
                        detail)
                    .ConfigureAwait(false);
                return;
            }
        }

        await _next(context).ConfigureAwait(false);
    }

    private static bool HasMatchingMediaType(
        HttpRequest request,
        string expectedMediaType)
    {
        var rawContentType = request.ContentType;
        if (string.IsNullOrWhiteSpace(rawContentType))
        {
            return false;
        }

        if (!MediaTypeHeaderValue.TryParse(rawContentType, out var parsed)
            || !parsed.MediaType.HasValue)
        {
            return false;
        }

        return string.Equals(parsed.MediaType.Value, expectedMediaType, StringComparison.OrdinalIgnoreCase);
    }

    private static async Task WriteProblemAsync(
        HttpContext context,
        IProblemDetailsService? service,
        int statusCode,
        string title,
        string detail)
    {
        context.Response.StatusCode = statusCode;
        if (service is not null)
        {
            var written = await service.TryWriteAsync(
                    new ProblemDetailsContext
                    {
                        HttpContext = context,
                        ProblemDetails = new ProblemDetails
                        {
                            Status = statusCode,
                            Title = title,
                            Detail = detail,
                        },
                    })
                .ConfigureAwait(false);
            if (written)
            {
                return;
            }
        }

        await TypedResults.Problem(statusCode: statusCode, title: title, detail: detail)
            .ExecuteAsync(context)
            .ConfigureAwait(false);
    }
}
