using System;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using AdaskoTheBeAsT.Interop.Execution.AspNetCore;
using AdaskoTheBeAsT.YaraX.Contracts;
using AdaskoTheBeAsT.YaraX.Interop;
using AdaskoTheBeAsT.YaraX.Storage.Abstractions;
using AdaskoTheBeAsT.YaraX.WebApi.Middleware;
using AdaskoTheBeAsT.YaraX.WebApi.Security;
using Asp.Versioning;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Diagnostics.HealthChecks;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.HttpResults;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.Diagnostics.HealthChecks;
using Microsoft.Extensions.Options;

namespace AdaskoTheBeAsT.YaraX.WebApi.Endpoints;

public static class YaraXEndpoints
{
    public static IEndpointRouteBuilder MapYaraXHealthProbes(this IEndpointRouteBuilder endpoints)
    {
        ArgumentNullException.ThrowIfNull(endpoints);

        endpoints.MapHealthChecks(
                "/health/live",
                new HealthCheckOptions
                {
                    Predicate = static _ => false,
                    ResponseWriter = WriteMinimalHealthResponseAsync,
                })
            .AllowAnonymous();

        endpoints.MapHealthChecks(
                "/health/ready",
                new HealthCheckOptions
                {
                    Predicate = static check => check.Tags.Contains("ready"),
                    ResponseWriter = WriteMinimalHealthResponseAsync,
                })
            .AllowAnonymous();

        return endpoints;
    }

    public static IEndpointRouteBuilder MapYaraXEndpoints(this IEndpointRouteBuilder endpoints)
    {
        ArgumentNullException.ThrowIfNull(endpoints);

        var apiVersionSet = endpoints
            .NewApiVersionSet()
            .HasApiVersion(new ApiVersion(1, 0))
            .ReportApiVersions()
            .Build();

        var versionedApi = endpoints
            .MapGroup("/api/v{version:apiVersion}")
            .WithApiVersionSet(apiVersionSet);

        var scanGroup = versionedApi
            .MapGroup("/yarax")
            .RequireAuthorization(YaraXAuthConstants.ScanPolicy)
            .RequireRateLimiting(YaraXAuthConstants.ScanRateLimitPolicy);

        MapScanEndpoints(scanGroup);

        var adminYaraGroup = versionedApi
            .MapGroup("/yarax")
            .RequireAuthorization(YaraXAuthConstants.AdminPolicy)
            .RequireRateLimiting(YaraXAuthConstants.AdminRateLimitPolicy);

        MapAdminEndpoints(adminYaraGroup);

        var adminDiagnosticsGroup = versionedApi
            .MapGroup(string.Empty)
            .RequireAuthorization(YaraXAuthConstants.AdminPolicy)
            .RequireRateLimiting(YaraXAuthConstants.AdminRateLimitPolicy);

        adminDiagnosticsGroup.MapExecutionWorkerPoolDiagnostics<YaraXScannerSession>("/diagnostics");
        return endpoints;
    }

    private static void MapScanEndpoints(RouteGroupBuilder scanGroup)
    {
        scanGroup.MapGet(
                "/rules",
                static Ok<YaraXRulesInfo> (IYaraXScannerService scanner) =>
                    TypedResults.Ok(scanner.GetRulesInfo()))
            .Produces<YaraXRulesInfo>()
            .WithExecutionExceptionHandling("YARA scanner unavailable.");

        scanGroup.MapGet(
                "/rules/status",
                static Ok<YaraXRulesStatus> (IYaraXScannerService scanner) =>
                    TypedResults.Ok(scanner.GetRulesStatus()))
            .Produces<YaraXRulesStatus>()
            .WithExecutionExceptionHandling("YARA scanner unavailable.");

        scanGroup.MapPost("/scan", HandleScanStreamAsync)
            .WithMetadata(new YaraXEndpointBodyLimitMetadata(YaraXEndpointBodyLimitKind.StreamScan))
            .WithMetadata(new RequiredContentTypeMetadata("application/octet-stream"))
            .Accepts<byte[]>("application/octet-stream")
            .Produces<YaraXScanResult>()
            .ProducesProblem(StatusCodes.Status400BadRequest)
            .ProducesProblem(StatusCodes.Status413PayloadTooLarge)
            .ProducesProblem(StatusCodes.Status415UnsupportedMediaType)
            .ProducesProblem(StatusCodes.Status429TooManyRequests)
            .ProducesProblem(StatusCodes.Status503ServiceUnavailable)
            .WithExecutionExceptionHandling("YARA worker unavailable.");

        scanGroup.MapPost("/scan/bytes", HandleScanBytesAsync)
            .WithMetadata(new YaraXEndpointBodyLimitMetadata(YaraXEndpointBodyLimitKind.JsonScan))
            .WithMetadata(new RequiredContentTypeMetadata("application/json"))
            .Accepts<YaraXScanBytesRequest>("application/json")
            .Produces<YaraXScanResult>()
            .ProducesProblem(StatusCodes.Status400BadRequest)
            .ProducesProblem(StatusCodes.Status413PayloadTooLarge)
            .ProducesProblem(StatusCodes.Status415UnsupportedMediaType)
            .ProducesProblem(StatusCodes.Status429TooManyRequests)
            .ProducesProblem(StatusCodes.Status503ServiceUnavailable)
            .WithExecutionExceptionHandling("YARA worker unavailable.");

        scanGroup.MapPost("/scan/reference", HandleScanReferenceAsync)
            .WithMetadata(new RequiredContentTypeMetadata("application/json"))
            .Accepts<YaraXScanReferenceRequest>("application/json")
            .Produces<YaraXReferenceScanResult>()
            .ProducesProblem(StatusCodes.Status400BadRequest)
            .ProducesProblem(StatusCodes.Status404NotFound)
            .ProducesProblem(StatusCodes.Status409Conflict)
            .ProducesProblem(StatusCodes.Status413PayloadTooLarge)
            .ProducesProblem(StatusCodes.Status415UnsupportedMediaType)
            .ProducesProblem(StatusCodes.Status429TooManyRequests)
            .ProducesProblem(StatusCodes.Status503ServiceUnavailable)
            .WithExecutionExceptionHandling("YARA worker unavailable.");
    }

    private static void MapAdminEndpoints(RouteGroupBuilder adminYaraGroup)
    {
        adminYaraGroup.MapPost(
                "/rules/reload",
                static Ok<YaraXRulesStatus> (IYaraXScannerService scanner) =>
                    TypedResults.Ok(scanner.ReloadRules()))
            .Produces<YaraXRulesStatus>()
            .ProducesProblem(StatusCodes.Status400BadRequest)
            .ProducesProblem(StatusCodes.Status429TooManyRequests)
            .ProducesProblem(StatusCodes.Status500InternalServerError)
            .WithExecutionExceptionHandling("YARA scanner unavailable.");

        adminYaraGroup.MapPost("/rules/sync", HandleSyncYaraForgeAsync)
            .Produces<YaraForgeSyncResult>()
            .ProducesProblem(StatusCodes.Status400BadRequest)
            .ProducesProblem(StatusCodes.Status409Conflict)
            .ProducesProblem(StatusCodes.Status429TooManyRequests)
            .ProducesProblem(StatusCodes.Status500InternalServerError)
            .WithExecutionExceptionHandling("YARA Forge sync unavailable.");
    }

    private static async Task<Results<Ok<YaraForgeSyncResult>, ProblemHttpResult>> HandleSyncYaraForgeAsync(
        IYaraForgeRuleSyncService syncService,
        IOptions<YaraXConfiguration> options,
        string? package,
        bool? force,
        string? releaseTag,
        CancellationToken cancellationToken)
    {
        if (!options.Value.YaraForge.IsSyncEnabled)
        {
            return TypedResults.Problem(
                detail:
                "Enable YaraXConfiguration:YaraForge:AutoUpdate or YaraXConfiguration:YaraForge:AllowOnDemandSync to run on-demand sync via HTTP.",
                statusCode: StatusCodes.Status409Conflict,
                title: "YARA Forge sync is disabled.");
        }

        YaraForgePackage? parsedPackage = null;
        if (!string.IsNullOrWhiteSpace(package))
        {
            if (!Enum.TryParse<YaraForgePackage>(package.Trim(), ignoreCase: true, out var value)
                || !Enum.IsDefined(value))
            {
                return TypedResults.Problem(
                    detail: "Allowed values are Core, Extended, or Full.",
                    statusCode: StatusCodes.Status400BadRequest,
                    title: "Invalid YARA Forge package.");
            }

            parsedPackage = value;
        }

        string? validatedTag = null;
        if (!string.IsNullOrWhiteSpace(releaseTag))
        {
            var trimmedTag = releaseTag.Trim();
            if (!YaraForgeRuleSyncService.IsValidReleaseTag(trimmedTag))
            {
                return TypedResults.Problem(
                    detail: "Release tag must be 1 to 64 characters using only letters, digits, '.', '_', or '-'.",
                    statusCode: StatusCodes.Status400BadRequest,
                    title: "Invalid release tag.");
            }

            validatedTag = trimmedTag;
        }

        var result = await syncService.SyncAsync(
                new YaraForgeSyncRequest
                {
                    Package = parsedPackage,
                    Force = force ?? false,
                    ReleaseTag = validatedTag,
                    ReloadProvider = true,
                },
                cancellationToken)
            .ConfigureAwait(false);
        return TypedResults.Ok(result);
    }

#pragma warning disable S107 // Minimal API endpoint handler binds DI services and optional query parameters directly.
    private static async Task<Results<Ok<YaraXScanResult>, ProblemHttpResult>> HandleScanStreamAsync(
        HttpRequest request,
        IYaraXScannerService scanner,
        IOptions<YaraXConfiguration> configOptions,
        bool? includeTags,
        bool? includeMetadata,
        bool? includePatterns,
        bool? fastScan,
        int? timeoutSeconds,
        int? maxMatchesPerPattern,
        CancellationToken cancellationToken)
    {
        var scanOptions = BuildScanOptions(
            includeTags,
            includeMetadata,
            includePatterns,
            fastScan,
            timeoutSeconds,
            maxMatchesPerPattern);

        var validationError = ValidateScanOptions(scanOptions, configOptions.Value);
        if (validationError is not null)
        {
            return validationError;
        }

        var result = await scanner.ScanStreamAsync(
                request.Body,
                request.ContentLength,
                scanOptions,
                cancellationToken)
            .ConfigureAwait(false);
        return TypedResults.Ok(result);
    }
#pragma warning restore S107

    private static async Task<Results<Ok<YaraXScanResult>, ProblemHttpResult>> HandleScanBytesAsync(
        YaraXScanBytesRequest request,
        IYaraXScannerService scanner,
        IOptions<YaraXConfiguration> configOptions,
        CancellationToken cancellationToken)
    {
        var config = configOptions.Value;
        var maxJsonBytes = config.EffectiveMaxJsonScanBytes;
        if (request.Data.LongLength > maxJsonBytes)
        {
            return TypedResults.Problem(
                detail:
                "JSON scan payload exceeds MaxJsonScanBytes. Use POST /api/v1/yarax/scan with application/octet-stream for larger payloads.",
                statusCode: StatusCodes.Status413PayloadTooLarge,
                title: "Payload too large.");
        }

        var validationError = ValidateScanOptions(request.Options, config);
        if (validationError is not null)
        {
            return validationError;
        }

        var result = await scanner.ScanBytesAsync(
                request.Data,
                request.Options,
                cancellationToken)
            .ConfigureAwait(false);
        return TypedResults.Ok(result);
    }

    private static async Task<Results<Ok<YaraXReferenceScanResult>, ProblemHttpResult>> HandleScanReferenceAsync(
        YaraXScanReferenceRequest request,
        IYaraXReferenceScannerService referenceScanner,
        IOptions<YaraXConfiguration> configOptions,
        CancellationToken cancellationToken)
    {
        var validationError = ValidateScanOptions(request.Options, configOptions.Value);
        if (validationError is not null)
        {
            return validationError;
        }

        var result = await referenceScanner
            .ScanReferenceAsync(request, cancellationToken)
            .ConfigureAwait(false);
        return TypedResults.Ok(result);
    }

    private static ProblemHttpResult? ValidateScanOptions(
        YaraXScanOptions? options,
        YaraXConfiguration config)
    {
        var detail = YaraXScanOptionsValidator.Validate(options, config);
        return detail is null
            ? null
            : TypedResults.Problem(
                detail: detail,
                statusCode: StatusCodes.Status400BadRequest,
                title: "Invalid scan options.");
    }

    private static YaraXScanOptions? BuildScanOptions(
        bool? includeTags,
        bool? includeMetadata,
        bool? includePatterns,
        bool? fastScan,
        int? timeoutSeconds,
        int? maxMatchesPerPattern)
    {
        if (!includeTags.HasValue
            && !includeMetadata.HasValue
            && !includePatterns.HasValue
            && !fastScan.HasValue
            && !timeoutSeconds.HasValue
            && !maxMatchesPerPattern.HasValue)
        {
            return null;
        }

        return new YaraXScanOptions
        {
            IncludeTags = includeTags ?? true,
            IncludeMetadata = includeMetadata ?? true,
            IncludePatterns = includePatterns ?? true,
            FastScan = fastScan,
            TimeoutSeconds = timeoutSeconds,
            MaxMatchesPerPattern = maxMatchesPerPattern,
        };
    }

    private static Task WriteMinimalHealthResponseAsync(
        HttpContext context,
        HealthReport report)
    {
        context.Response.ContentType = "text/plain; charset=utf-8";
        var statusText = report.Status switch
        {
            HealthStatus.Healthy => "Healthy",
            HealthStatus.Degraded => "Degraded",
            _ => "Unhealthy",
        };
        return context.Response.WriteAsync(statusText, Encoding.UTF8, context.RequestAborted);
    }
}
