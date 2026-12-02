using System;
using System.IO;
using System.Threading.Tasks;
using AdaskoTheBeAsT.YaraX.Contracts;
using AdaskoTheBeAsT.YaraX.Interop;
using AdaskoTheBeAsT.YaraX.Storage.Abstractions;
using AdaskoTheBeAsT.YaraX.WebApi.Security;
using Grpc.Core;
using Grpc.Core.Interceptors;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

namespace AdaskoTheBeAsT.YaraX.WebApi.Grpc;

internal sealed class YaraXGrpcExceptionInterceptor(
    ILogger<YaraXGrpcExceptionInterceptor>? logger = null)
    : Interceptor
{
    public const string ErrorTrailerKey = "yarax-error";

    private readonly ILogger<YaraXGrpcExceptionInterceptor> _logger =
        logger ?? NullLogger<YaraXGrpcExceptionInterceptor>.Instance;

    public override async Task<TResponse> UnaryServerHandler<TRequest, TResponse>(
        TRequest request,
        ServerCallContext context,
        UnaryServerMethod<TRequest, TResponse> continuation)
    {
        ArgumentNullException.ThrowIfNull(context);
        ArgumentNullException.ThrowIfNull(continuation);

        try
        {
            return await continuation(request, context).ConfigureAwait(false);
        }
        catch (RpcException)
        {
            throw;
        }
        catch (Exception ex)
        {
            throw MapToRpcException(ex, context);
        }
    }

    public override async Task<TResponse> ClientStreamingServerHandler<TRequest, TResponse>(
        IAsyncStreamReader<TRequest> requestStream,
        ServerCallContext context,
        ClientStreamingServerMethod<TRequest, TResponse> continuation)
    {
        ArgumentNullException.ThrowIfNull(context);
        ArgumentNullException.ThrowIfNull(continuation);

        try
        {
            return await continuation(requestStream, context).ConfigureAwait(false);
        }
        catch (RpcException)
        {
            throw;
        }
        catch (Exception ex)
        {
            throw MapToRpcException(ex, context);
        }
    }

    internal static (StatusCode Code, string ErrorCode, string Detail) ClassifyException(Exception exception) =>
        exception switch
        {
            YaraXStoreNotFoundException => (
                StatusCode.InvalidArgument,
                "store_not_found",
                "The requested payload store is not configured."),
            YaraXInvalidObjectKeyException => (
                StatusCode.InvalidArgument,
                "invalid_object_key",
                "The payload object key is invalid or outside the configured store boundary."),
            YaraXPayloadNotFoundException => (
                StatusCode.NotFound,
                "payload_not_found",
                "The requested payload object was not found."),
            YaraXPayloadVersionMismatchException => (
                StatusCode.FailedPrecondition,
                "version_mismatch",
                "The payload object version did not match the expected version."),
            YaraXPayloadTooLargeException => (
                StatusCode.ResourceExhausted,
                "payload_too_large",
                "Payload exceeds the configured maximum scan size."),
            YaraXStagingBusyException => (
                StatusCode.Unavailable,
                "staging_busy",
                "The scanner staging capacity is temporarily full. Retry after a short delay."),
            YaraXException { ResultCode: YaraXResultCode.ScanTimeout } => (
                StatusCode.DeadlineExceeded,
                "scan_timeout",
                "The YARA scan exceeded the configured timeout."),
            YaraXException yaraEx when IsInvalidArgumentCode(yaraEx.ResultCode) => (
                StatusCode.InvalidArgument,
                "invalid_request",
                "The request contained invalid YARA scan options or syntax."),
            InvalidDataException => (
                StatusCode.InvalidArgument,
                "invalid_payload",
                "The scan payload stream did not match the declared length or framing."),
            ArgumentOutOfRangeException or ArgumentException => (
                StatusCode.InvalidArgument,
                "invalid_argument",
                "One or more request arguments or scan options are invalid."),
            TimeoutException => (
                StatusCode.DeadlineExceeded,
                "scan_timeout",
                "The YARA scan operation timed out."),
            _ => (
                StatusCode.Internal,
                "internal_error",
                "An unexpected error occurred while processing the YARA scan request."),
        };

    internal RpcException MapToRpcException(
        Exception exception,
        ServerCallContext context)
    {
        if (exception is OperationCanceledException
            && context.CancellationToken.IsCancellationRequested)
        {
            return new RpcException(
                new Status(StatusCode.Cancelled, "The gRPC scan request was canceled by the caller."),
                CreateTrailers("request_canceled"));
        }

        var (statusCode, errorCode, detail) = ClassifyException(exception);
        WebApiLogMessages.LogHandledDomainException(
            _logger,
            exception,
            (int)statusCode,
            LogEntrySanitizer.Sanitize(context.Method));

        return new RpcException(
            new Status(statusCode, detail),
            CreateTrailers(errorCode));
    }

    private static bool IsInvalidArgumentCode(YaraXResultCode resultCode) =>
        resultCode is YaraXResultCode.InvalidArgument
            or YaraXResultCode.InvalidUtf8
            or YaraXResultCode.SyntaxError
            or YaraXResultCode.VariableError;

    private static Metadata CreateTrailers(string errorCode) =>
        new()
        {
            {
                ErrorTrailerKey, errorCode
            },
        };
}
