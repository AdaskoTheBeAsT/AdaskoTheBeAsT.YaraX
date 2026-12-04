using System.Net;
using Google;
using Grpc.Core;

namespace AdaskoTheBeAsT.YaraX.Storage.GoogleCloud;

internal static class GoogleCloudErrorHelper
{
    public static bool IsTransientHttpError(GoogleApiException ex) =>
        ex.HttpStatusCode is HttpStatusCode.RequestTimeout
            or HttpStatusCode.TooManyRequests
            or >= HttpStatusCode.InternalServerError;

    public static bool IsTransientGrpcError(RpcException ex) =>
        ex.StatusCode is StatusCode.Unavailable
            or StatusCode.DeadlineExceeded
            or StatusCode.ResourceExhausted
            or StatusCode.Aborted
            or StatusCode.Internal;
}
