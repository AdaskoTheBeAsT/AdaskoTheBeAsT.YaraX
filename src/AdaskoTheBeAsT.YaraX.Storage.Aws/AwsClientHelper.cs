using System;
using System.Net;
using Amazon;
using Amazon.Runtime;

namespace AdaskoTheBeAsT.YaraX.Storage.Aws;

internal static class AwsClientHelper
{
    public static void ApplyEndpointSettings(
        ClientConfig config,
        string? region,
        string? serviceUrl)
    {
        if (!string.IsNullOrWhiteSpace(region))
        {
            config.RegionEndpoint = RegionEndpoint.GetBySystemName(region.Trim());
        }

        if (!string.IsNullOrWhiteSpace(serviceUrl))
        {
            config.ServiceURL = serviceUrl.Trim();
        }
    }

    public static bool IsTransientError(AmazonServiceException ex) =>
        ex.StatusCode is HttpStatusCode.RequestTimeout
            or HttpStatusCode.TooManyRequests
            or >= HttpStatusCode.InternalServerError;
}
