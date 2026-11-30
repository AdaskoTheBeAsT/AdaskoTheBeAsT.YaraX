using System;
using System.Net.Http;
using System.Net.Http.Json;

namespace AdaskoTheBeAsT.YaraX.Client.Http;

internal static class YaraXHttpRequestOptions
{
    internal static readonly HttpRequestOptionsKey<bool> AllowRetryKey = new("AdaskoTheBeAsT.YaraX.AllowRetry");

    internal static bool CanSafelyRetry(
        HttpRequestMessage? request,
        long maxRetryableContentBytes)
    {
        if (request is null)
        {
            return false;
        }

        if (request.Options.TryGetValue(AllowRetryKey, out var allowRetry))
        {
            return allowRetry;
        }

        if (request.Method != HttpMethod.Get
            && request.Method != HttpMethod.Head
            && request.Method != HttpMethod.Options)
        {
            return false;
        }

        return CanSafelyReplayContent(request, maxRetryableContentBytes);
    }

    internal static bool CanSafelyReplayContent(
        HttpRequestMessage? request,
        long maxRetryableContentBytes)
    {
        if (request is null)
        {
            return false;
        }

        var content = request.Content;
        if (content is null)
        {
            return true;
        }

        if (content is NonDisposingStreamContent streamContent)
        {
            return streamContent.CanReplay
                   && streamContent.KnownLength is { } streamLength
                   && streamLength <= maxRetryableContentBytes;
        }

        if (content is StreamContent)
        {
            return false;
        }

        if (content is ByteArrayContent or StringContent or JsonContent)
        {
            var length = content.Headers.ContentLength;
            return !length.HasValue || length.Value <= maxRetryableContentBytes;
        }

        return false;
    }
}
