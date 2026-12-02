using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Net.Http;
using System.Net.Http.Json;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using AdaskoTheBeAsT.YaraX.Contracts;
using Microsoft.Extensions.Options;

namespace AdaskoTheBeAsT.YaraX.Client.Http;

public sealed class YaraXScannerClient : IYaraXScannerClient
{
    internal const string RulesEndpointPath = "api/v1/yarax/rules";
    internal const string RulesStatusEndpointPath = "api/v1/yarax/rules/status";
    internal const string RulesReloadEndpointPath = "api/v1/yarax/rules/reload";
    internal const string RulesSyncEndpointPath = "api/v1/yarax/rules/sync";
    internal const string ScanStreamEndpointPath = "api/v1/yarax/scan";
    internal const string ScanBytesEndpointPath = "api/v1/yarax/scan/bytes";
    internal const string ScanReferenceEndpointPath = "api/v1/yarax/scan/reference";

    private readonly HttpClient _httpClient;
    private readonly IOptionsMonitor<YaraXClientOptions> _optionsMonitor;

    public YaraXScannerClient(
        HttpClient httpClient,
        IOptionsMonitor<YaraXClientOptions> optionsMonitor)
    {
        ArgumentNullException.ThrowIfNull(httpClient);
        ArgumentNullException.ThrowIfNull(optionsMonitor);

        _httpClient = httpClient;
        _optionsMonitor = optionsMonitor;
    }

    public async Task<YaraXRulesInfo> GetRulesInfoAsync(CancellationToken cancellationToken = default)
    {
        var requestUri = BuildEndpointUri(RulesEndpointPath);
        using var request = new HttpRequestMessage(HttpMethod.Get, requestUri);
        request.Options.Set(YaraXHttpRequestOptions.AllowRetryKey, value: true);

        using var response = await _httpClient
            .SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancellationToken)
            .ConfigureAwait(false);

        await EnsureSuccessOrThrowAsync(response, cancellationToken).ConfigureAwait(false);

        var result = await response.Content
            .ReadFromJsonAsync(
                YaraXClientJsonSerializerContext.Default.YaraXRulesInfo,
                cancellationToken)
            .ConfigureAwait(false);

        return result
               ?? throw new InvalidOperationException("Response content from YARA rules endpoint was null.");
    }

    public async Task<YaraXRulesStatus> GetRulesStatusAsync(CancellationToken cancellationToken = default)
    {
        var requestUri = BuildEndpointUri(RulesStatusEndpointPath);
        using var request = new HttpRequestMessage(HttpMethod.Get, requestUri);
        request.Options.Set(YaraXHttpRequestOptions.AllowRetryKey, value: true);

        using var response = await _httpClient
            .SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancellationToken)
            .ConfigureAwait(false);

        await EnsureSuccessOrThrowAsync(response, cancellationToken).ConfigureAwait(false);

        var result = await response.Content
            .ReadFromJsonAsync(
                YaraXClientJsonSerializerContext.Default.YaraXRulesStatus,
                cancellationToken)
            .ConfigureAwait(false);

        return result
               ?? throw new InvalidOperationException("Response content from YARA rules/status endpoint was null.");
    }

    public async Task<YaraXRulesStatus> ReloadRulesAsync(CancellationToken cancellationToken = default)
    {
        var requestUri = BuildEndpointUri(RulesReloadEndpointPath);
        using var request = new HttpRequestMessage(HttpMethod.Post, requestUri);
        request.Options.Set(YaraXHttpRequestOptions.AllowRetryKey, value: false);

        using var response = await _httpClient
            .SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancellationToken)
            .ConfigureAwait(false);

        await EnsureSuccessOrThrowAsync(response, cancellationToken).ConfigureAwait(false);

        var result = await response.Content
            .ReadFromJsonAsync(
                YaraXClientJsonSerializerContext.Default.YaraXRulesStatus,
                cancellationToken)
            .ConfigureAwait(false);

        return result
               ?? throw new InvalidOperationException("Response content from YARA rules/reload endpoint was null.");
    }

    public async Task<YaraForgeSyncResult> SyncYaraForgeRulesAsync(
        YaraForgePackage? package = null,
        bool force = false,
        string? releaseTag = null,
        CancellationToken cancellationToken = default)
    {
        var query = new List<string>(capacity: 3);
        if (package.HasValue)
        {
            query.Add($"package={Uri.EscapeDataString(package.Value.ToString())}");
        }

        if (force)
        {
            query.Add("force=true");
        }

        if (!string.IsNullOrWhiteSpace(releaseTag))
        {
            query.Add($"releaseTag={Uri.EscapeDataString(releaseTag.Trim())}");
        }

        var path = query.Count > 0
            ? $"{RulesSyncEndpointPath}?{string.Join('&', query)}"
            : RulesSyncEndpointPath;
        var requestUri = BuildEndpointUri(path);
        using var request = new HttpRequestMessage(HttpMethod.Post, requestUri);
        request.Options.Set(YaraXHttpRequestOptions.AllowRetryKey, value: false);

        using var response = await _httpClient
            .SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancellationToken)
            .ConfigureAwait(false);

        await EnsureSuccessOrThrowAsync(response, cancellationToken).ConfigureAwait(false);

        var result = await response.Content
            .ReadFromJsonAsync(
                YaraXClientJsonSerializerContext.Default.YaraForgeSyncResult,
                cancellationToken)
            .ConfigureAwait(false);

        return result
               ?? throw new InvalidOperationException("Response content from YARA rules/sync endpoint was null.");
    }

    public async Task<YaraXScanResult> ScanBytesAsync(
        ReadOnlyMemory<byte> data,
        YaraXScanOptions? options = null,
        CancellationToken cancellationToken = default)
    {
        var requestUri = BuildEndpointUri(ScanBytesEndpointPath);
        var payload = new YaraXScanBytesRequest
        {
            Data = data.ToArray(),
            Options = options,
        };

        var maxRetryableBytes = _optionsMonitor.CurrentValue?.MaxRetryableContentBytes
                                ?? YaraXClientOptions.DefaultMaxRetryableContentBytes;
        using var content = JsonContent.Create(
            payload,
            YaraXClientJsonSerializerContext.Default.YaraXScanBytesRequest);
        using var request = new HttpRequestMessage(HttpMethod.Post, requestUri)
        {
            Content = content,
        };
        request.Options.Set(YaraXHttpRequestOptions.AllowRetryKey, data.Length <= maxRetryableBytes);

        using var response = await _httpClient
            .SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancellationToken)
            .ConfigureAwait(false);

        await EnsureSuccessOrThrowAsync(response, cancellationToken).ConfigureAwait(false);

        var result = await response.Content
            .ReadFromJsonAsync(
                YaraXClientJsonSerializerContext.Default.YaraXScanResult,
                cancellationToken)
            .ConfigureAwait(false);

        return result
               ?? throw new InvalidOperationException("Response content from YARA scan/bytes endpoint was null.");
    }

    public async Task<YaraXScanResult> ScanStreamAsync(
        Stream source,
        long? expectedLength = null,
        YaraXScanOptions? options = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(source);
        if (!source.CanRead)
        {
            throw new ArgumentException("Source stream must be readable.", nameof(source));
        }

        if (expectedLength.HasValue)
        {
            ArgumentOutOfRangeException.ThrowIfNegative(expectedLength.Value);
        }

        var maxRetryableBytes = _optionsMonitor.CurrentValue?.MaxRetryableContentBytes
                                ?? YaraXClientOptions.DefaultMaxRetryableContentBytes;
        var requestUri = BuildScanStreamUri(options);
        using var content = new NonDisposingStreamContent(source, expectedLength);
        using var request = new HttpRequestMessage(HttpMethod.Post, requestUri)
        {
            Content = content,
        };

        var allowRetry = content.CanReplay
                         && content.KnownLength is { } knownLength
                         && knownLength <= maxRetryableBytes;
        request.Options.Set(YaraXHttpRequestOptions.AllowRetryKey, allowRetry);

        using var response = await _httpClient
            .SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancellationToken)
            .ConfigureAwait(false);

        await EnsureSuccessOrThrowAsync(response, cancellationToken).ConfigureAwait(false);

        var result = await response.Content
            .ReadFromJsonAsync(
                YaraXClientJsonSerializerContext.Default.YaraXScanResult,
                cancellationToken)
            .ConfigureAwait(false);

        return result
               ?? throw new InvalidOperationException("Response content from YARA scan endpoint was null.");
    }

    public async Task<YaraXReferenceScanResult> ScanReferenceAsync(
        YaraXScanReferenceRequest request,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);

        var requestUri = BuildEndpointUri(ScanReferenceEndpointPath);
        using var content = JsonContent.Create(
            request,
            YaraXClientJsonSerializerContext.Default.YaraXScanReferenceRequest);
        using var httpRequest = new HttpRequestMessage(HttpMethod.Post, requestUri)
        {
            Content = content,
        };
        httpRequest.Options.Set(YaraXHttpRequestOptions.AllowRetryKey, value: true);

        using var response = await _httpClient
            .SendAsync(httpRequest, HttpCompletionOption.ResponseHeadersRead, cancellationToken)
            .ConfigureAwait(false);

        await EnsureSuccessOrThrowAsync(response, cancellationToken).ConfigureAwait(false);

        var result = await response.Content
            .ReadFromJsonAsync(
                YaraXClientJsonSerializerContext.Default.YaraXReferenceScanResult,
                cancellationToken)
            .ConfigureAwait(false);

        return result
               ?? throw new InvalidOperationException("Response content from YARA scan/reference endpoint was null.");
    }

    internal static async Task EnsureSuccessOrThrowAsync(
        HttpResponseMessage response,
        CancellationToken cancellationToken)
    {
        if (response.IsSuccessStatusCode)
        {
            return;
        }

        var body = response.Content is not null
            ? await response.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false)
            : string.Empty;

        var statusCodeNumber = (int)response.StatusCode;
        var problem = TryDeserializeProblemDetails(body);
        if (problem is not null
            && (!string.IsNullOrWhiteSpace(problem.Title) || !string.IsNullOrWhiteSpace(problem.Detail)))
        {
            var summary = !string.IsNullOrWhiteSpace(problem.Detail)
                ? problem.Detail
                : problem.Title;

            var message = !string.IsNullOrWhiteSpace(problem.Title) && !string.IsNullOrWhiteSpace(problem.Detail)
                ? string.Create(
                    CultureInfo.InvariantCulture,
                    $"HTTP {statusCodeNumber} ({response.StatusCode}): {problem.Title} - {problem.Detail}")
                : string.Create(
                    CultureInfo.InvariantCulture,
                    $"HTTP {statusCodeNumber} ({response.StatusCode}): {summary}");

            throw new HttpRequestException(
                message,
                inner: null,
                response.StatusCode);
        }

        var fallbackMessage = !string.IsNullOrWhiteSpace(body)
            ? string.Create(
                CultureInfo.InvariantCulture,
                $"Response status code does not indicate success: {statusCodeNumber} ({response.StatusCode}). Body: {body}")
            : string.Create(
                CultureInfo.InvariantCulture,
                $"Response status code does not indicate success: {statusCodeNumber} ({response.StatusCode}).");

        throw new HttpRequestException(
            fallbackMessage,
            inner: null,
            response.StatusCode);
    }

    internal Uri BuildEndpointUri(string relativePath)
    {
        var configuredUrl = _optionsMonitor.CurrentValue?.Url;
        if (!string.IsNullOrWhiteSpace(configuredUrl))
        {
            var combined = $"{configuredUrl.TrimEnd('/')}/{relativePath.TrimStart('/')}";
            if (Uri.TryCreate(combined, UriKind.Absolute, out var endpointUri)
                && (string.Equals(endpointUri.Scheme, Uri.UriSchemeHttp, StringComparison.OrdinalIgnoreCase)
                    || string.Equals(endpointUri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase)))
            {
                return endpointUri;
            }

            throw new InvalidOperationException(
                $"Configured YaraXClient Url '{configuredUrl}' is not a valid HTTP/HTTPS absolute URI.");
        }

        if (_httpClient.BaseAddress is not null)
        {
            var baseAddr = _httpClient.BaseAddress.ToString().TrimEnd('/');
            var combined = $"{baseAddr}/{relativePath.TrimStart('/')}";
            return new Uri(combined, UriKind.Absolute);
        }

        throw new InvalidOperationException(
            "YaraXClient Url must be configured via YaraXClientOptions or HttpClient.BaseAddress.");
    }

    internal Uri BuildScanStreamUri(YaraXScanOptions? options)
    {
        var baseEndpoint = BuildEndpointUri(ScanStreamEndpointPath);
        if (options is null)
        {
            return baseEndpoint;
        }

        var queryParts = new List<string>(6);
        if (!options.IncludeTags)
        {
            queryParts.Add("includeTags=false");
        }

        if (!options.IncludeMetadata)
        {
            queryParts.Add("includeMetadata=false");
        }

        if (!options.IncludePatterns)
        {
            queryParts.Add("includePatterns=false");
        }

        if (options.FastScan.HasValue)
        {
            queryParts.Add(options.FastScan.Value ? "fastScan=true" : "fastScan=false");
        }

        if (options.TimeoutSeconds.HasValue)
        {
            queryParts.Add(
                string.Create(
                    CultureInfo.InvariantCulture,
                    $"timeoutSeconds={options.TimeoutSeconds.Value}"));
        }

        if (options.MaxMatchesPerPattern.HasValue)
        {
            queryParts.Add(
                string.Create(
                    CultureInfo.InvariantCulture,
                    $"maxMatchesPerPattern={options.MaxMatchesPerPattern.Value}"));
        }

        if (queryParts.Count == 0)
        {
            return baseEndpoint;
        }

        var builder = new UriBuilder(baseEndpoint)
        {
            Query = string.Join('&', queryParts),
        };
        return builder.Uri;
    }

    private static YaraXProblemDetails? TryDeserializeProblemDetails(string body)
    {
        if (string.IsNullOrWhiteSpace(body))
        {
            return null;
        }

        try
        {
            return JsonSerializer.Deserialize(
                body,
                YaraXClientJsonSerializerContext.Default.YaraXProblemDetails);
        }
        catch (JsonException)
        {
            return null;
        }
    }
}
