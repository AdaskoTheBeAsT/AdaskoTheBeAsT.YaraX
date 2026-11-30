using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using AdaskoTheBeAsT.YaraX.Contracts;

namespace AdaskoTheBeAsT.YaraX.Interop.IntegrationTest.Support;

internal sealed class MockYaraForgeHttpHandler(
    string releaseTag,
    Dictionary<YaraForgePackage, (byte[] Bytes, string? DigestOverride)> assets)
    : HttpMessageHandler
{
    private int _assetDownloadCount;

    public int AssetDownloadCount => Volatile.Read(ref _assetDownloadCount);

    public void SetDigestOverride(
        YaraForgePackage package,
        string? digestOverride)
    {
        var existing = assets[package];
        assets[package] = (existing.Bytes, digestOverride);
    }

    protected override Task<HttpResponseMessage> SendAsync(
        HttpRequestMessage request,
        CancellationToken cancellationToken)
    {
        var uri = request.RequestUri?.AbsoluteUri ?? string.Empty;
        if (uri.Contains("/releases/latest", StringComparison.OrdinalIgnoreCase)
            || uri.Contains($"/releases/tags/{releaseTag}", StringComparison.OrdinalIgnoreCase))
        {
            var assetObjects = assets.Select(kvp => new
            {
                name = YaraForgeRuleSyncService.GetAssetFileName(kvp.Key),
                browser_download_url =
                    $"https://mock.github.local/download/{YaraForgeRuleSyncService.GetAssetFileName(kvp.Key)}",
                digest = kvp.Value.DigestOverride
                         ?? $"sha256:{Convert.ToHexStringLower(SHA256.HashData(kvp.Value.Bytes))}",
                size = kvp.Value.Bytes.LongLength,
            });

            var json = JsonSerializer.Serialize(
                new
                {
                    tag_name = releaseTag,
                    name = $"YARA Forge {releaseTag}",
                    assets = assetObjects,
                });
            return Task.FromResult(
                new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new StringContent(json, Encoding.UTF8, "application/json"),
                });
        }

        foreach (var kvp in assets)
        {
            var fileName = YaraForgeRuleSyncService.GetAssetFileName(kvp.Key);
            if (uri.EndsWith(fileName, StringComparison.OrdinalIgnoreCase))
            {
                Interlocked.Increment(ref _assetDownloadCount);
                return Task.FromResult(
                    new HttpResponseMessage(HttpStatusCode.OK)
                    {
                        Content = new ByteArrayContent(kvp.Value.Bytes),
                    });
            }
        }

        return Task.FromResult(new HttpResponseMessage(HttpStatusCode.NotFound));
    }
}
