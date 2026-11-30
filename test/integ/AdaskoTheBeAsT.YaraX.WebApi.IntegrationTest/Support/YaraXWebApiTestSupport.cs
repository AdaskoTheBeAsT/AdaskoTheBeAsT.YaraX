using System;
using System.IO;
using System.IO.Compression;
using System.Net;
using System.Net.Http;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using AdaskoTheBeAsT.YaraX.Client.Http;
using AdaskoTheBeAsT.YaraX.Contracts;
using AdaskoTheBeAsT.YaraX.Interop;
using Microsoft.Extensions.Options;

namespace AdaskoTheBeAsT.YaraX.WebApi.IntegrationTest.Support;

internal static class YaraXWebApiTestSupport
{
    public const string SmokeMarker = "ADASKOTHEBEAST-YARAX-TEST-MARKER-7F9A3C";

    public static byte[] CreateForgeZip(
        string entryPath,
        string ruleText)
    {
        using var ms = new MemoryStream();
        using (var archive = new ZipArchive(ms, ZipArchiveMode.Create, leaveOpen: true))
        {
            var entry = archive.CreateEntry(entryPath);
            using var writer = new StreamWriter(
                entry.Open(),
                new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
            writer.Write(ruleText);
        }

        return ms.ToArray();
    }

    internal sealed class SinglePackageForgeHttpHandler(
        string releaseTag,
        YaraForgePackage package,
        byte[] zipBytes)
        : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request,
            CancellationToken cancellationToken)
        {
            var uri = request.RequestUri?.AbsoluteUri ?? string.Empty;
            var assetName = YaraForgeRuleSyncService.GetAssetFileName(package);
            if (uri.Contains("/releases/latest", StringComparison.OrdinalIgnoreCase))
            {
                var json = JsonSerializer.Serialize(
                    new
                    {
                        tag_name = releaseTag,
                        assets = new[]
                        {
                            new
                            {
                                name = assetName,
                                browser_download_url = $"https://mock.github.local/download/{assetName}",
                                digest = $"sha256:{Convert.ToHexStringLower(SHA256.HashData(zipBytes))}",
                                size = zipBytes.LongLength,
                            },
                        },
                    });
                return Task.FromResult(
                    new HttpResponseMessage(HttpStatusCode.OK)
                    {
                        Content = new StringContent(json, Encoding.UTF8, "application/json"),
                    });
            }

            if (uri.EndsWith(assetName, StringComparison.OrdinalIgnoreCase))
            {
                return Task.FromResult(
                    new HttpResponseMessage(HttpStatusCode.OK)
                    {
                        Content = new ByteArrayContent(zipBytes),
                    });
            }

            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.NotFound));
        }
    }

    internal sealed class StaticOptionsMonitor(YaraXClientOptions value)
        : IOptionsMonitor<YaraXClientOptions>
    {
        public YaraXClientOptions CurrentValue { get; } = value;

        public YaraXClientOptions Get(string? name) => CurrentValue;

        public IDisposable? OnChange(Action<YaraXClientOptions, string?> listener) => null;
    }
}
