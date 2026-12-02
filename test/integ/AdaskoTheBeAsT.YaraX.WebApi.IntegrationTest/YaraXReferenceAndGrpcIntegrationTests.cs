using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using AdaskoTheBeAsT.YaraX.Client.Grpc;
using AdaskoTheBeAsT.YaraX.Client.Http;
using AdaskoTheBeAsT.YaraX.Contracts;
using AdaskoTheBeAsT.YaraX.Interop;
using AdaskoTheBeAsT.YaraX.Storage.Abstractions;
using AdaskoTheBeAsT.YaraX.Storage.FileSystem;
using AdaskoTheBeAsT.YaraX.WebApi.Endpoints;
using AdaskoTheBeAsT.YaraX.WebApi.Extensions;
using AdaskoTheBeAsT.YaraX.WebApi.Grpc;
using AdaskoTheBeAsT.YaraX.WebApi.IntegrationTest.Support;
using Alba;
using AwesomeAssertions;
using Grpc.Core;
using Grpc.Net.Client;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Xunit;

#pragma warning disable IDISP001, IDISP003, IDISP014, SCS0018, SEC0112, SEC0116 // Integration tests manage AlbaHost, Kestrel, channels, and temp dirs.

namespace AdaskoTheBeAsT.YaraX.WebApi.IntegrationTest;

public sealed class YaraXReferenceAndGrpcIntegrationTests
{
    [Fact]
    public async Task HttpScanReference_SupportsBothReadModesVersionPinningAndErrorStatusCodesAsync()
    {
        var ct = TestContext.Current.CancellationToken;
        using var storeDir = new TempDirectoryScope();
        var cleanPath = Path.Combine(storeDir.Path, "clean.txt");
        var dirtyPath = Path.Combine(storeDir.Path, "nested", "eicar-smoke.bin");
        var oversizedPath = Path.Combine(storeDir.Path, "too-big.bin");
        Directory.CreateDirectory(Path.GetDirectoryName(dirtyPath)!);

        await File.WriteAllTextAsync(cleanPath, "harmless payload", ct);
        await File.WriteAllTextAsync(dirtyPath, $"prefix-{YaraXWebApiTestSupport.SmokeMarker}-suffix", ct);
        await File.WriteAllBytesAsync(oversizedPath, new byte[4096], ct);

        await using var host = await AlbaHost.For<Program>(builder =>
        {
            builder.UseEnvironment("Development");
            builder.UseSetting("Authentication:Enabled", "false");
            builder.UseSetting("YaraXConfiguration:MaxFileBytes", "2048");
            builder.UseSetting("YaraXPayloadStores:FileSystem:0:StoreName", "spool-store");
            builder.UseSetting("YaraXPayloadStores:FileSystem:0:RootDirectory", storeDir.Path);
            builder.UseSetting("YaraXPayloadStores:FileSystem:0:ReadMode", nameof(YaraXPayloadReadMode.StreamToSpool));
            builder.UseSetting("YaraXPayloadStores:FileSystem:1:StoreName", "mmap-store");
            builder.UseSetting("YaraXPayloadStores:FileSystem:1:RootDirectory", storeDir.Path);
            builder.UseSetting(
                "YaraXPayloadStores:FileSystem:1:ReadMode",
                nameof(YaraXPayloadReadMode.DirectLocalFileMmap));
        });

        using var httpClient = host.Server.CreateClient();
        var scannerClient = new YaraXScannerClient(
            httpClient,
            new YaraXWebApiTestSupport.StaticOptionsMonitor(new YaraXClientOptions()));

        // 1. StreamToSpool clean + matching
        var cleanSpool = await scannerClient.ScanReferenceAsync(
            new YaraXScanReferenceRequest
            {
                StoreName = "spool-store",
                ObjectKey = "clean.txt",
            },
            ct);
        cleanSpool.ScanResult.IsMatch.Should().BeFalse();
        cleanSpool.StoreName.Should().Be("spool-store");
        cleanSpool.ObjectKey.Should().Be("clean.txt");
        cleanSpool.ScannedVersion.Should().NotBeNullOrWhiteSpace();
        cleanSpool.RulesVersion.Should().BePositive();

        var dirtySpool = await scannerClient.ScanReferenceAsync(
            new YaraXScanReferenceRequest
            {
                StoreName = "spool-store",
                ObjectKey = "nested/eicar-smoke.bin",
            },
            ct);
        dirtySpool.ScanResult.IsMatch.Should().BeTrue();
        dirtySpool.ScanResult.Matches.Should().NotBeEmpty();

        // 2. DirectLocalFileMmap zero-copy native scan with exact version pin
        var dirtyMmap = await scannerClient.ScanReferenceAsync(
            new YaraXScanReferenceRequest
            {
                StoreName = "mmap-store",
                ObjectKey = "nested/eicar-smoke.bin",
                ExpectedVersion = dirtySpool.ScannedVersion,
            },
            ct);
        dirtyMmap.ScanResult.IsMatch.Should().BeTrue();
        dirtyMmap.StoreName.Should().Be("mmap-store");
        dirtyMmap.ScannedVersion.Should().Be(dirtySpool.ScannedVersion);

        // 3. Version mismatch -> 409 Conflict
        await host.Scenario(s =>
        {
            s.Post.Json(
                    new YaraXScanReferenceRequest
                    {
                        StoreName = "mmap-store",
                        ObjectKey = "nested/eicar-smoke.bin",
                        ExpectedVersion = "0:0",
                    })
                .ToUrl("/api/v1/yarax/scan/reference");
            s.StatusCodeShouldBe(409);
        });

        // 4. Unknown store -> 400 Bad Request
        await host.Scenario(s =>
        {
            s.Post.Json(
                    new YaraXScanReferenceRequest
                    {
                        StoreName = "unknown-store",
                        ObjectKey = "clean.txt",
                    })
                .ToUrl("/api/v1/yarax/scan/reference");
            s.StatusCodeShouldBe(400);
        });

        // 5. Path traversal -> 400 Bad Request
        await host.Scenario(s =>
        {
            s.Post.Json(
                    new YaraXScanReferenceRequest
                    {
                        StoreName = "spool-store",
                        ObjectKey = "../outside.txt",
                    })
                .ToUrl("/api/v1/yarax/scan/reference");
            s.StatusCodeShouldBe(400);
        });

        // 6. Missing object -> 404 Not Found
        await host.Scenario(s =>
        {
            s.Post.Json(
                    new YaraXScanReferenceRequest
                    {
                        StoreName = "spool-store",
                        ObjectKey = "missing-file.bin",
                    })
                .ToUrl("/api/v1/yarax/scan/reference");
            s.StatusCodeShouldBe(404);
        });

        // 7. Oversized object -> 413 Payload Too Large
        await host.Scenario(s =>
        {
            s.Post.Json(
                    new YaraXScanReferenceRequest
                    {
                        StoreName = "spool-store",
                        ObjectKey = "too-big.bin",
                    })
                .ToUrl("/api/v1/yarax/scan/reference");
            s.StatusCodeShouldBe(413);
        });

        // 8. Invalid scan options -> 400 Bad Request
        await host.Scenario(s =>
        {
            s.Post.Json(
                    new YaraXScanReferenceRequest
                    {
                        StoreName = "spool-store",
                        ObjectKey = "clean.txt",
                        Options = new YaraXScanOptions
                        {
                            TimeoutSeconds = -1,
                        },
                    })
                .ToUrl("/api/v1/yarax/scan/reference");
            s.StatusCodeShouldBe(400);
        });

        // 9. Wrong Content-Type -> 415 Unsupported Media Type
        await host.Scenario(s =>
        {
            s.Post.Text("{}").ContentType("text/plain").ToUrl("/api/v1/yarax/scan/reference");
            s.StatusCodeShouldBe(415);
        });
    }

    [Fact]
    public async Task GrpcScanner_EndToEnd_CoversAllRpcsNonDisposingStreamAndErrorTrailersAsync()
    {
        var ct = TestContext.Current.CancellationToken;
        using var storeDir = new TempDirectoryScope();
        var dirtyPath = Path.Combine(storeDir.Path, "sample.bin");
        var oversizedPath = Path.Combine(storeDir.Path, "huge.bin");
        await File.WriteAllTextAsync(dirtyPath, $"marker:{YaraXWebApiTestSupport.SmokeMarker}", ct);
        await File.WriteAllBytesAsync(oversizedPath, new byte[80 * 1024], ct);

        await using var host = await AlbaHost.For<Program>(builder =>
        {
            builder.UseEnvironment("Development");
            builder.UseSetting("Authentication:Enabled", "false");
            builder.UseSetting("Grpc:Enabled", "true");
            builder.UseSetting("YaraXConfiguration:MaxInMemoryScanBytes", "65536");
            builder.UseSetting("YaraXConfiguration:MaxJsonScanBytes", "65536");
            builder.UseSetting("YaraXConfiguration:MaxFileBytes", "65536");
            builder.UseSetting("YaraXPayloadStores:FileSystem:0:StoreName", "staging");
            builder.UseSetting("YaraXPayloadStores:FileSystem:0:RootDirectory", storeDir.Path);
            builder.UseSetting(
                "YaraXPayloadStores:FileSystem:0:ReadMode",
                nameof(YaraXPayloadReadMode.DirectLocalFileMmap));
        });

        using var handler = host.Server.CreateHandler();
        using var channel = GrpcChannel.ForAddress(
            host.Server.BaseAddress,
            new GrpcChannelOptions
            {
                HttpHandler = handler,
            });
        using var client = new YaraXGrpcScannerClient(
            channel,
            new YaraXGrpcClientOptions
            {
                ChunkSizeBytes = 4096,
                Timeout = TimeSpan.FromSeconds(30),
            });

        // 1. Rules info & status
        var rulesInfo = await client.GetRulesInfoAsync(ct);
        rulesInfo.RuleCount.Should().BePositive();
        rulesInfo.Version.Should().BePositive();

        var rulesStatus = await client.GetRulesStatusAsync(ct);
        rulesStatus.RuleCount.Should().Be(rulesInfo.RuleCount);

        // 2. ScanBytes clean & match
        var cleanBytes = await client.ScanBytesAsync("clean-bytes"u8.ToArray(), cancellationToken: ct);
        cleanBytes.IsMatch.Should().BeFalse();

        var markerBytes = Encoding.UTF8.GetBytes($"grpc-bytes-{YaraXWebApiTestSupport.SmokeMarker}");
        var dirtyBytes = await client.ScanBytesAsync(
            markerBytes,
            new YaraXScanOptions
            {
                IncludeTags = true,
                IncludeMetadata = true,
                IncludePatterns = true,
            },
            ct);
        dirtyBytes.IsMatch.Should().BeTrue();
        dirtyBytes.Matches.Should().NotBeEmpty();

        // 3. ScanStream multi-chunk (> ChunkSizeBytes) without disposing caller stream
        var streamPayload = new byte[12_000];
        var markerUtf8 = Encoding.UTF8.GetBytes(YaraXWebApiTestSupport.SmokeMarker);
        Array.Copy(markerUtf8, 0, streamPayload, 6000, markerUtf8.Length);

        await using var trackedStream = new DisposeTrackingMemoryStream(streamPayload);
        var streamResult = await client.ScanStreamAsync(trackedStream, cancellationToken: ct);
        streamResult.IsMatch.Should().BeTrue();
        streamResult.ScannedBytes.Should().Be(streamPayload.LongLength);
        trackedStream.WasDisposed.Should().BeFalse();

        // 4. ScanReference direct mmap + error mapping + yarax-error trailers
        var refOk = await client.ScanReferenceAsync(
            new YaraXScanReferenceRequest
            {
                StoreName = "staging",
                ObjectKey = "sample.bin",
            },
            ct);
        refOk.ScanResult.IsMatch.Should().BeTrue();
        refOk.ScannedVersion.Should().NotBeNullOrWhiteSpace();

        Func<Task> mismatchAct = async () => await client.ScanReferenceAsync(
            new YaraXScanReferenceRequest
            {
                StoreName = "staging",
                ObjectKey = "sample.bin",
                ExpectedVersion = "bad-version",
            },
            ct);
        var mismatchEx = (await mismatchAct.Should().ThrowAsync<RpcException>()).Which;
        mismatchEx.StatusCode.Should().Be(StatusCode.FailedPrecondition);
        mismatchEx.Trailers.GetValue(YaraXGrpcExceptionInterceptor.ErrorTrailerKey).Should().Be("version_mismatch");

        Func<Task> notFoundAct = async () => await client.ScanReferenceAsync(
            new YaraXScanReferenceRequest
            {
                StoreName = "staging",
                ObjectKey = "missing.bin",
            },
            ct);
        var notFoundEx = (await notFoundAct.Should().ThrowAsync<RpcException>()).Which;
        notFoundEx.StatusCode.Should().Be(StatusCode.NotFound);
        notFoundEx.Trailers.GetValue(YaraXGrpcExceptionInterceptor.ErrorTrailerKey).Should().Be("payload_not_found");

        Func<Task> traversalAct = async () => await client.ScanReferenceAsync(
            new YaraXScanReferenceRequest
            {
                StoreName = "staging",
                ObjectKey = "../escape.bin",
            },
            ct);
        var traversalEx = (await traversalAct.Should().ThrowAsync<RpcException>()).Which;
        traversalEx.StatusCode.Should().Be(StatusCode.InvalidArgument);
        traversalEx.Trailers.GetValue(YaraXGrpcExceptionInterceptor.ErrorTrailerKey).Should().Be("invalid_object_key");

        Func<Task> unknownStoreAct = async () => await client.ScanReferenceAsync(
            new YaraXScanReferenceRequest
            {
                StoreName = "missing-store",
                ObjectKey = "sample.bin",
            },
            ct);
        var unknownStoreEx = (await unknownStoreAct.Should().ThrowAsync<RpcException>()).Which;
        unknownStoreEx.StatusCode.Should().Be(StatusCode.InvalidArgument);
        unknownStoreEx.Trailers.GetValue(YaraXGrpcExceptionInterceptor.ErrorTrailerKey).Should().Be("store_not_found");

        Func<Task> oversizedAct = async () => await client.ScanReferenceAsync(
            new YaraXScanReferenceRequest
            {
                StoreName = "staging",
                ObjectKey = "huge.bin",
            },
            ct);
        var oversizedEx = (await oversizedAct.Should().ThrowAsync<RpcException>()).Which;
        oversizedEx.StatusCode.Should().Be(StatusCode.ResourceExhausted);
        oversizedEx.Trailers.GetValue(YaraXGrpcExceptionInterceptor.ErrorTrailerKey).Should().Be("payload_too_large");

        // 5. Raw gRPC protocol violation: ScanStream missing header -> InvalidArgument
        // Proto3 wire encoding for ScanStreamRequest { bytes chunk (field 2) = "no-header" }:
        // tag = (2 << 3) | 2 = 0x12, length = 9, followed by ASCII bytes.
        var rawBytesMarshaller = Marshallers.Create(static data => data, static data => data);
        var rawScanStreamMethod = new Method<byte[], byte[]>(
            MethodType.ClientStreaming,
            "adaskothebeast.yarax.v1.YaraXScanner",
            "ScanStream",
            rawBytesMarshaller,
            rawBytesMarshaller);
        var callInvoker = channel.CreateCallInvoker();
        byte[] chunkOnlyFrame = [0x12, 0x09, .. Encoding.UTF8.GetBytes("no-header")];
        Func<Task> badStreamAct = async () =>
        {
            using var badStreamCall = callInvoker.AsyncClientStreamingCall(
                rawScanStreamMethod,
                host: null,
                new CallOptions(cancellationToken: ct));
            await badStreamCall.RequestStream.WriteAsync(chunkOnlyFrame, ct);
            await badStreamCall.RequestStream.CompleteAsync();
            await badStreamCall.ResponseAsync;
        };
        var badStreamEx = (await badStreamAct.Should().ThrowAsync<RpcException>()).Which;
        badStreamEx.StatusCode.Should().Be(StatusCode.InvalidArgument);
        badStreamEx.Trailers.GetValue(YaraXGrpcExceptionInterceptor.ErrorTrailerKey).Should().Be("invalid_payload");
    }

    [Fact]
    public async Task GrpcScanner_ProductionJwtAuth_EnforcesBearerTokensAndRetriesOnceOnRefreshAsync()
    {
        var ct = TestContext.Current.CancellationToken;
        using var tokenFactory = new TestJwtTokenFactory();

        await using var host = await AlbaHost.For<Program>(builder =>
        {
            builder.UseEnvironment("Production");
            builder.UseSetting("AllowedHosts", "*");
            builder.UseSetting("Authentication:Enabled", "true");
            builder.UseSetting("Grpc:Enabled", "true");
            builder.UseSetting("Https:EnableHsts", "false");
            builder.UseSetting("Https:EnableHttpsRedirection", "false");
            builder.UseSetting("AzureAd:Instance", "https://login.microsoftonline.com/");
            builder.UseSetting("AzureAd:TenantId", TestJwtTokenFactory.DefaultTenantId);
            builder.UseSetting("AzureAd:ClientId", TestJwtTokenFactory.DefaultApiClientId);
            builder.UseSetting("AzureAd:Audience", TestJwtTokenFactory.DefaultApiAudience);
            builder.UseSetting("AzureAd:RequireHttpsMetadata", "false");
            builder.UseSetting("OpenApi:Enabled", "false");
            builder.ConfigureServices(services => tokenFactory.ConfigureJwtBearerForOfflineValidation(services));
        });

        using var handler = host.Server.CreateHandler();
        using var channel = GrpcChannel.ForAddress(
            host.Server.BaseAddress,
            new GrpcChannelOptions
            {
                HttpHandler = handler,
            });

        // 1. Unauthenticated caller -> StatusCode.Unauthenticated
        using var unauthClient = new YaraXGrpcScannerClient(channel);
        Func<Task> unauthAct = async () => await unauthClient.GetRulesStatusAsync(ct);
        var unauthEx = (await unauthAct.Should().ThrowAsync<RpcException>()).Which;
        unauthEx.StatusCode.Should().Be(StatusCode.Unauthenticated);

        // 2. Token without YaraX.Scan role -> StatusCode.PermissionDenied (403)
        var wrongRoleToken = tokenFactory.CreateToken(roles: ["Unrelated.Role"]);
        using var wrongRoleClient = new YaraXGrpcScannerClient(
            channel,
            tokenProvider: new RotatingTestTokenProvider(wrongRoleToken, wrongRoleToken));
        Func<Task> wrongRoleAct = async () => await wrongRoleClient.GetRulesStatusAsync(ct);
        var wrongRoleEx = (await wrongRoleAct.Should().ThrowAsync<RpcException>()).Which;
        wrongRoleEx.StatusCode.Should().Be(StatusCode.PermissionDenied);

        // 3. First token expired -> client forces refresh once and succeeds with valid YaraX.Scan role!
        var expiredToken = tokenFactory.CreateToken(roles: ["YaraX.Scan"], lifetime: TimeSpan.FromMinutes(-10));
        var validToken = tokenFactory.CreateToken(roles: ["YaraX.Scan"], lifetime: TimeSpan.FromMinutes(15));
        var tokenProvider = new RotatingTestTokenProvider(expiredToken, validToken);

        using var authClient = new YaraXGrpcScannerClient(channel, tokenProvider: tokenProvider);
        var status = await authClient.GetRulesStatusAsync(ct);
        status.RuleCount.Should().BePositive();
        tokenProvider.ForceRefreshCount.Should().Be(1);
    }

    [Fact]
    public Task GrpcDualPort_SamePortAsHttpPort_FailsStartupValidationAsync()
    {
        Func<Task> act = async () =>
        {
            await using var host = await AlbaHost.For<Program>(builder =>
            {
                builder.UseEnvironment("Development");
                builder.UseSetting("Authentication:Enabled", "false");
                builder.UseSetting("Grpc:Enabled", "true");
                builder.UseSetting("Grpc:HttpPort", "8080");
                builder.UseSetting("Grpc:Port", "8080");
            });
        };

        return act.Should()
            .ThrowAsync<InvalidOperationException>()
            .WithMessage("*Grpc*Port*");
    }

    [Fact]
    public async Task LiveDualPortKestrel_ServesHttp1RestAndHttp2GrpcSimultaneouslyAsync()
    {
        var ct = TestContext.Current.CancellationToken;
        using var storeDir = new TempDirectoryScope();
        await File.WriteAllTextAsync(
            Path.Combine(storeDir.Path, "live.txt"),
            $"dual-port-{YaraXWebApiTestSupport.SmokeMarker}",
            ct);

        var httpPort = AllocateFreeLoopbackPort();
        var grpcPort = AllocateFreeLoopbackPort();
        while (grpcPort == httpPort)
        {
            grpcPort = AllocateFreeLoopbackPort();
        }

        var builder = WebApplication.CreateBuilder(
            new WebApplicationOptions
            {
                EnvironmentName = "Development",
            });
        builder.Configuration.AddInMemoryCollection(
            new Dictionary<string, string?>(StringComparer.Ordinal)
            {
                ["Authentication:Enabled"] = "false",
                ["RateLimiting:Enabled"] = "false",
                ["Grpc:Enabled"] = "true",
                ["Grpc:HttpPort"] = httpPort.ToString(CultureInfo.InvariantCulture),
                ["Grpc:Port"] = grpcPort.ToString(CultureInfo.InvariantCulture),
                ["YaraXPayloadStores:FileSystem:0:StoreName"] = "live-store",
                ["YaraXPayloadStores:FileSystem:0:RootDirectory"] = storeDir.Path,
            });

        builder.ConfigureYaraXKestrel();
        builder.AddYaraXAuthenticationAndAuthorization();
        builder.Services.AddProblemDetails();
        builder.Services.AddExceptionHandler<YaraXExceptionHandler>();
        builder.Services.AddHealthChecks();
        builder.Services.AddApiVersioning(options =>
        {
            options.ReportApiVersions = true;
            options.ApiVersionReader = new Asp.Versioning.UrlSegmentApiVersionReader();
        });
        builder.Services.AddOptions<YaraXConfiguration>().BindConfiguration(nameof(YaraXConfiguration));
        builder.Services.AddYaraXInterop();
        builder.Services.AddYaraXReferenceScanning();
        builder.Services.AddYaraXFileSystemPayloadStores(builder.Configuration);
        var grpcSettings = builder.AddYaraXGrpc();
        grpcSettings.Enabled.Should().BeTrue();

        await using var app = builder.Build();
        app.UseExceptionHandler();
        app.UseAuthorization();
        app.MapYaraXHealthProbes();
        app.MapYaraXEndpoints();
        app.MapYaraXGrpcEndpoints();

        await app.StartAsync(ct);
        try
        {
            // HTTP/1.1 port serves REST + health probes
            using var httpClient = new HttpClient
            {
                BaseAddress = new Uri(string.Create(CultureInfo.InvariantCulture, $"http://127.0.0.1:{httpPort}/")),
            };
            var liveResponse = await httpClient.GetAsync("health/live", ct);
            liveResponse.StatusCode.Should().Be(HttpStatusCode.OK);

            var restClient = new YaraXScannerClient(
                httpClient,
                new YaraXWebApiTestSupport.StaticOptionsMonitor(new YaraXClientOptions()));
            var restRef = await restClient.ScanReferenceAsync(
                new YaraXScanReferenceRequest
                {
                    StoreName = "live-store",
                    ObjectKey = "live.txt",
                },
                ct);
            restRef.ScanResult.IsMatch.Should().BeTrue();

            // Dedicated HTTP/2 (h2c) port serves gRPC
            var grpcOptions = new YaraXGrpcClientOptions
            {
                Url = string.Create(CultureInfo.InvariantCulture, $"http://127.0.0.1:{grpcPort}"),
                Timeout = TimeSpan.FromSeconds(30),
            };
            using var grpcClient = new YaraXGrpcScannerClient(new StaticGrpcOptionsMonitor(grpcOptions));
            var grpcRef = await grpcClient.ScanReferenceAsync(
                new YaraXScanReferenceRequest
                {
                    StoreName = "live-store",
                    ObjectKey = "live.txt",
                },
                ct);
            grpcRef.ScanResult.IsMatch.Should().BeTrue();
            grpcRef.ScannedVersion.Should().Be(restRef.ScannedVersion);
        }
        finally
        {
            await app.StopAsync(CancellationToken.None);
        }
    }

    private static int AllocateFreeLoopbackPort()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        return ((IPEndPoint)listener.LocalEndpoint).Port;
    }

    private sealed class TempDirectoryScope : IDisposable
    {
        public TempDirectoryScope()
        {
            Path = System.IO.Path.Combine(System.IO.Path.GetTempPath(), $"yarax-integ-{Guid.NewGuid():N}");
            Directory.CreateDirectory(Path);
        }

        public string Path { get; }

        public void Dispose()
        {
            if (Directory.Exists(Path))
            {
                try
                {
                    Directory.Delete(Path, recursive: true);
                }
                catch (IOException ex)
                {
                    _ = ex.Message;
                }
            }
        }
    }

    private sealed class DisposeTrackingMemoryStream(byte[] buffer)
        : MemoryStream(buffer)
    {
        public bool WasDisposed { get; private set; }

        protected override void Dispose(bool disposing)
        {
            WasDisposed = true;
            base.Dispose(disposing);
        }
    }

    private sealed class RotatingTestTokenProvider(
        string initialToken,
        string refreshedToken)
        : IYaraXGrpcAccessTokenProvider
    {
        public int ForceRefreshCount { get; private set; }

        public ValueTask<string?> GetAccessTokenAsync(
            bool forceRefresh = false,
            CancellationToken cancellationToken = default)
        {
            if (forceRefresh)
            {
                ForceRefreshCount++;
                return ValueTask.FromResult<string?>(refreshedToken);
            }

            return ValueTask.FromResult<string?>(initialToken);
        }
    }

    private sealed class StaticGrpcOptionsMonitor(YaraXGrpcClientOptions currentValue)
        : IOptionsMonitor<YaraXGrpcClientOptions>
    {
        public YaraXGrpcClientOptions CurrentValue => currentValue;

        public YaraXGrpcClientOptions Get(string? name) => currentValue;

        public IDisposable? OnChange(Action<YaraXGrpcClientOptions, string?> listener) => null;
    }
}
