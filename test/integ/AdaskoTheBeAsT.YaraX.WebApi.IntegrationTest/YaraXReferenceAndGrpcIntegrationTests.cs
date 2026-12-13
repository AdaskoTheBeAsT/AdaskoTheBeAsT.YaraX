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

#pragma warning disable IDISP001, IDISP003, IDISP014, SCS0018, SEC0112, SEC0116 // Integration tests manage AlbaHost, Kestrel, and channels.

namespace AdaskoTheBeAsT.YaraX.WebApi.IntegrationTest;

public sealed class YaraXReferenceAndGrpcIntegrationTests
{
    [Fact]
    public async Task HttpScanReference_IsNotMappedOnPureLayer1WebApiAsync()
    {
        await using var host = await AlbaHost.For<Program>(builder =>
        {
            builder.UseEnvironment("Development");
            builder.UseSetting("Authentication:Enabled", "false");
        });

        await host.Scenario(s =>
        {
            s.Post.Json(
                    new YaraXScanReferenceRequest
                    {
                        StoreName = "any-store",
                        ObjectKey = "clean.txt",
                    })
                .ToUrl("/api/v1/yarax/scan/reference");
            s.StatusCodeShouldBe(404);
        });
    }

    [Fact]
    public async Task GrpcScanner_EndToEnd_CoversLayer1RpcsNonDisposingStreamAndErrorTrailersAsync()
    {
        var ct = TestContext.Current.CancellationToken;

        await using var host = await AlbaHost.For<Program>(builder =>
        {
            builder.UseEnvironment("Development");
            builder.UseSetting("Authentication:Enabled", "false");
            builder.UseSetting("Grpc:Enabled", "true");
            builder.UseSetting("YaraXConfiguration:MaxInMemoryScanBytes", "65536");
            builder.UseSetting("YaraXConfiguration:MaxJsonScanBytes", "65536");
            builder.UseSetting("YaraXConfiguration:MaxFileBytes", "65536");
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

        // 4. Oversized ScanBytes -> ResourceExhausted with yarax-error trailer
        Func<Task> oversizedAct = async () => await client.ScanBytesAsync(new byte[80 * 1024], cancellationToken: ct);
        var oversizedEx = (await oversizedAct.Should().ThrowAsync<RpcException>()).Which;
        oversizedEx.StatusCode.Should().Be(StatusCode.ResourceExhausted);
        oversizedEx.Trailers.GetValue(YaraXGrpcExceptionInterceptor.ErrorTrailerKey).Should().Be("payload_too_large");

        // 5. ScanReference RPC returns Unimplemented on pure Layer 1 engine
        Func<Task> refAct = async () => await client.ScanReferenceAsync(
            new YaraXScanReferenceRequest
            {
                StoreName = "staging",
                ObjectKey = "sample.bin",
            },
            ct);
        var refEx = (await refAct.Should().ThrowAsync<RpcException>()).Which;
        refEx.StatusCode.Should().Be(StatusCode.Unimplemented);

        // 6. Raw gRPC protocol violation: ScanStream missing header -> InvalidArgument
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
        Func<Task> forbiddenAct = async () => await wrongRoleClient.GetRulesStatusAsync(ct);
        var forbiddenEx = (await forbiddenAct.Should().ThrowAsync<RpcException>()).Which;
        forbiddenEx.StatusCode.Should().Be(StatusCode.PermissionDenied);

        // 3. Expired token followed by forceRefresh -> succeeds after 1 refresh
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
        var payloadBytes = Encoding.UTF8.GetBytes($"dual-port-{YaraXWebApiTestSupport.SmokeMarker}");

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
            var restScan = await restClient.ScanBytesAsync(payloadBytes, cancellationToken: ct);
            restScan.IsMatch.Should().BeTrue();

            // Dedicated HTTP/2 (h2c) port serves gRPC
            var grpcOptions = new YaraXGrpcClientOptions
            {
                Url = string.Create(CultureInfo.InvariantCulture, $"http://127.0.0.1:{grpcPort}"),
                Timeout = TimeSpan.FromSeconds(30),
            };
            using var grpcClient = new YaraXGrpcScannerClient(new StaticGrpcOptionsMonitor(grpcOptions));
            var grpcScan = await grpcClient.ScanBytesAsync(payloadBytes, cancellationToken: ct);
            grpcScan.IsMatch.Should().BeTrue();
            grpcScan.ScannedBytes.Should().Be(restScan.ScannedBytes);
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
