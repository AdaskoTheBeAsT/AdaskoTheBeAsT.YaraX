using System;
using System.IO;
using System.Linq;
using System.Net;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using AdaskoTheBeAsT.YaraX.Contracts;
using AdaskoTheBeAsT.YaraX.Grpc.V1;
using AwesomeAssertions;
using Google.Protobuf;
using Grpc.AspNetCore.Server.Model;
using Grpc.Core;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Logging;
using Reqnroll;
using Xunit;

#pragma warning disable IDISP003, IDISP006, IDISP013 // Reqnroll scenario manages Kestrel HTTP2 server across steps.

namespace AdaskoTheBeAsT.YaraX.Client.Grpc.IntegrationTest.Steps;

[Binding]
[Scope(Feature = "GrpcClientIntegration")]
public sealed class GrpcClientIntegrationSteps : IAsyncDisposable
{
    private const string ExpiredToken = "grpc-expired-v1";
    private const string ValidToken = "grpc-valid-v2";
    private const string InfectedMarker = "GRPC-CLIENT-INFECTED-MARKER";

    private WebApplication? _kestrelApp;
    private TestGrpcServerState _state = new();
    private string _baseUrl = string.Empty;
    private int _forceRefreshCount;

    private YaraXRulesInfo? _rulesInfo;
    private YaraXRulesStatus? _rulesStatus;
    private YaraXScanResult? _bytesScanResult;
    private YaraXScanResult? _streamScanResult;
    private YaraXReferenceScanResult? _referenceScanResult;
    private bool _callerStreamRemainedOpen;
    private RpcException? _notFoundException;

    [Given("a real Kestrel HTTP2 gRPC YARA-X server requiring Bearer authentication")]
    public Task GivenHealthyGrpcServerAsync() =>
        StartKestrelGrpcServerAsync(
            new TestGrpcServerState
            {
                RequiredBearerToken = ValidToken,
            });

    [Given(
        "a real Kestrel HTTP2 gRPC YARA-X server injecting UNAVAILABLE, initial UNAUTHENTICATED, and NOT_FOUND faults")]
    public Task GivenFaultingGrpcServerAsync() =>
        StartKestrelGrpcServerAsync(
            new TestGrpcServerState
            {
                RequiredBearerToken = ValidToken,
                FailFirstRulesInfoUnavailable = true,
                FailReferenceNotFound = true,
            });

    [When(
        "I execute GetRulesInfo, GetRulesStatus, ScanBytes, multi-chunk ScanStream, and ScanReference via AddYaraXGrpcClient")]
    public async Task WhenIExecuteAllGrpcCallsAsync()
    {
        var ct = TestContext.Current.CancellationToken;
        var services = new ServiceCollection();
        services.AddSingleton<IYaraXGrpcAccessTokenProvider>(new StaticGrpcTokenProvider(ValidToken));
        services.AddYaraXGrpcClient(options =>
        {
            options.Url = _baseUrl;
            options.ChunkSizeBytes = YaraXGrpcClientOptions.MinChunkSizeBytes;
        });

        await using var provider = services.BuildServiceProvider();
        var client = provider.GetRequiredService<IYaraXGrpcScannerClient>();

        _rulesInfo = await client.GetRulesInfoAsync(ct);
        _rulesStatus = await client.GetRulesStatusAsync(ct);
        _bytesScanResult = await client.ScanBytesAsync(
            Encoding.UTF8.GetBytes($"unary-{InfectedMarker}-end"),
            new YaraXScanOptions
            {
                FastScan = true,
            },
            ct);

        // Build >20 KiB payload so 4 KiB chunks exercise multi-chunk client streaming over real HTTP2.
        var payloadBuilder = new StringBuilder(22 * 1024);
        payloadBuilder.Append('A', 10 * 1024);
        payloadBuilder.Append(InfectedMarker);
        payloadBuilder.Append('Z', 10 * 1024);
        var streamBytes = Encoding.UTF8.GetBytes(payloadBuilder.ToString());

        await using (var stream = new MemoryStream(streamBytes))
        {
            _streamScanResult = await client.ScanStreamAsync(
                stream,
                expectedLength: streamBytes.LongLength,
                options: new YaraXScanOptions
                {
                    IncludeTags = true,
                },
                cancellationToken: ct);
            _callerStreamRemainedOpen = stream.CanRead && stream.Length == streamBytes.LongLength;
        }

        _referenceScanResult = await client.ScanReferenceAsync(
            new YaraXScanReferenceRequest
            {
                StoreName = "grpc-store",
                ObjectKey = "objects/clean.txt",
                ExpectedVersion = "etag-1",
            },
            ct);
    }

    [When("I execute GetRulesInfo, ScanBytes, and ScanReference via AddYaraXGrpcClient")]
    public async Task WhenIExecuteFaultingGrpcCallsAsync()
    {
        var ct = TestContext.Current.CancellationToken;
        var tokenProvider = new RotatingGrpcTokenProvider(
            ExpiredToken,
            ValidToken,
            () => Interlocked.Increment(ref _forceRefreshCount));

        var services = new ServiceCollection();
        services.AddSingleton<IYaraXGrpcAccessTokenProvider>(tokenProvider);
        services.AddYaraXGrpcClient(options =>
        {
            options.Url = _baseUrl;
            options.MaxUnaryRetryAttempts = 3;
            options.InitialRetryBackoff = TimeSpan.FromMilliseconds(20);
        });

        await using var provider = services.BuildServiceProvider();
        var client = provider.GetRequiredService<IYaraXGrpcScannerClient>();

        // First call triggers UNAUTHENTICATED -> token refresh -> UNAVAILABLE -> retry -> OK.
        _rulesInfo = await client.GetRulesInfoAsync(ct);

        // Reset token back to expired so ScanBytes independently verifies UNAUTHENTICATED refresh too.
        tokenProvider.ResetToExpired();
        _bytesScanResult = await client.ScanBytesAsync(
            Encoding.UTF8.GetBytes($"refresh-{InfectedMarker}"),
            cancellationToken: ct);

        try
        {
            await client.ScanReferenceAsync(
                new YaraXScanReferenceRequest
                {
                    StoreName = "grpc-store",
                    ObjectKey = "objects/missing.bin",
                },
                ct);
        }
        catch (RpcException ex)
        {
            _notFoundException = ex;
        }
    }

    [Then(
        "all gRPC responses deserialize accurately, multiple chunks are reassembled, and the caller stream stays open")]
    public void ThenAllGrpcResponsesMatchExpectations()
    {
        _callerStreamRemainedOpen.Should().BeTrue();
        Volatile.Read(ref _state.StreamChunksReceived).Should().BeGreaterThanOrEqualTo(5);

        _rulesInfo.Should().NotBeNull();
        _rulesInfo.Version.Should().Be(7);
        _rulesInfo.RuleCount.Should().Be(1);

        _rulesStatus.Should().NotBeNull();
        _rulesStatus.Version.Should().Be(7);
        _rulesStatus.SourceDescription.Should().Be("grpc-kestrel-rules");

        _bytesScanResult.Should().NotBeNull();
        _bytesScanResult.IsMatch.Should().BeTrue();
        _bytesScanResult.Matches.Should().ContainSingle(m => m.Identifier == "grpc_marker_rule");

        _streamScanResult.Should().NotBeNull();
        _streamScanResult.IsMatch.Should().BeTrue();
        _streamScanResult.ScannedBytes.Should().BeGreaterThan(20 * 1024);

        _referenceScanResult.Should().NotBeNull();
        _referenceScanResult.StoreName.Should().Be("grpc-store");
        _referenceScanResult.ObjectKey.Should().Be("objects/clean.txt");
        _referenceScanResult.ScannedVersion.Should().Be("etag-1");
        _referenceScanResult.ScanResult.IsMatch.Should().BeFalse();
    }

    [Then(
        "GetRulesInfo succeeds after retry, ScanBytes succeeds after token refresh, and ScanReference throws RpcException NotFound")]
    public void ThenGrpcRetryRefreshAndNotFoundMatchExpectations()
    {
        Volatile.Read(ref _state.RulesInfoAttempts).Should().BeGreaterThanOrEqualTo(2);
        Volatile.Read(ref _forceRefreshCount).Should().Be(2);

        _rulesInfo.Should().NotBeNull();
        _rulesInfo.Version.Should().Be(7);

        _bytesScanResult.Should().NotBeNull();
        _bytesScanResult.IsMatch.Should().BeTrue();

        _notFoundException.Should().NotBeNull();
        _notFoundException.StatusCode.Should().Be(StatusCode.NotFound);
    }

    public async ValueTask DisposeAsync()
    {
        if (_kestrelApp is not null)
        {
            await _kestrelApp.StopAsync(CancellationToken.None);
            await _kestrelApp.DisposeAsync();
            _kestrelApp = null;
        }
    }

    private async Task StartKestrelGrpcServerAsync(TestGrpcServerState state)
    {
        var ct = TestContext.Current.CancellationToken;
        _state = state;

        var builder = WebApplication.CreateBuilder();
        builder.Logging.ClearProviders();
        builder.WebHost.ConfigureKestrel(kestrel =>
        {
            kestrel.Listen(
                IPAddress.Loopback,
                0,
                listenOptions => listenOptions.Protocols = HttpProtocols.Http2);
        });

        builder.Services.AddGrpc();
        builder.Services.AddSingleton(_state);
        builder.Services.TryAddEnumerable(
            ServiceDescriptor
                .Singleton<IServiceMethodProvider<TestYaraXScannerGrpcService>, TestYaraXGrpcMethodProvider>());

        _kestrelApp = builder.Build();
        _kestrelApp.MapGrpcService<TestYaraXScannerGrpcService>();
        await _kestrelApp.StartAsync(ct);

        var addresses = _kestrelApp.Services.GetRequiredService<IServer>()
            .Features.Get<IServerAddressesFeature>()!
            .Addresses;
        _baseUrl = addresses.First().TrimEnd('/');
    }

    private sealed class TestGrpcServerState
    {
        public int RulesInfoAttempts;
        public int StreamChunksReceived;

        public string RequiredBearerToken { get; init; } = string.Empty;

        public bool FailFirstRulesInfoUnavailable { get; init; }

        public bool FailReferenceNotFound { get; init; }
    }

    private sealed class StaticGrpcTokenProvider(string token) : IYaraXGrpcAccessTokenProvider
    {
        public ValueTask<string?> GetAccessTokenAsync(
            bool forceRefresh = false,
            CancellationToken cancellationToken = default) =>
            ValueTask.FromResult<string?>(token);
    }

    private sealed class RotatingGrpcTokenProvider : IYaraXGrpcAccessTokenProvider
    {
        private readonly string _expiredToken;
        private readonly string _validToken;
        private readonly Action _onForceRefresh;
        private volatile string _currentToken;

        public RotatingGrpcTokenProvider(
            string expiredToken,
            string validToken,
            Action onForceRefresh)
        {
            _expiredToken = expiredToken;
            _validToken = validToken;
            _onForceRefresh = onForceRefresh;
            _currentToken = expiredToken;
        }

        public void ResetToExpired() => _currentToken = _expiredToken;

        public ValueTask<string?> GetAccessTokenAsync(
            bool forceRefresh = false,
            CancellationToken cancellationToken = default)
        {
            if (forceRefresh)
            {
                _onForceRefresh?.Invoke();
                _currentToken = _validToken;
            }

            return ValueTask.FromResult<string?>(_currentToken);
        }
    }

    private sealed class TestYaraXGrpcMethodProvider : IServiceMethodProvider<TestYaraXScannerGrpcService>
    {
        private const string ServiceName = "adaskothebeast.yarax.v1.YaraXScanner";

        private static readonly Method<ScanBytesRequest, ScanResponse> ScanBytesMethod = new(
            MethodType.Unary,
            ServiceName,
            "ScanBytes",
            CreateMarshaller(ScanBytesRequest.Parser),
            CreateMarshaller(ScanResponse.Parser));

        private static readonly Method<ScanStreamRequest, ScanResponse> ScanStreamMethod = new(
            MethodType.ClientStreaming,
            ServiceName,
            "ScanStream",
            CreateMarshaller(ScanStreamRequest.Parser),
            CreateMarshaller(ScanResponse.Parser));

        private static readonly Method<ScanReferenceRequest, ScanReferenceResponse> ScanReferenceMethod = new(
            MethodType.Unary,
            ServiceName,
            "ScanReference",
            CreateMarshaller(ScanReferenceRequest.Parser),
            CreateMarshaller(ScanReferenceResponse.Parser));

        private static readonly Method<GetRulesInfoRequest, RulesInfoResponse> GetRulesInfoMethod = new(
            MethodType.Unary,
            ServiceName,
            "GetRulesInfo",
            CreateMarshaller(GetRulesInfoRequest.Parser),
            CreateMarshaller(RulesInfoResponse.Parser));

        private static readonly Method<GetRulesStatusRequest, RulesStatusResponse> GetRulesStatusMethod = new(
            MethodType.Unary,
            ServiceName,
            "GetRulesStatus",
            CreateMarshaller(GetRulesStatusRequest.Parser),
            CreateMarshaller(RulesStatusResponse.Parser));

        public void OnServiceMethodDiscovery(ServiceMethodProviderContext<TestYaraXScannerGrpcService> context)
        {
            context.AddUnaryMethod(
                ScanBytesMethod,
                [],
                static (
                    service,
                    request,
                    callContext) => service.ScanBytesAsync(request, callContext));
            context.AddClientStreamingMethod(
                ScanStreamMethod,
                [],
                static (
                    service,
                    requestStream,
                    callContext) => service.ScanStreamAsync(requestStream, callContext));
            context.AddUnaryMethod(
                ScanReferenceMethod,
                [],
                static (
                    service,
                    request,
                    callContext) => service.ScanReferenceAsync(request, callContext));
            context.AddUnaryMethod(
                GetRulesInfoMethod,
                [],
                static (
                    service,
                    request,
                    callContext) => service.GetRulesInfoAsync(request, callContext));
            context.AddUnaryMethod(
                GetRulesStatusMethod,
                [],
                static (
                    service,
                    request,
                    callContext) => service.GetRulesStatusAsync(request, callContext));
        }

        private static Marshaller<T> CreateMarshaller<T>(MessageParser<T> parser)
            where T : IMessage<T> =>
            Marshallers.Create(
                static message => message.ToByteArray(),
                parser.ParseFrom);
    }

    private sealed class TestYaraXScannerGrpcService(TestGrpcServerState state)
    {
        public Task<ScanResponse> ScanBytesAsync(
            ScanBytesRequest request,
            ServerCallContext context)
        {
            EnsureAuthorized(context);
            return Task.FromResult(BuildScanResponse(request.Data.ToByteArray()));
        }

        public async Task<ScanResponse> ScanStreamAsync(
            IAsyncStreamReader<ScanStreamRequest> requestStream,
            ServerCallContext context)
        {
            EnsureAuthorized(context);
            await using var ms = new MemoryStream();
            while (await requestStream.MoveNext(context.CancellationToken).ConfigureAwait(false))
            {
                if (requestStream.Current.PayloadCase == ScanStreamRequest.PayloadOneofCase.Chunk)
                {
                    Interlocked.Increment(ref state.StreamChunksReceived);
                    var span = requestStream.Current.Chunk.Memory;
                    await ms.WriteAsync(span, context.CancellationToken).ConfigureAwait(false);
                }
            }

            return BuildScanResponse(ms.ToArray());
        }

        public Task<ScanReferenceResponse> ScanReferenceAsync(
            ScanReferenceRequest request,
            ServerCallContext context)
        {
            EnsureAuthorized(context);
            if (state.FailReferenceNotFound)
            {
                throw new RpcException(new Status(StatusCode.NotFound, $"Object '{request.ObjectKey}' not found."));
            }

            return Task.FromResult(
                new ScanReferenceResponse
                {
                    StoreName = request.StoreName,
                    ObjectKey = request.ObjectKey,
                    ScannedVersion = request.HasExpectedVersion ? request.ExpectedVersion : "etag-1",
                    RulesVersion = 7,
                    ScanResult = BuildScanResponse("clean grpc reference"u8.ToArray()),
                });
        }

        public Task<RulesInfoResponse> GetRulesInfoAsync(
            GetRulesInfoRequest request,
            ServerCallContext context)
        {
            ArgumentNullException.ThrowIfNull(request);
            EnsureAuthorized(context);
            var attempt = Interlocked.Increment(ref state.RulesInfoAttempts);
            if (state.FailFirstRulesInfoUnavailable
                && attempt == 1)
            {
                throw new RpcException(new Status(StatusCode.Unavailable, "Temporary gRPC backend restart."));
            }

            var response = new RulesInfoResponse
            {
                Version = 7,
                RuleCount = 1,
                LoadedAtUtc = DateTimeOffset.UtcNow.ToString("O"),
            };
            response.Rules.Add(
                new AdaskoTheBeAsT.YaraX.Grpc.V1.RuleInfo
                {
                    Identifier = "grpc_marker_rule",
                    Namespace = "default",
                });
            return Task.FromResult(response);
        }

        public Task<RulesStatusResponse> GetRulesStatusAsync(
            GetRulesStatusRequest request,
            ServerCallContext context)
        {
            ArgumentNullException.ThrowIfNull(request);
            EnsureAuthorized(context);
            return Task.FromResult(
                new RulesStatusResponse
                {
                    Version = 7,
                    RuleCount = 1,
                    LoadedAtUtc = DateTimeOffset.UtcNow.ToString("O"),
                    SourceDescription = "grpc-kestrel-rules",
                });
        }

        private static ScanResponse BuildScanResponse(byte[] bytes)
        {
            var text = Encoding.UTF8.GetString(bytes);
            var isMatch = text.Contains(InfectedMarker, StringComparison.Ordinal);
            var response = new ScanResponse
            {
                IsMatch = isMatch,
                ScannedBytes = bytes.LongLength,
                DurationMilliseconds = 0.8,
            };

            if (isMatch)
            {
                var match = new RuleMatch
                {
                    Identifier = "grpc_marker_rule",
                    Namespace = "default",
                };
                match.Tags.Add("grpc");
                response.Matches.Add(match);
            }

            return response;
        }

        private void EnsureAuthorized(ServerCallContext context)
        {
            if (string.IsNullOrEmpty(state.RequiredBearerToken))
            {
                return;
            }

            var authHeader = context.RequestHeaders.GetValue("authorization");
            if (!string.Equals(authHeader, $"Bearer {state.RequiredBearerToken}", StringComparison.Ordinal))
            {
                throw new RpcException(new Status(StatusCode.Unauthenticated, "Invalid or expired bearer token."));
            }
        }
    }
}
