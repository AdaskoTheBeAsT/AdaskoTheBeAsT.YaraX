using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using AwesomeAssertions;
using Azure.Core;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Http.Resilience;
using Microsoft.Extensions.Options;
using Xunit;

#pragma warning disable IDISP014 // Unit tests construct isolated HttpClient instances with per-test stub handlers.

namespace AdaskoTheBeAsT.YaraX.Client.Http.Test;

public sealed class YaraXClientAuthAndResilienceTests
{
    [Fact]
    public async Task BearerHandler_WhenAuthenticationDisabled_DoesNotAttachAuthorizationHeaderAsync()
    {
        string? observedAuth = null;
        var options = new YaraXClientOptions
        {
            Url = "http://127.0.0.1:8080",
        };
        options.Authentication.Enabled = false;

        using var tokenProvider = new YaraXEntraTokenProvider(new StaticOptionsMonitor(options));
        using var innerHandler = new StubHttpMessageHandler((
            request,
            _) =>
        {
            observedAuth = request.Headers.Authorization?.ToString();
            return Task.FromResult(CreateRulesOkResponse());
        });
        using var authHandler = new YaraXBearerTokenHandler(tokenProvider, new StaticOptionsMonitor(options))
        {
            InnerHandler = innerHandler,
        };
        using var httpClient = new HttpClient(authHandler);
        var client = new YaraXScannerClient(httpClient, new StaticOptionsMonitor(options));

        var info = await client.GetRulesInfoAsync(TestContext.Current.CancellationToken);
        info.RuleCount.Should().Be(1);
        observedAuth.Should().BeNull();
    }

    [Fact]
    public async Task BearerHandler_WithTokenCredential_CachesProactivelyRefreshesAndRetries401OnSafeRequestAsync()
    {
        var tokenIndex = 0;
        var credential = new StubTokenCredential((
            _,
            _) =>
        {
            var current = Interlocked.Increment(ref tokenIndex);
            var expiry = current == 1
                ? DateTimeOffset.UtcNow.AddSeconds(30) // Within ProactiveRefreshMargin -> forces refresh on next call
                : DateTimeOffset.UtcNow.AddHours(1);
            return new AccessToken($"token-{current.ToString(CultureInfo.InvariantCulture)}", expiry);
        });

        var options = new YaraXClientOptions
        {
            Url = "https://scanner.internal",
            Authentication =
            {
                Enabled = true,
                Scope = "api://yarax/.default",
                ProactiveRefreshMargin = TimeSpan.FromMinutes(2),
                Credential = credential,
            },
        };

        var observedTokens = new List<string?>();
        var callCount = 0;
        using var innerHandler = new StubHttpMessageHandler((
            request,
            _) =>
        {
            observedTokens.Add(request.Headers.Authorization?.Parameter);
            var attempt = Interlocked.Increment(ref callCount);
            if (attempt == 1)
            {
                return Task.FromResult(new HttpResponseMessage(HttpStatusCode.Unauthorized));
            }

            return Task.FromResult(CreateRulesOkResponse());
        });

        using var tokenProvider = new YaraXEntraTokenProvider(new StaticOptionsMonitor(options));
        using var authHandler = new YaraXBearerTokenHandler(tokenProvider, new StaticOptionsMonitor(options))
        {
            InnerHandler = innerHandler,
        };
        using var httpClient = new HttpClient(authHandler);
        var client = new YaraXScannerClient(httpClient, new StaticOptionsMonitor(options));

        // First call gets 401 on GET /rules -> safe to retry -> refreshes token and succeeds
        var first = await client.GetRulesInfoAsync(TestContext.Current.CancellationToken);
        first.RuleCount.Should().Be(1);

        // Second call reuses cached token-2 (valid for 1 hour)
        var second = await client.GetRulesInfoAsync(TestContext.Current.CancellationToken);
        second.RuleCount.Should().Be(1);

        observedTokens.Should().Equal("token-1", "token-2", "token-2");
        tokenIndex.Should().Be(2);
    }

    [Fact]
    public async Task BearerHandler_On401WithNonSeekableStream_DoesNotBufferOrRetryAsync()
    {
        var tokenCalls = 0;
        var httpCalls = 0;
        var options = new YaraXClientOptions
        {
            Url = "https://scanner.internal",
            Authentication =
            {
                Enabled = true,
                AccessTokenProvider = _ =>
                {
                    var n = Interlocked.Increment(ref tokenCalls);
                    return ValueTask.FromResult($"delegated-{n.ToString(CultureInfo.InvariantCulture)}");
                },
            },
        };

        using var innerHandler = new StubHttpMessageHandler(async (
            request,
            ct) =>
        {
            Interlocked.Increment(ref httpCalls);
            if (request.Content is not null)
            {
                _ = await request.Content.ReadAsByteArrayAsync(ct);
            }

            return new HttpResponseMessage(HttpStatusCode.Unauthorized)
            {
                Content = new StringContent(
                    """{"title":"Unauthorized","status":401,"detail":"Token expired."}""",
                    Encoding.UTF8,
                    "application/problem+json"),
            };
        });

        using var tokenProvider = new YaraXEntraTokenProvider(new StaticOptionsMonitor(options));
        using var authHandler = new YaraXBearerTokenHandler(tokenProvider, new StaticOptionsMonitor(options))
        {
            InnerHandler = innerHandler,
        };
        using var httpClient = new HttpClient(authHandler);
        var client = new YaraXScannerClient(httpClient, new StaticOptionsMonitor(options));

        await using var nonSeekable = new NonSeekableReadStream("streamed-file-payload"u8.ToArray());
        Func<Task> act = async () => await client.ScanStreamAsync(
            nonSeekable,
            expectedLength: null,
            cancellationToken: TestContext.Current.CancellationToken);

        var ex = (await act.Should().ThrowAsync<HttpRequestException>()).Which;
        ex.StatusCode.Should().Be(HttpStatusCode.Unauthorized);
        httpCalls.Should().Be(1);
        tokenCalls.Should().Be(1);
    }

    [Fact]
    public void ConfigureStandardResilienceOptions_AlignsTimeoutsWithClientTimeout()
    {
        var clientOptions = new YaraXClientOptions
        {
            Timeout = TimeSpan.FromSeconds(45),
        };
        var resilience = new HttpStandardResilienceOptions();

        YaraXClientServiceCollectionExtensions.ConfigureStandardResilienceOptions(resilience, clientOptions);

        resilience.AttemptTimeout.Timeout.Should().Be(TimeSpan.FromSeconds(45));
        resilience.TotalRequestTimeout.Timeout.Should().BeGreaterThanOrEqualTo(TimeSpan.FromSeconds(90));
        resilience.CircuitBreaker.SamplingDuration.Should().BeGreaterThanOrEqualTo(TimeSpan.FromSeconds(90));
    }

    [Fact]
    public async Task AddYaraXHttpClient_ResilienceRetriesSafeGet_AndDoesNotRetryNonSeekableOrLargeStreamPostAsync()
    {
        var attempts = new Dictionary<string, int>(StringComparer.Ordinal);
        using var primaryStub = new StubHttpMessageHandler(async (
            request,
            ct) =>
        {
            var path = request.RequestUri?.AbsolutePath ?? string.Empty;
            attempts[path] = attempts.TryGetValue(path, out var count) ? count + 1 : 1;

            if (request.Content is not null)
            {
                _ = await request.Content.ReadAsByteArrayAsync(ct);
            }

            if (path.EndsWith("/rules", StringComparison.Ordinal)
                && attempts[path] == 1)
            {
                return new HttpResponseMessage(HttpStatusCode.ServiceUnavailable);
            }

            if (path.EndsWith("/scan", StringComparison.Ordinal))
            {
                return new HttpResponseMessage(HttpStatusCode.ServiceUnavailable);
            }

            return CreateRulesOkResponse();
        });

        var services = new ServiceCollection();
        services.AddYaraXHttpClient(
            options =>
            {
                options.Url = "http://127.0.0.1:8080";
                options.Timeout = TimeSpan.FromSeconds(25);
                options.MaxRetryableContentBytes = 128;
            },
            resilience =>
            {
                resilience.Retry.MaxRetryAttempts = 2;
                resilience.Retry.Delay = TimeSpan.FromMilliseconds(5);
            });

#pragma warning disable IDISP011 // Handler lifetime is scoped to the test method beyond the ServiceProvider.
        services.AddHttpClient(nameof(IYaraXScannerClient))
            .ConfigurePrimaryHttpMessageHandler(() => primaryStub);
#pragma warning restore IDISP011

        await using var provider = services.BuildServiceProvider();
        var client = provider.GetRequiredService<IYaraXScannerClient>();

        // 1. Safe GET /api/v1/yarax/rules retries once after 503 and succeeds
        var rules = await client.GetRulesInfoAsync(TestContext.Current.CancellationToken);
        rules.RuleCount.Should().Be(1);
        attempts["/api/v1/yarax/rules"].Should().Be(2);

        // 2. Non-seekable streamed POST /api/v1/yarax/scan MUST NOT retry on 503
        await using var nonSeekable = new NonSeekableReadStream("abcdef"u8.ToArray());
        Func<Task> nonSeekableAct = async () => await client.ScanStreamAsync(
            nonSeekable,
            cancellationToken: TestContext.Current.CancellationToken);
        await nonSeekableAct.Should().ThrowAsync<HttpRequestException>();
        attempts["/api/v1/yarax/scan"].Should().Be(1);

        // 3. Seekable stream larger than MaxRetryableContentBytes MUST NOT retry on 503
        await using var largeSeekable = new MemoryStream(new byte[512]);
        Func<Task> largeAct = async () => await client.ScanStreamAsync(
            largeSeekable,
            expectedLength: 512,
            cancellationToken: TestContext.Current.CancellationToken);
        await largeAct.Should().ThrowAsync<HttpRequestException>();
        attempts["/api/v1/yarax/scan"].Should().Be(2);
    }

    [Fact]
    public async Task EntraTokenProvider_InvalidConfiguration_ThrowsClearInvalidOperationExceptionAsync()
    {
        var missingScope = new YaraXClientOptions
        {
            Authentication =
            {
                Enabled = true,
                TenantId = "tenant",
                ClientId = "client",
                ClientSecret = "secret",
            },
        };

        using var providerMissingScope = new YaraXEntraTokenProvider(new StaticOptionsMonitor(missingScope));
        Func<Task> missingScopeAct = async () =>
            await providerMissingScope.GetAccessTokenAsync(cancellationToken: TestContext.Current.CancellationToken);
        await missingScopeAct.Should().ThrowAsync<InvalidOperationException>().WithMessage("*Scope*");

        var nonHttpsInstance = new YaraXClientOptions
        {
            Authentication =
            {
                Enabled = true,
                Instance = "http://login.microsoftonline.com/",
                TenantId = "tenant",
                ClientId = "client",
                ClientSecret = "secret",
                Scope = "api://yarax/.default",
            },
        };

        using var providerNonHttps = new YaraXEntraTokenProvider(new StaticOptionsMonitor(nonHttpsInstance));
        Func<Task> nonHttpsAct = async () =>
            await providerNonHttps.GetAccessTokenAsync(cancellationToken: TestContext.Current.CancellationToken);
        await nonHttpsAct.Should().ThrowAsync<InvalidOperationException>().WithMessage("*HTTPS*");

        var missingCredentials = new YaraXClientOptions
        {
            Authentication =
            {
                Enabled = true,
                Scope = "api://yarax/.default",
            },
        };
        using var providerMissingCreds = new YaraXEntraTokenProvider(new StaticOptionsMonitor(missingCredentials));
        Func<Task> missingCredsAct = async () =>
            await providerMissingCreds.GetAccessTokenAsync(cancellationToken: TestContext.Current.CancellationToken);
        await missingCredsAct.Should().ThrowAsync<InvalidOperationException>().WithMessage("*TenantId*");

#pragma warning disable CC0037 // Prose comment, not commented-out code.
        // Double-dispose is idempotent
#pragma warning restore CC0037
#pragma warning disable IDISP016, IDISP017 // Deliberately verifying idempotent double-Dispose.
        providerMissingCreds.Dispose();
        providerMissingCreds.Dispose();
#pragma warning restore IDISP016, IDISP017

        // BuildMsalClient constructs a confidential client when credentials and HTTPS instance are valid
        var validMsal = YaraXEntraTokenProvider.BuildMsalClient(
            new YaraXClientAuthenticationOptions
            {
                Enabled = true,
                Instance = "https://login.microsoftonline.com/",
                TenantId = "00000000-0000-0000-0000-000000000001",
                ClientId = "00000000-0000-0000-0000-000000000002",
                ClientSecret = "test-secret",
                Scope = "api://yarax/.default",
            });
        validMsal.Should().NotBeNull();
    }

    private static HttpResponseMessage CreateRulesOkResponse() =>
        new(HttpStatusCode.OK)
        {
            Content = new StringContent(
                """{"ruleCount":1,"rules":[{"identifier":"r1","namespace":"default"}]}""",
                Encoding.UTF8,
                "application/json"),
        };

    private sealed class StaticOptionsMonitor(YaraXClientOptions value)
        : IOptionsMonitor<YaraXClientOptions>
    {
        public YaraXClientOptions CurrentValue { get; } = value;

        public YaraXClientOptions Get(string? name) => CurrentValue;

        public IDisposable? OnChange(Action<YaraXClientOptions, string?> listener) => null;
    }

    private sealed class StubHttpMessageHandler : HttpMessageHandler
    {
        private readonly Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> _handler;

        public StubHttpMessageHandler(Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> handler)
        {
            ArgumentNullException.ThrowIfNull(handler);
            _handler = handler;
        }

        protected override Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request,
            CancellationToken cancellationToken) =>
            _handler(request, cancellationToken);
    }

    private sealed class StubTokenCredential : TokenCredential
    {
        private readonly Func<TokenRequestContext, CancellationToken, AccessToken> _factory;

        public StubTokenCredential(Func<TokenRequestContext, CancellationToken, AccessToken> factory)
        {
            ArgumentNullException.ThrowIfNull(factory);
            _factory = factory;
        }

        public override AccessToken GetToken(
            TokenRequestContext requestContext,
            CancellationToken cancellationToken) =>
            _factory(requestContext, cancellationToken);

        public override ValueTask<AccessToken> GetTokenAsync(
            TokenRequestContext requestContext,
            CancellationToken cancellationToken) =>
            ValueTask.FromResult(_factory(requestContext, cancellationToken));
    }

    private sealed class NonSeekableReadStream(byte[] data) : Stream
    {
        private int _position;

        public override bool CanRead => true;

        public override bool CanSeek => false;

        public override bool CanWrite => false;

        public override long Length => throw new NotSupportedException();

        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }

        public override void Flush()
        {
        }

        public override int Read(
            byte[] buffer,
            int offset,
            int count)
        {
            var remaining = data.Length - _position;
            if (remaining <= 0)
            {
                return 0;
            }

            var toCopy = Math.Min(count, remaining);
            Buffer.BlockCopy(data, _position, buffer, offset, toCopy);
            _position += toCopy;
            return toCopy;
        }

        public override long Seek(
            long offset,
            SeekOrigin origin) =>
            throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

        public override void Write(
            byte[] buffer,
            int offset,
            int count) =>
            throw new NotSupportedException();
    }
}
