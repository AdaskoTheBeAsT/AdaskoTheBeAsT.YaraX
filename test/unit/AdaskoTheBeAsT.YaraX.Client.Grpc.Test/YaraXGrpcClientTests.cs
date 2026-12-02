using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using AwesomeAssertions;
using Azure.Core;
using Grpc.Net.Client;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Xunit;

#pragma warning disable IDISP016, IDISP017 // Test intentionally asserts ObjectDisposedException after explicit Dispose().

namespace AdaskoTheBeAsT.YaraX.Client.Grpc.Test;

public sealed class YaraXGrpcClientTests
{
    [Fact]
    public void CreateChannel_ValidatesUrlSchemeAndAcceptsHttpAndHttps()
    {
        var invalidAct = () => YaraXGrpcScannerClient.CreateChannel(
            new YaraXGrpcClientOptions
            {
                Url = "ftp://bad.local",
            });
        invalidAct.Should().Throw<InvalidOperationException>();

        var emptyAct = () => YaraXGrpcScannerClient.CreateChannel(
            new YaraXGrpcClientOptions
            {
                Url = string.Empty,
            });
        emptyAct.Should().Throw<InvalidOperationException>();

        using var httpChannel = YaraXGrpcScannerClient.CreateChannel(
            new YaraXGrpcClientOptions
            {
                Url = "http://127.0.0.1:8081",
            });
        httpChannel.Target.Should().Contain("127.0.0.1:8081");

        using var httpsChannel = YaraXGrpcScannerClient.CreateChannel(
            new YaraXGrpcClientOptions
            {
                BaseUrl = "https://yarax.internal:8443",
            });
        httpsChannel.Target.Should().Contain("yarax.internal:8443");
    }

    [Fact]
    public async Task TokenProvider_CachesTokenFromCredentialAndRespectsForceRefreshAndDisabledModeAsync()
    {
        var calls = 0;
        var fakeCredential = new FakeTokenCredential((
            _,
            _) =>
        {
            var n = Interlocked.Increment(ref calls);
            return new AccessToken(
                string.Create(CultureInfo.InvariantCulture, $"token-{n}"),
                DateTimeOffset.UtcNow.AddMinutes(30));
        });

        var options = new YaraXGrpcClientOptions
        {
            Url = "https://yarax.internal:8443",
            Authentication = new YaraXGrpcClientAuthenticationOptions
            {
                Enabled = false,
            },
        };
        var monitor = new MutableOptionsMonitor(options);
        using var provider = new YaraXGrpcEntraTokenProvider(monitor);

        (await provider.GetAccessTokenAsync(cancellationToken: TestContext.Current.CancellationToken))
            .Should()
            .BeNull();

        options.Authentication.Enabled = true;
        options.Authentication.Scope = "api://yarax/.default";
        options.Authentication.Credential = fakeCredential;

        var t1 = await provider.GetAccessTokenAsync(cancellationToken: TestContext.Current.CancellationToken);
        var t2 = await provider.GetAccessTokenAsync(cancellationToken: TestContext.Current.CancellationToken);
        var t3 = await provider.GetAccessTokenAsync(
            forceRefresh: true,
            cancellationToken: TestContext.Current.CancellationToken);

        t1.Should().Be("token-1");
        t2.Should().Be("token-1");
        t3.Should().Be("token-2");
        calls.Should().Be(2);
    }

    [Fact]
    public async Task TokenProvider_ValidatesMissingScopeOrDelegateEmptyTokenAsync()
    {
        var options = new YaraXGrpcClientOptions
        {
            Url = "https://yarax.internal:8443",
            Authentication = new YaraXGrpcClientAuthenticationOptions
            {
                Enabled = true,
                AccessTokenProvider = _ => ValueTask.FromResult(string.Empty),
            },
        };
        using var delegateProvider = new YaraXGrpcEntraTokenProvider(new MutableOptionsMonitor(options));
        Func<Task> emptyDelegateAct = async () =>
            await delegateProvider.GetAccessTokenAsync(cancellationToken: TestContext.Current.CancellationToken);
        await emptyDelegateAct.Should().ThrowAsync<InvalidOperationException>();

        var noScopeOptions = new YaraXGrpcClientOptions
        {
            Url = "https://yarax.internal:8443",
            Authentication = new YaraXGrpcClientAuthenticationOptions
            {
                Enabled = true,
            },
        };
        using var noScopeProvider = new YaraXGrpcEntraTokenProvider(new MutableOptionsMonitor(noScopeOptions));
        Func<Task> noScopeAct = async () =>
            await noScopeProvider.GetAccessTokenAsync(cancellationToken: TestContext.Current.CancellationToken);
        await noScopeAct.Should().ThrowAsync<InvalidOperationException>();
    }

    [Fact]
    public async Task ScanStreamAsync_ValidatesStreamReadabilityExpectedLengthAndDisposedStateAsync()
    {
        using var channel = GrpcChannel.ForAddress("http://127.0.0.1:8081");
        var client = new YaraXGrpcScannerClient(channel);

        await using var writeOnly = new UnreadableStream();
        Func<Task> unreadableAct = async () =>
            await client.ScanStreamAsync(writeOnly, cancellationToken: TestContext.Current.CancellationToken);
        await unreadableAct.Should().ThrowAsync<ArgumentException>();

        await using var ms = new MemoryStream([1, 2, 3]);
        Func<Task> negLenAct = async () =>
            await client.ScanStreamAsync(
                ms,
                expectedLength: -5,
                cancellationToken: TestContext.Current.CancellationToken);
        await negLenAct.Should().ThrowAsync<ArgumentOutOfRangeException>();

        client.Dispose();
        Func<Task> disposedAct = async () => await client.GetRulesInfoAsync(TestContext.Current.CancellationToken);
        await disposedAct.Should().ThrowAsync<ObjectDisposedException>();
    }

    [Fact]
    public void AddYaraXGrpcClient_RegistersServicesAndCallCredentialsHelper()
    {
        var config = new ConfigurationBuilder()
            .AddInMemoryCollection(
                new Dictionary<string, string?>(StringComparer.Ordinal)
                {
                    ["YaraXGrpcClient:Url"] = "https://yarax.internal:8081",
                    ["YaraXGrpcClient:ChunkSizeBytes"] = "131072",
                })
            .Build();

        var services = new ServiceCollection();
        services.AddYaraXGrpcClient(config);

        using var sp = services.BuildServiceProvider();
        var tokenProvider = sp.GetRequiredService<IYaraXGrpcAccessTokenProvider>();
        var client = sp.GetRequiredService<IYaraXGrpcScannerClient>();
        client.Should().BeOfType<YaraXGrpcScannerClient>();

        var creds = YaraXGrpcCallCredentials.CreateBearerCredentials(tokenProvider);
        creds.Should().NotBeNull();

        var delegateServices = new ServiceCollection();
        delegateServices.AddYaraXGrpcClient(opts => opts.Url = "http://127.0.0.1:8081");
        using var delegateSp = delegateServices.BuildServiceProvider();
        delegateSp.GetRequiredService<IYaraXGrpcScannerClient>().Should().BeOfType<YaraXGrpcScannerClient>();
    }

    private sealed class MutableOptionsMonitor(YaraXGrpcClientOptions currentValue)
        : IOptionsMonitor<YaraXGrpcClientOptions>
    {
        public YaraXGrpcClientOptions CurrentValue => currentValue;

        public YaraXGrpcClientOptions Get(string? name) => currentValue;

        public IDisposable? OnChange(Action<YaraXGrpcClientOptions, string?> listener) => null;
    }

    private sealed class FakeTokenCredential(Func<TokenRequestContext, CancellationToken, AccessToken> factory)
        : TokenCredential
    {
        private readonly Func<TokenRequestContext, CancellationToken, AccessToken> _factory =
            factory ?? throw new ArgumentNullException(nameof(factory));

        public override AccessToken GetToken(
            TokenRequestContext requestContext,
            CancellationToken cancellationToken) =>
            _factory.Invoke(requestContext, cancellationToken);

        public override ValueTask<AccessToken> GetTokenAsync(
            TokenRequestContext requestContext,
            CancellationToken cancellationToken) =>
            ValueTask.FromResult(_factory.Invoke(requestContext, cancellationToken));
    }

    private sealed class UnreadableStream : Stream
    {
        public override bool CanRead => false;

        public override bool CanSeek => false;

        public override bool CanWrite => true;

        public override long Length => 0;

        public override long Position { get; set; }

        public override void Flush()
        {
        }

        public override int Read(
            byte[] buffer,
            int offset,
            int count) =>
            throw new NotSupportedException();

        public override long Seek(
            long offset,
            SeekOrigin origin) =>
            throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

        public override void Write(
            byte[] buffer,
            int offset,
            int count)
        {
        }
    }
}
