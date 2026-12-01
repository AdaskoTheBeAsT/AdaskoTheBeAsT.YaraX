using System;
using System.Threading;
using System.Threading.Tasks;
using Azure.Core;
using Azure.Identity;
using Microsoft.Extensions.Options;
using Microsoft.Identity.Client;

namespace AdaskoTheBeAsT.YaraX.Client.Http;

/// <summary>
/// Thread-safe Entra ID token provider supporting custom delegates, <see cref="TokenCredential"/>,
/// Managed/Workload Identity, and MSAL <c>client_credentials</c> with proactive early refresh.
/// </summary>
internal sealed class YaraXEntraTokenProvider(
    IOptionsMonitor<YaraXClientOptions> optionsMonitor)
    : IYaraXAccessTokenProvider,
        IDisposable
{
    private readonly IOptionsMonitor<YaraXClientOptions> _optionsMonitor =
        optionsMonitor ?? throw new ArgumentNullException(nameof(optionsMonitor));

    private readonly SemaphoreSlim _gate = new(initialCount: 1, maxCount: 1);

    private string? _cachedToken;
    private long _cachedExpiresOnTicks = DateTimeOffset.MinValue.Ticks;
    private string? _cachedConfigFingerprint;
    private IConfidentialClientApplication? _msalClient;
    private TokenCredential? _managedIdentityCredential;
    private int _disposed;

    public async ValueTask<string> GetAccessTokenAsync(
        bool forceRefresh = false,
        CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

        var auth = _optionsMonitor.CurrentValue.Authentication;
        if (!auth.Enabled)
        {
            throw new InvalidOperationException(
                "YaraXClient authentication is disabled; access tokens cannot be acquired.");
        }

        if (auth.AccessTokenProvider is not null)
        {
            return await AcquireFromDelegateAsync(auth.AccessTokenProvider, cancellationToken).ConfigureAwait(false);
        }

        var scope = RequireScope(auth);
        var refreshMargin = NormalizeRefreshMargin(auth.ProactiveRefreshMargin);
        var fingerprint = BuildFingerprint(auth, scope);

        if (!forceRefresh
            && TryGetCachedToken(fingerprint, refreshMargin, out var cached))
        {
            return cached;
        }

        return await AcquireAndCacheTokenAsync(auth, scope, fingerprint, refreshMargin, forceRefresh, cancellationToken)
            .ConfigureAwait(false);
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        _gate.Dispose();
    }

    internal static IConfidentialClientApplication BuildMsalClient(YaraXClientAuthenticationOptions auth)
    {
        if (string.IsNullOrWhiteSpace(auth.TenantId)
            || string.IsNullOrWhiteSpace(auth.ClientId)
            || string.IsNullOrWhiteSpace(auth.ClientSecret))
        {
            throw new InvalidOperationException(
                "YaraXClient Authentication requires TenantId, ClientId, and ClientSecret when neither UseManagedIdentity, Credential, nor AccessTokenProvider is configured.");
        }

        var instance = string.IsNullOrWhiteSpace(auth.Instance)
            ? YaraXClientAuthenticationOptions.DefaultInstance
            : auth.Instance.Trim();
        var authority = $"{instance.TrimEnd('/')}/{auth.TenantId.Trim()}";
        if (!Uri.TryCreate(authority, UriKind.Absolute, out var authorityUri)
            || !string.Equals(authorityUri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidOperationException(
                "YaraXClient Authentication:Instance must form a valid HTTPS authority URI.");
        }

        return ConfidentialClientApplicationBuilder
            .Create(auth.ClientId.Trim())
            .WithClientSecret(auth.ClientSecret)
            .WithAuthority(authorityUri)
            .Build();
    }

    private static async ValueTask<string> AcquireFromDelegateAsync(
        Func<CancellationToken, ValueTask<string>> provider,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(provider);
        var delegatedToken = await provider.Invoke(cancellationToken).ConfigureAwait(false);
        if (string.IsNullOrWhiteSpace(delegatedToken))
        {
            throw new InvalidOperationException("Configured YaraXClient AccessTokenProvider returned an empty token.");
        }

        return delegatedToken;
    }

    private static string RequireScope(YaraXClientAuthenticationOptions auth)
    {
        if (string.IsNullOrWhiteSpace(auth.Scope))
        {
            throw new InvalidOperationException(
                "YaraXClient Authentication:Scope must be configured when Entra ID authentication is enabled.");
        }

        return auth.Scope.Trim();
    }

    private static TimeSpan NormalizeRefreshMargin(TimeSpan margin) => margin < TimeSpan.Zero ? TimeSpan.Zero : margin;

    private static string ResolveAuthMode(YaraXClientAuthenticationOptions auth) =>
        auth switch
        {
            { Credential: not null } => "credential",
            { UseManagedIdentity: true } => "mi",
            _ => "secret",
        };

    private static string BuildFingerprint(
        YaraXClientAuthenticationOptions auth,
        string scope) =>
        string.Join(
            '|',
            ResolveAuthMode(auth),
            auth.Instance.Trim(),
            auth.TenantId.Trim(),
            auth.ClientId.Trim(),
            auth.ManagedIdentityClientId?.Trim() ?? string.Empty,
            scope);

    private async Task<string> AcquireAndCacheTokenAsync(
        YaraXClientAuthenticationOptions auth,
        string scope,
        string fingerprint,
        TimeSpan refreshMargin,
        bool forceRefresh,
        CancellationToken cancellationToken)
    {
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (!forceRefresh
                && TryGetCachedToken(fingerprint, refreshMargin, out var cached))
            {
                return cached;
            }

            if (!string.Equals(_cachedConfigFingerprint, fingerprint, StringComparison.Ordinal))
            {
                _msalClient = null;
                _managedIdentityCredential = null;
                _cachedToken = null;
                Volatile.Write(ref _cachedExpiresOnTicks, DateTimeOffset.MinValue.Ticks);
                _cachedConfigFingerprint = fingerprint;
            }

            var (token, expiresOn) = await AcquireTokenCoreAsync(auth, scope, forceRefresh, cancellationToken)
                .ConfigureAwait(false);
            if (string.IsNullOrWhiteSpace(token))
            {
                throw new InvalidOperationException("Entra ID token acquisition returned an empty access token.");
            }

            _cachedToken = token;
            Volatile.Write(ref _cachedExpiresOnTicks, expiresOn.UtcTicks);
            return token;
        }
        finally
        {
            _gate.Release();
        }
    }

    private bool TryGetCachedToken(
        string fingerprint,
        TimeSpan refreshMargin,
        out string token)
    {
        var current = _cachedToken;
        var expiresOnTicks = Volatile.Read(ref _cachedExpiresOnTicks);
        if (!string.IsNullOrEmpty(current)
            && string.Equals(_cachedConfigFingerprint, fingerprint, StringComparison.Ordinal)
            && (DateTimeOffset.UtcNow + refreshMargin).UtcTicks < expiresOnTicks)
        {
            token = current;
            return true;
        }

        token = string.Empty;
        return false;
    }

    private async Task<(string Token, DateTimeOffset ExpiresOn)> AcquireTokenCoreAsync(
        YaraXClientAuthenticationOptions auth,
        string scope,
        bool forceRefresh,
        CancellationToken cancellationToken)
    {
        if (auth.Credential is not null)
        {
            var context = new TokenRequestContext([scope]);
            var accessToken = await auth.Credential.GetTokenAsync(context, cancellationToken).ConfigureAwait(false);
            return (accessToken.Token, accessToken.ExpiresOn);
        }

        if (auth.UseManagedIdentity)
        {
            _managedIdentityCredential ??= !string.IsNullOrWhiteSpace(auth.ManagedIdentityClientId)
                ? new ManagedIdentityCredential(
                    ManagedIdentityId.FromUserAssignedClientId(auth.ManagedIdentityClientId.Trim()))
                : new DefaultAzureCredential();

            var context = new TokenRequestContext([scope]);
            var accessToken = await _managedIdentityCredential
                .GetTokenAsync(context, cancellationToken)
                .ConfigureAwait(false);
            return (accessToken.Token, accessToken.ExpiresOn);
        }

        _msalClient ??= BuildMsalClient(auth);
        var result = await _msalClient
            .AcquireTokenForClient([scope])
            .WithForceRefresh(forceRefresh)
            .ExecuteAsync(cancellationToken)
            .ConfigureAwait(false);

        return (result.AccessToken, result.ExpiresOn);
    }
}
