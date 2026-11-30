using System;
using System.Collections.Generic;
using System.Security.Cryptography;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Protocols;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;
using Microsoft.IdentityModel.Tokens;

namespace AdaskoTheBeAsT.YaraX.WebApi.IntegrationTest.Support;

internal sealed class TestJwtTokenFactory : IDisposable
{
    public const string DefaultTenantId = "11111111-2222-3333-4444-555555555555";
    public const string DefaultApiClientId = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
    public const string DefaultApiAudience = $"api://{DefaultApiClientId}";
    public const string DefaultIssuer = $"https://login.microsoftonline.com/{DefaultTenantId}/v2.0";

    private readonly RSA _rsa;
    private readonly RsaSecurityKey _signingKey;
    private readonly JsonWebTokenHandler _handler = new();

    public TestJwtTokenFactory()
    {
        _rsa = RSA.Create(2048);
        _signingKey = new RsaSecurityKey(_rsa)
        {
            KeyId = "test-entra-kid-1",
        };
    }

    public void ConfigureJwtBearerForOfflineValidation(IServiceCollection services)
    {
        var openIdConfig = new OpenIdConnectConfiguration
        {
            Issuer = DefaultIssuer,
        };
        openIdConfig.SigningKeys.Add(_signingKey);

        services.PostConfigure<JwtBearerOptions>(
            JwtBearerDefaults.AuthenticationScheme,
            options =>
            {
                options.RequireHttpsMetadata = false;
                options.Configuration = openIdConfig;
                options.ConfigurationManager = new StaticConfigurationManager<OpenIdConnectConfiguration>(openIdConfig);
                options.MetadataAddress = string.Empty;
            });
    }

    public string CreateToken(
        string? tenantId = DefaultTenantId,
        string? issuer = DefaultIssuer,
        string? audience = DefaultApiAudience,
        string oid = "user-oid-001",
        string azp = "caller-app-001",
        string idtyp = "app",
        string[]? roles = null,
        string? scope = null,
        string? jti = null,
        TimeSpan? lifetime = null)
    {
        var now = DateTime.UtcNow;
        var effectiveLifetime = lifetime ?? TimeSpan.FromMinutes(15);
        var expires = now.Add(effectiveLifetime);
        var notBefore = expires < now ? expires.AddMinutes(-5) : now.AddMinutes(-1);

        var claims = new Dictionary<string, object>(StringComparer.Ordinal)
        {
            [nameof(oid)] = oid,
            ["sub"] = oid,
            [nameof(azp)] = azp,
            [nameof(idtyp)] = idtyp,
            [nameof(jti)] = jti ?? Guid.NewGuid().ToString("N"),
        };

        if (!string.IsNullOrWhiteSpace(tenantId))
        {
            claims["tid"] = tenantId;
        }

        if (roles is { Length: > 0 })
        {
            claims[nameof(roles)] = roles;
        }

        if (!string.IsNullOrWhiteSpace(scope))
        {
            claims["scp"] = scope;
        }

        var descriptor = new SecurityTokenDescriptor
        {
            Issuer = issuer,
            Audience = audience,
            Claims = claims,
            NotBefore = notBefore,
            Expires = expires,
            IssuedAt = notBefore,
            SigningCredentials = new SigningCredentials(_signingKey, SecurityAlgorithms.RsaSha256),
        };

        return _handler.CreateToken(descriptor);
    }

    public void Dispose() => _rsa.Dispose();
}
