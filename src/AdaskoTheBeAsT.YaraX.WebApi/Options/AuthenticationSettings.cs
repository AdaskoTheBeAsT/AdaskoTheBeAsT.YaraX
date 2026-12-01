namespace AdaskoTheBeAsT.YaraX.WebApi.Options;

public sealed class AuthenticationSettings
{
    public const string SectionName = "Authentication";

    /// <summary>
    /// Fail-closed by default. May only be set to <see langword="false" /> when running in the <c>Development</c> environment.
    /// </summary>
    public bool Enabled { get; set; } = true;

    /// <summary>
    /// Optional token revocation check against <c>IDistributedCache</c> using SHA-256 hashes of <c>jti</c>/bearer tokens.
    /// </summary>
    public bool EnableTokenBlacklist { get; set; }
}
