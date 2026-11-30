namespace AdaskoTheBeAsT.YaraX.WebApi.Options;

public sealed class RateLimiterSettings
{
    public const string SectionName = "RateLimiter";

    public bool Enabled { get; set; } = true;

    public ScanRateLimitRule Scan { get; set; } = new();

    public AdminRateLimitRule Admin { get; set; } = new();
}
