namespace AdaskoTheBeAsT.YaraX.WebApi.Security;

public static class YaraXAuthConstants
{
    public const string ScanPolicy = "YaraXScan";

    public const string AdminPolicy = "YaraXAdmin";

    public const string ScanRateLimitPolicy = "YaraXScanPolicy";

    public const string AdminRateLimitPolicy = "YaraXAdminPolicy";

    public const string CorsPolicyName = "YaraXConfiguredCors";

    public const string CorrelationIdHeaderName = "X-Correlation-ID";

    public const string CorrelationIdItemKey = "YaraX.CorrelationId";

    public const string CallerOidItemKey = "YaraX.CallerOid";

    public const string CallerAppIdItemKey = "YaraX.CallerAppId";

    public const string CallerTenantIdItemKey = "YaraX.CallerTenantId";

    public const string CallerIdTypeItemKey = "YaraX.CallerIdType";
}
