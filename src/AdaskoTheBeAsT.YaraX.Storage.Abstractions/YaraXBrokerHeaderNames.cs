namespace AdaskoTheBeAsT.YaraX.Storage.Abstractions;

public static class YaraXBrokerHeaderNames
{
    public const string TraceParent = "traceparent";

    public const string TraceState = "tracestate";

    public const string Verdict = "yarax-verdict";

    public const string StoreName = "yarax-store";

    public const string JobId = "yarax-job-id";

    public const string CorrelationId = "yarax-correlation-id";

    public const string RulesVersion = "yarax-rules-version";

    public const string ScannedAtUtc = "yarax-scanned-at";
}
