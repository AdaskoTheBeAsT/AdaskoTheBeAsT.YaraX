namespace AdaskoTheBeAsT.YaraX.Storage.Aws;

public sealed class AwsEventBridgeVerdictSinkOptions
{
    public string SinkName { get; set; } = string.Empty;

    public string EventBusName { get; set; } = "default";

    public string Source { get; set; } = "adaskothebeast.yarax";

    public string DetailType { get; set; } = "YaraXScanJobResult";

    public string? Region { get; set; }

    public string? ServiceUrl { get; set; }
}
