namespace AdaskoTheBeAsT.YaraX.Storage.Aws;

public sealed class AwsSnsVerdictSinkOptions
{
    public string SinkName { get; set; } = string.Empty;

    public string TopicArn { get; set; } = string.Empty;

    public string? Region { get; set; }

    public string? ServiceUrl { get; set; }

    /// <summary>
    /// Optional FIFO SNS topic <c>MessageGroupId</c>. Leave null for standard SNS topics.
    /// </summary>
    public string? MessageGroupId { get; set; }
}
