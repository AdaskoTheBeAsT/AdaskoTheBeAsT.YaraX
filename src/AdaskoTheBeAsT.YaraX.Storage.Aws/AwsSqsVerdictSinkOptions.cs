namespace AdaskoTheBeAsT.YaraX.Storage.Aws;

public sealed class AwsSqsVerdictSinkOptions
{
    public string SinkName { get; set; } = string.Empty;

    public string QueueUrl { get; set; } = string.Empty;

    public string? Region { get; set; }

    public string? ServiceUrl { get; set; }

    /// <summary>
    /// Optional FIFO queue <c>MessageGroupId</c>. Leave null for standard SQS queues.
    /// </summary>
    public string? MessageGroupId { get; set; }
}
