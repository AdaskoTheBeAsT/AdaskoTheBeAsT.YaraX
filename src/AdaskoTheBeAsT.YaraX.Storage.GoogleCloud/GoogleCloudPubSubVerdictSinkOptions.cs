namespace AdaskoTheBeAsT.YaraX.Storage.GoogleCloud;

public sealed class GoogleCloudPubSubVerdictSinkOptions
{
    public string SinkName { get; set; } = string.Empty;

    public string ProjectId { get; set; } = string.Empty;

    public string TopicId { get; set; } = string.Empty;

    public string? Endpoint { get; set; }

    public bool UseEmulator { get; set; }

    public string? OrderingKey { get; set; }
}
