using System;
using System.Collections.Generic;

namespace AdaskoTheBeAsT.YaraX.Storage.GoogleCloud;

public sealed class GoogleCloudPubSubJobSourceOptions
{
    public string SourceName { get; set; } = "gcp-pubsub";

    public string ProjectId { get; set; } = string.Empty;

    public string SubscriptionId { get; set; } = string.Empty;

    public string? DeadLetterTopicProjectId { get; set; }

    public string? DeadLetterTopicId { get; set; }

    /// <summary>
    /// Optional Pub/Sub endpoint override (e.g., local Pub/Sub emulator <c>localhost:8085</c>).
    /// </summary>
    public string? Endpoint { get; set; }

    public bool UseEmulator { get; set; }

    public int AckDeadlineSeconds { get; set; } = 60;

    public GoogleCloudJobMessageFormat MessageFormat { get; set; } = GoogleCloudJobMessageFormat.Auto;

    public string? DefaultStoreName { get; set; }

    public Dictionary<string, string> BucketStoreMappings { get; } = [with(StringComparer.OrdinalIgnoreCase)];

    public string? DefaultReplySinkName { get; set; }
}
