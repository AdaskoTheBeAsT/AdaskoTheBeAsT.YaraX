using System;
using System.Collections.Generic;

namespace AdaskoTheBeAsT.YaraX.Storage.Aws;

public sealed class AwsSqsJobSourceOptions
{
    public string SourceName { get; set; } = "aws-sqs";

    public string QueueUrl { get; set; } = string.Empty;

    public string? DeadLetterQueueUrl { get; set; }

    public string? Region { get; set; }

    public string? ServiceUrl { get; set; }

    public int VisibilityTimeoutSeconds { get; set; } = 60;

    public AwsJobMessageFormat MessageFormat { get; set; } = AwsJobMessageFormat.Auto;

    public string? DefaultStoreName { get; set; }

    public Dictionary<string, string> BucketStoreMappings { get; } = [with(StringComparer.OrdinalIgnoreCase)];

    public string? DefaultReplySinkName { get; set; }
}
