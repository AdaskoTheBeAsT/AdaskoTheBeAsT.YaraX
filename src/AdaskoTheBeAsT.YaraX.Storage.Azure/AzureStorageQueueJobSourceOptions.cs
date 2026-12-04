using System;
using System.Collections.Generic;
using Azure.Core;

namespace AdaskoTheBeAsT.YaraX.Storage.Azure;

public sealed class AzureStorageQueueJobSourceOptions
{
    public string SourceName { get; set; } = "azure-storage-queue";

    public string? QueueUri { get; set; }

    public string? DeadLetterQueueUri { get; set; }

    public string? ConnectionString { get; set; }

    public string? QueueName { get; set; }

    public string? DeadLetterQueueName { get; set; }

    public string? ManagedIdentityClientId { get; set; }

    public TokenCredential? Credential { get; set; }

    public TimeSpan VisibilityTimeout { get; set; } = TimeSpan.FromSeconds(60);

    public TimeSpan RenewInterval { get; set; } = TimeSpan.FromSeconds(20);

    public AzureJobMessageFormat MessageFormat { get; set; } = AzureJobMessageFormat.Auto;

    public string? DefaultStoreName { get; set; }

    public IDictionary<string, string> ContainerStoreMappings { get; } =
        new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

    public string? DefaultReplySinkName { get; set; }
}
