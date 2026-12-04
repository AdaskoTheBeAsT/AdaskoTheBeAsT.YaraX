using Azure.Core;

namespace AdaskoTheBeAsT.YaraX.Storage.Azure;

public sealed class AzureServiceBusVerdictSinkOptions
{
    public string SinkName { get; set; } = "azure-servicebus";

    public string? FullyQualifiedNamespace { get; set; }

    public string TopicOrQueueName { get; set; } = string.Empty;

    public string? ConnectionString { get; set; }

    public string? ManagedIdentityClientId { get; set; }

    public TokenCredential? Credential { get; set; }
}
