using System;
using System.Collections.Generic;
using Azure.Core;

namespace AdaskoTheBeAsT.YaraX.Storage.Azure;

public sealed class AzureServiceBusJobSourceOptions
{
    public string SourceName { get; set; } = "azure-servicebus";

    public string? FullyQualifiedNamespace { get; set; }

    public string QueueName { get; set; } = string.Empty;

    /// <summary>
    /// Optional connection string for local/dev testing. Prefer Managed Identity / Workload Identity via
    /// <see cref="FullyQualifiedNamespace"/> in production.
    /// </summary>
    public string? ConnectionString { get; set; }

    public string? ManagedIdentityClientId { get; set; }

    public TokenCredential? Credential { get; set; }

    public AzureJobMessageFormat MessageFormat { get; set; } = AzureJobMessageFormat.Auto;

    public string? DefaultStoreName { get; set; }

    public IDictionary<string, string> ContainerStoreMappings { get; } =
        new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

    public string? DefaultReplySinkName { get; set; }

    public TimeSpan FallbackRenewInterval { get; set; } = TimeSpan.FromSeconds(20);
}
