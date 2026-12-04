using System.Collections.Generic;

namespace AdaskoTheBeAsT.YaraX.Storage.Azure;

public sealed class AzureProvidersOptions
{
    public const string DefaultSectionName = "YaraXProviders:Azure";

    public IList<AzureBlobPayloadStoreOptions> BlobStores { get; } = [];

    public IList<AzureServiceBusJobSourceOptions> ServiceBusJobSources { get; } = [];

    public IList<AzureStorageQueueJobSourceOptions> StorageQueueJobSources { get; } = [];

    public IList<AzureServiceBusVerdictSinkOptions> ServiceBusVerdictSinks { get; } = [];

    public IList<AzureBlobTagPostScanActionOptions> BlobTagPostScanActions { get; } = [];
}
