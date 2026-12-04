using System.Collections.Generic;

namespace AdaskoTheBeAsT.YaraX.Storage.GoogleCloud;

public sealed class GoogleCloudProvidersOptions
{
    public const string SectionName = "YaraX:GoogleCloud";

    public List<GoogleCloudStoragePayloadStoreOptions> GcsStores { get; } = [];

    public List<GoogleCloudPubSubJobSourceOptions> PubSubSources { get; } = [];

    public List<GoogleCloudPubSubVerdictSinkOptions> PubSubVerdictSinks { get; } = [];

    public List<GoogleCloudStorageMetadataPostScanActionOptions> GcsMetadataPostScanActions { get; } = [];
}
