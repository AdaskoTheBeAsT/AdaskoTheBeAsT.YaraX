using System.Collections.Generic;
using System.Diagnostics.CodeAnalysis;

namespace AdaskoTheBeAsT.YaraX.Storage.Abstractions;

public interface IYaraXPayloadStoreResolver
{
    IReadOnlyCollection<string> StoreNames { get; }

    bool TryGetStore(
        string storeName,
        [NotNullWhen(true)] out IYaraXPayloadStore? store);

    IYaraXPayloadStore GetRequiredStore(string storeName);
}
