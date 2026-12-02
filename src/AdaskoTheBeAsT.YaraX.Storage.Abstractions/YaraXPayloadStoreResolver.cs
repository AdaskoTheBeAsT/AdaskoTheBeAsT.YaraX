using System;
using System.Collections.Generic;
using System.Diagnostics.CodeAnalysis;

namespace AdaskoTheBeAsT.YaraX.Storage.Abstractions;

public sealed class YaraXPayloadStoreResolver : IYaraXPayloadStoreResolver
{
    private readonly Dictionary<string, IYaraXPayloadStore> _stores;

    public YaraXPayloadStoreResolver(IEnumerable<IYaraXPayloadStore> stores)
    {
        ArgumentNullException.ThrowIfNull(stores);

        _stores = [with(StringComparer.OrdinalIgnoreCase)];
        foreach (var store in stores)
        {
            ArgumentNullException.ThrowIfNull(store);
            if (string.IsNullOrWhiteSpace(store.StoreName))
            {
                throw new ArgumentException("Payload store StoreName cannot be null or whitespace.", nameof(stores));
            }

            var normalizedName = store.StoreName.Trim();
            if (!_stores.TryAdd(normalizedName, store))
            {
                throw new InvalidOperationException(
                    $"Duplicate YARA-X payload store registration for StoreName '{normalizedName}'.");
            }
        }
    }

    public IReadOnlyCollection<string> StoreNames => _stores.Keys;

    public bool TryGetStore(
        string storeName,
        [NotNullWhen(true)] out IYaraXPayloadStore? store)
    {
        if (string.IsNullOrWhiteSpace(storeName))
        {
            store = null;
            return false;
        }

        return _stores.TryGetValue(storeName.Trim(), out store);
    }

    public IYaraXPayloadStore GetRequiredStore(string storeName)
    {
        if (!TryGetStore(storeName, out var store))
        {
            throw new YaraXStoreNotFoundException(storeName ?? string.Empty);
        }

        return store;
    }
}
