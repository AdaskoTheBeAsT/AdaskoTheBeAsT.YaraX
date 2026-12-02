using System;

namespace AdaskoTheBeAsT.YaraX.Storage.Abstractions;

public sealed class YaraXStoreNotFoundException : Exception
{
    public YaraXStoreNotFoundException()
        : base("The requested YARA-X payload store is not configured.")
    {
    }

    public YaraXStoreNotFoundException(string storeName)
        : base($"The requested YARA-X payload store '{storeName}' is not configured.")
    {
        StoreName = storeName;
    }

    public YaraXStoreNotFoundException(
        string message,
        Exception innerException)
        : base(message, innerException)
    {
    }

    public string? StoreName { get; }
}
