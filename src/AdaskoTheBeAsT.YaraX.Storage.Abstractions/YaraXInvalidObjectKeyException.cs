using System;

namespace AdaskoTheBeAsT.YaraX.Storage.Abstractions;

public sealed class YaraXInvalidObjectKeyException : Exception
{
    public YaraXInvalidObjectKeyException()
        : base("The supplied YARA-X payload object key is invalid or outside the configured store boundary.")
    {
    }

    public YaraXInvalidObjectKeyException(string message)
        : base(message)
    {
    }

    public YaraXInvalidObjectKeyException(
        string message,
        Exception innerException)
        : base(message, innerException)
    {
    }

    public YaraXInvalidObjectKeyException(
        string storeName,
        string objectKey,
        string reason)
        : base($"Object key '{objectKey}' is invalid for store '{storeName}': {reason}")
    {
        StoreName = storeName;
        ObjectKey = objectKey;
    }

    public string? StoreName { get; }

    public string? ObjectKey { get; }
}
