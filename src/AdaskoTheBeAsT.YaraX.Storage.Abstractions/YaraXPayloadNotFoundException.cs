using System;

namespace AdaskoTheBeAsT.YaraX.Storage.Abstractions;

public sealed class YaraXPayloadNotFoundException : Exception
{
    public YaraXPayloadNotFoundException()
        : base("The requested YARA-X payload object was not found.")
    {
    }

    public YaraXPayloadNotFoundException(string message)
        : base(message)
    {
    }

    public YaraXPayloadNotFoundException(
        string message,
        Exception innerException)
        : base(message, innerException)
    {
    }

    public YaraXPayloadNotFoundException(
        string storeName,
        string objectKey)
        : base($"Payload object '{objectKey}' was not found in store '{storeName}'.")
    {
        StoreName = storeName;
        ObjectKey = objectKey;
    }

    public string? StoreName { get; }

    public string? ObjectKey { get; }
}
