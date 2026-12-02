using System;

namespace AdaskoTheBeAsT.YaraX.Storage.Abstractions;

public sealed class YaraXPayloadVersionMismatchException : Exception
{
    public YaraXPayloadVersionMismatchException()
        : base("The YARA-X payload object version did not match the expected version.")
    {
    }

    public YaraXPayloadVersionMismatchException(string message)
        : base(message)
    {
    }

    public YaraXPayloadVersionMismatchException(
        string message,
        Exception innerException)
        : base(message, innerException)
    {
    }

    public YaraXPayloadVersionMismatchException(
        string storeName,
        string objectKey,
        string? expectedVersion,
        string? actualVersion)
        : base(
            $"Payload object '{objectKey}' in store '{storeName}' version mismatch: expected '{expectedVersion}', actual '{actualVersion}'.")
    {
        StoreName = storeName;
        ObjectKey = objectKey;
        ExpectedVersion = expectedVersion;
        ActualVersion = actualVersion;
    }

    public string? StoreName { get; }

    public string? ObjectKey { get; }

    public string? ExpectedVersion { get; }

    public string? ActualVersion { get; }
}
