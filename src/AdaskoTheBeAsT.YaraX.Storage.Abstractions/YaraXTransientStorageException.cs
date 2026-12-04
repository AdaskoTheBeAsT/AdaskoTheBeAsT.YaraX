using System;

namespace AdaskoTheBeAsT.YaraX.Storage.Abstractions;

/// <summary>
/// Signals a transient payload store failure (such as cloud storage HTTP 429, 5xx, or network interruption)
/// that the async worker should retry via message abandon/backoff rather than emitting a terminal failure verdict.
/// </summary>
public sealed class YaraXTransientStorageException : Exception
{
    public YaraXTransientStorageException()
        : base("The YARA-X payload store encountered a transient failure.")
    {
    }

    public YaraXTransientStorageException(string message)
        : base(message)
    {
    }

    public YaraXTransientStorageException(
        string message,
        Exception innerException)
        : base(message, innerException)
    {
    }

    public YaraXTransientStorageException(
        string storeName,
        string objectKey,
        string message,
        Exception? innerException = null)
        : base(message, innerException)
    {
        StoreName = storeName;
        ObjectKey = objectKey;
    }

    public string? StoreName { get; }

    public string? ObjectKey { get; }
}
