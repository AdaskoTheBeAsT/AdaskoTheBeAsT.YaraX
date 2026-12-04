using System;

namespace AdaskoTheBeAsT.YaraX.Storage.Abstractions;

/// <summary>
/// Signals a transient messaging broker or verdict callback failure (such as HTTP 429, 5xx, or network outage)
/// that the async worker should retry by abandoning the job lease so verdicts are never silently dropped.
/// </summary>
public sealed class YaraXTransientBrokerException : Exception
{
    public YaraXTransientBrokerException()
        : base("The YARA-X messaging broker or verdict sink encountered a transient failure.")
    {
    }

    public YaraXTransientBrokerException(string message)
        : base(message)
    {
    }

    public YaraXTransientBrokerException(
        string message,
        Exception innerException)
        : base(message, innerException)
    {
    }

    public YaraXTransientBrokerException(
        string componentName,
        string message,
        Exception? innerException = null)
        : base(message, innerException)
    {
        ComponentName = componentName;
    }

    public string? ComponentName { get; }
}
