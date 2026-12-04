using System;

namespace AdaskoTheBeAsT.YaraX.Storage.Abstractions;

public sealed class YaraXVerdictSinkNotFoundException : Exception
{
    public YaraXVerdictSinkNotFoundException()
        : base("The requested YARA-X verdict sink is not configured.")
    {
    }

    public YaraXVerdictSinkNotFoundException(string sinkName)
        : base($"The requested YARA-X verdict sink '{sinkName}' is not configured.")
    {
        SinkName = sinkName;
    }

    public YaraXVerdictSinkNotFoundException(
        string message,
        Exception innerException)
        : base(message, innerException)
    {
    }

    public string? SinkName { get; }
}
