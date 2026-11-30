using System;
using System.Globalization;

namespace AdaskoTheBeAsT.YaraX.Interop;

public sealed class YaraXStagingBusyException : Exception
{
    public YaraXStagingBusyException()
        : base("YARA-X scan staging capacity is temporarily exhausted.")
    {
    }

    public YaraXStagingBusyException(string message)
        : base(message)
    {
    }

    public YaraXStagingBusyException(
        string message,
        Exception innerException)
        : base(message, innerException)
    {
    }

    public YaraXStagingBusyException(
        long requestedBytes,
        long availableBytes,
        int activeSpools,
        int maxConcurrentSpools)
        : base(
            string.Create(
                CultureInfo.InvariantCulture,
                $"YARA-X scan staging capacity is full (requested {requestedBytes} bytes, available {availableBytes} bytes, active spools {activeSpools}/{maxConcurrentSpools})."))
    {
        RequestedBytes = requestedBytes;
        AvailableBytes = availableBytes;
        ActiveSpools = activeSpools;
        MaxConcurrentSpools = maxConcurrentSpools;
    }

    public long RequestedBytes { get; }

    public long AvailableBytes { get; }

    public int ActiveSpools { get; }

    public int MaxConcurrentSpools { get; }
}
