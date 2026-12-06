using System;
using System.Globalization;

namespace AdaskoTheBeAsT.YaraX.Interop;

public sealed class YaraXPayloadTooLargeException : InvalidOperationException
{
    public YaraXPayloadTooLargeException()
    {
    }

    public YaraXPayloadTooLargeException(string message)
        : base(message)
    {
    }

    public YaraXPayloadTooLargeException(
        string message,
        Exception innerException)
        : base(message, innerException)
    {
    }

    public YaraXPayloadTooLargeException(
        long maximumBytes,
        long? actualBytes = null)
        : base(
            actualBytes.HasValue
                ? string.Create(
                    CultureInfo.InvariantCulture,
                    $"Payload size {actualBytes.Value} bytes exceeds the configured maximum of {maximumBytes} bytes.")
                : string.Create(
                    CultureInfo.InvariantCulture,
                    $"Payload size exceeds the configured maximum of {maximumBytes} bytes."))
    {
        MaximumBytes = maximumBytes;
        ActualBytes = actualBytes;
    }

    public long MaximumBytes { get; }

    public long? ActualBytes { get; }
}
