using System.Diagnostics.CodeAnalysis;

namespace AdaskoTheBeAsT.YaraX.Contracts;

public sealed record YaraXScanBytesRequest
{
    [SuppressMessage(
        "Performance",
        "CA1819:Properties should not return arrays",
        Justification = "JSON serialization contract for Base64-encoded scan payload bytes.")]
    public byte[] Data { get; init; } = [];

    public YaraXScanOptions? Options { get; init; }
}
