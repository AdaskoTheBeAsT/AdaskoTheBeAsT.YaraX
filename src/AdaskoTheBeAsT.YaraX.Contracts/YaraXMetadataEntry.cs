using System.Diagnostics.CodeAnalysis;

namespace AdaskoTheBeAsT.YaraX.Contracts;

public sealed record YaraXMetadataEntry
{
    public string Identifier { get; init; } = string.Empty;

    public YaraXMetadataType ValueType { get; init; }

    public long? IntegerValue { get; init; }

    public double? FloatValue { get; init; }

    public bool? BooleanValue { get; init; }

    public string? StringValue { get; init; }

    [SuppressMessage(
        "Performance",
        "CA1819:Properties should not return arrays",
        Justification = "JSON serialization contract for raw metadata bytes.")]
    public byte[]? BytesValue { get; init; }
}
