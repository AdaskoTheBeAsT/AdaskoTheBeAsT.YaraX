namespace AdaskoTheBeAsT.YaraX.Contracts;

public sealed record YaraXPatternMatch
{
    public long Offset { get; init; }

    public long Length { get; init; }

    public short XorKey { get; init; } = -1;
}
