namespace AdaskoTheBeAsT.YaraX.Storage.Abstractions;

public sealed record YaraXPayloadMetadata(
    long Length,
    string? Version = null,
    string? ContentSha256 = null);
