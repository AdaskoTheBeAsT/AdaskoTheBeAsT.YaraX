namespace AdaskoTheBeAsT.YaraX.Storage.Abstractions;

public sealed record YaraXVerdictPublishContext(
    string? TraceParent = null,
    string? TraceState = null);
