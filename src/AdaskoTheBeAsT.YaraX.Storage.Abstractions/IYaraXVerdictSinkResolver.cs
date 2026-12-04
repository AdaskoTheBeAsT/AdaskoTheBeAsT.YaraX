using System.Collections.Generic;
using System.Diagnostics.CodeAnalysis;

namespace AdaskoTheBeAsT.YaraX.Storage.Abstractions;

public interface IYaraXVerdictSinkResolver
{
    IReadOnlyCollection<string> SinkNames { get; }

    bool TryGetSink(
        string? sinkName,
        [NotNullWhen(true)] out IYaraXVerdictSink? sink);

    IYaraXVerdictSink GetRequiredSink(string? sinkName = null);
}
