using System;
using System.Collections.Generic;
using System.Diagnostics.CodeAnalysis;
using System.Linq;
using Microsoft.Extensions.Options;

namespace AdaskoTheBeAsT.YaraX.Storage.Abstractions;

public sealed class YaraXVerdictSinkResolver : IYaraXVerdictSinkResolver
{
    private readonly Dictionary<string, IYaraXVerdictSink> _sinks;
    private readonly string? _defaultSinkName;

    public YaraXVerdictSinkResolver(
        IEnumerable<IYaraXVerdictSink> sinks,
        IOptions<YaraXWorkerPipelineOptions>? options = null)
    {
        ArgumentNullException.ThrowIfNull(sinks);

        _sinks = [with(StringComparer.OrdinalIgnoreCase)];
        foreach (var sink in sinks)
        {
            ArgumentNullException.ThrowIfNull(sink);
            if (string.IsNullOrWhiteSpace(sink.SinkName))
            {
                throw new ArgumentException("Verdict sink SinkName cannot be null or whitespace.", nameof(sinks));
            }

            var normalizedName = sink.SinkName.Trim();
            if (!_sinks.TryAdd(normalizedName, sink))
            {
                throw new InvalidOperationException(
                    $"Duplicate YARA-X verdict sink registration for SinkName '{normalizedName}'.");
            }
        }

        var configuredDefault = options?.Value.DefaultVerdictSinkName;
        _defaultSinkName = string.IsNullOrWhiteSpace(configuredDefault)
            ? null
            : configuredDefault.Trim();
    }

    public IReadOnlyCollection<string> SinkNames => _sinks.Keys;

    public bool TryGetSink(
        string? sinkName,
        [NotNullWhen(true)] out IYaraXVerdictSink? sink)
    {
        if (!string.IsNullOrWhiteSpace(sinkName))
        {
            return _sinks.TryGetValue(sinkName.Trim(), out sink);
        }

        if (_defaultSinkName is not null)
        {
            return _sinks.TryGetValue(_defaultSinkName, out sink);
        }

        if (_sinks.Count == 1)
        {
            sink = _sinks.Values.First();
            return true;
        }

        sink = null;
        return false;
    }

    public IYaraXVerdictSink GetRequiredSink(string? sinkName = null)
    {
        if (TryGetSink(sinkName, out var sink))
        {
            return sink;
        }

        var missingName = !string.IsNullOrWhiteSpace(sinkName)
            ? sinkName.Trim()
            : _defaultSinkName ?? "(default)";
        throw new YaraXVerdictSinkNotFoundException(missingName);
    }
}
