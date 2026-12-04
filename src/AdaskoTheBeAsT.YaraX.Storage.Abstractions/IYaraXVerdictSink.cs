using System.Threading;
using System.Threading.Tasks;
using AdaskoTheBeAsT.YaraX.Contracts;

namespace AdaskoTheBeAsT.YaraX.Storage.Abstractions;

/// <summary>
/// Publishes <see cref="YaraXScanJobResult"/> verdicts to a server-configured broker topic/queue or webhook endpoint.
/// </summary>
public interface IYaraXVerdictSink
{
    string SinkName { get; }

    Task PublishAsync(
        YaraXScanJobResult result,
        YaraXVerdictPublishContext? context = null,
        CancellationToken cancellationToken = default);
}
