using System;
using System.Globalization;
using System.Threading;
using System.Threading.Tasks;
using AdaskoTheBeAsT.YaraX.Contracts;
using AdaskoTheBeAsT.YaraX.Storage.Abstractions;
using Amazon.EventBridge;
using Amazon.EventBridge.Model;

namespace AdaskoTheBeAsT.YaraX.Storage.Aws;

public sealed class AwsEventBridgeVerdictSink
    : IYaraXVerdictSink,
        IDisposable
{
    private readonly AmazonEventBridgeClient? _ownedClient;
    private readonly IAmazonEventBridge _eventBridgeClient;
    private readonly string _eventBusName;
    private readonly string _source;
    private readonly string _detailType;
    private int _disposed;

    public AwsEventBridgeVerdictSink(AwsEventBridgeVerdictSinkOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        if (string.IsNullOrWhiteSpace(options.SinkName))
        {
            throw new ArgumentException("AwsEventBridgeVerdictSinkOptions.SinkName is required.", nameof(options));
        }

        SinkName = options.SinkName.Trim();
        _eventBusName = string.IsNullOrWhiteSpace(options.EventBusName) ? "default" : options.EventBusName.Trim();
        _source = string.IsNullOrWhiteSpace(options.Source) ? "adaskothebeast.yarax" : options.Source.Trim();
        _detailType = string.IsNullOrWhiteSpace(options.DetailType) ? "YaraXScanJobResult" : options.DetailType.Trim();
        _ownedClient = CreateEventBridgeClient(options);
        _eventBridgeClient = _ownedClient;
    }

    public AwsEventBridgeVerdictSink(
        string sinkName,
        string eventBusName,
        IAmazonEventBridge eventBridgeClient,
        string source = "adaskothebeast.yarax",
        string detailType = "YaraXScanJobResult")
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(sinkName);
        ArgumentException.ThrowIfNullOrWhiteSpace(eventBusName);
        ArgumentNullException.ThrowIfNull(eventBridgeClient);

        SinkName = sinkName.Trim();
        _eventBusName = eventBusName.Trim();
        _eventBridgeClient = eventBridgeClient;
        _source = string.IsNullOrWhiteSpace(source) ? "adaskothebeast.yarax" : source.Trim();
        _detailType = string.IsNullOrWhiteSpace(detailType) ? "YaraXScanJobResult" : detailType.Trim();
    }

    public string SinkName { get; }

    public async Task PublishAsync(
        YaraXScanJobResult result,
        YaraXVerdictPublishContext? context = null,
        CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        ArgumentNullException.ThrowIfNull(result);

        var detail = YaraXScanJobSerializer.SerializeResult(result);
        var entry = new PutEventsRequestEntry
        {
            EventBusName = _eventBusName,
            Source = _source,
            DetailType = _detailType,
            Detail = detail,
            Time = result.CompletedAtUtc.UtcDateTime,
        };

        if (!string.IsNullOrWhiteSpace(context?.TraceParent))
        {
            entry.TraceHeader = context.TraceParent;
        }

        try
        {
            var response = await _eventBridgeClient
                .PutEventsAsync(
                    new PutEventsRequest
                    {
                        Entries = [entry],
                    },
                    cancellationToken)
                .ConfigureAwait(false);

            if (response.FailedEntryCount > 0)
            {
                var firstError = response.Entries is { Count: > 0 }
                    ? $"{response.Entries[0].ErrorCode}: {response.Entries[0].ErrorMessage}"
                    : "unknown error";
                throw new YaraXTransientBrokerException(
                    SinkName,
                    string.Create(
                        CultureInfo.InvariantCulture,
                        $"Amazon EventBridge rejected verdict for job '{result.JobId}' ({firstError})."));
            }
        }
        catch (AmazonEventBridgeException ex) when (AwsClientHelper.IsTransientError(ex))
        {
            throw new YaraXTransientBrokerException(
                SinkName,
                $"Amazon EventBridge transient error while publishing verdict for job '{result.JobId}': {ex.Message}",
                ex);
        }
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) == 0)
        {
            _ownedClient?.Dispose();
        }
    }

    private static AmazonEventBridgeClient CreateEventBridgeClient(AwsEventBridgeVerdictSinkOptions options)
    {
        var config = new AmazonEventBridgeConfig();
        AwsClientHelper.ApplyEndpointSettings(config, options.Region, options.ServiceUrl);
        return new AmazonEventBridgeClient(config);
    }
}
