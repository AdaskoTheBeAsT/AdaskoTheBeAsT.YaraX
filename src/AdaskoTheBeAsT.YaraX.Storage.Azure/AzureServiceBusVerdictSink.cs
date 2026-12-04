using System;
using System.Threading;
using System.Threading.Tasks;
using AdaskoTheBeAsT.YaraX.Contracts;
using AdaskoTheBeAsT.YaraX.Storage.Abstractions;
using Azure.Messaging.ServiceBus;

namespace AdaskoTheBeAsT.YaraX.Storage.Azure;

public sealed class AzureServiceBusVerdictSink
    : IYaraXVerdictSink,
        IAsyncDisposable
{
    private readonly ServiceBusClient? _ownedClient;
    private readonly ServiceBusSender? _ownedSender;
    private readonly ServiceBusSender _sender;
    private int _disposed;

    public AzureServiceBusVerdictSink(AzureServiceBusVerdictSinkOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        if (string.IsNullOrWhiteSpace(options.SinkName))
        {
            throw new ArgumentException("AzureServiceBusVerdictSinkOptions.SinkName is required.", nameof(options));
        }

        if (string.IsNullOrWhiteSpace(options.TopicOrQueueName))
        {
            throw new ArgumentException(
                "AzureServiceBusVerdictSinkOptions.TopicOrQueueName is required.",
                nameof(options));
        }

        SinkName = options.SinkName.Trim();
        _ownedClient = CreateServiceBusClient(options);
        _ownedSender = _ownedClient.CreateSender(options.TopicOrQueueName.Trim());
        _sender = _ownedSender;
    }

    public AzureServiceBusVerdictSink(
        string sinkName,
        ServiceBusSender sender)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(sinkName);
        ArgumentNullException.ThrowIfNull(sender);

        SinkName = sinkName.Trim();
        _sender = sender;
    }

    public string SinkName { get; }

    public async Task PublishAsync(
        YaraXScanJobResult result,
        YaraXVerdictPublishContext? context = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(result);
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

        var body = YaraXScanJobSerializer.SerializeResultToUtf8Bytes(result);
        var message = new ServiceBusMessage(body)
        {
            MessageId = result.JobId,
            CorrelationId = result.CorrelationId,
            ContentType = "application/json",
            Subject = result.Verdict.ToString(),
        };

        message.ApplicationProperties[YaraXBrokerHeaderNames.Verdict] = result.Verdict.ToString();
        message.ApplicationProperties[YaraXBrokerHeaderNames.StoreName] = result.StoreName;
        message.ApplicationProperties[YaraXBrokerHeaderNames.JobId] = result.JobId;

        if (!string.IsNullOrWhiteSpace(context?.TraceParent))
        {
            message.ApplicationProperties[YaraXBrokerHeaderNames.TraceParent] = context.TraceParent;
        }

        if (!string.IsNullOrWhiteSpace(context?.TraceState))
        {
            message.ApplicationProperties[YaraXBrokerHeaderNames.TraceState] = context.TraceState;
        }

        try
        {
            await _sender.SendMessageAsync(message, cancellationToken).ConfigureAwait(false);
        }
        catch (ServiceBusException ex) when (ex.IsTransient)
        {
            throw new YaraXTransientBrokerException(
                SinkName,
                $"Azure Service Bus verdict publish failed transiently: {ex.Reason}.",
                ex);
        }
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        if (_ownedSender is not null)
        {
            await _ownedSender.DisposeAsync().ConfigureAwait(false);
        }

        if (_ownedClient is not null)
        {
            await _ownedClient.DisposeAsync().ConfigureAwait(false);
        }
    }

    private static ServiceBusClient CreateServiceBusClient(AzureServiceBusVerdictSinkOptions options)
    {
        if (!string.IsNullOrWhiteSpace(options.ConnectionString))
        {
            return new ServiceBusClient(options.ConnectionString.Trim());
        }

        if (string.IsNullOrWhiteSpace(options.FullyQualifiedNamespace))
        {
            throw new ArgumentException(
                "AzureServiceBusVerdictSinkOptions requires either FullyQualifiedNamespace or ConnectionString.",
                nameof(options));
        }

        var credential = AzureCredentialFactory.Create(options.Credential, options.ManagedIdentityClientId);
        return new ServiceBusClient(options.FullyQualifiedNamespace.Trim(), credential);
    }
}
