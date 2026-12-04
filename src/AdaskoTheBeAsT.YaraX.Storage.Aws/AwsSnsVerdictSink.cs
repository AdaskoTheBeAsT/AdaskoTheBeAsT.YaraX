using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using AdaskoTheBeAsT.YaraX.Contracts;
using AdaskoTheBeAsT.YaraX.Storage.Abstractions;
using Amazon.SimpleNotificationService;
using Amazon.SimpleNotificationService.Model;

namespace AdaskoTheBeAsT.YaraX.Storage.Aws;

public sealed class AwsSnsVerdictSink
    : IYaraXVerdictSink,
        IDisposable
{
    private readonly AmazonSimpleNotificationServiceClient? _ownedClient;
    private readonly IAmazonSimpleNotificationService _snsClient;
    private readonly string _topicArn;
    private readonly string? _messageGroupId;
    private int _disposed;

    public AwsSnsVerdictSink(AwsSnsVerdictSinkOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        if (string.IsNullOrWhiteSpace(options.SinkName))
        {
            throw new ArgumentException("AwsSnsVerdictSinkOptions.SinkName is required.", nameof(options));
        }

        if (string.IsNullOrWhiteSpace(options.TopicArn))
        {
            throw new ArgumentException("AwsSnsVerdictSinkOptions.TopicArn is required.", nameof(options));
        }

        SinkName = options.SinkName.Trim();
        _topicArn = options.TopicArn.Trim();
        _messageGroupId = string.IsNullOrWhiteSpace(options.MessageGroupId) ? null : options.MessageGroupId.Trim();
        _ownedClient = CreateSnsClient(options);
        _snsClient = _ownedClient;
    }

    public AwsSnsVerdictSink(
        string sinkName,
        string topicArn,
        IAmazonSimpleNotificationService snsClient,
        string? messageGroupId = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(sinkName);
        ArgumentException.ThrowIfNullOrWhiteSpace(topicArn);
        ArgumentNullException.ThrowIfNull(snsClient);

        SinkName = sinkName.Trim();
        _topicArn = topicArn.Trim();
        _snsClient = snsClient;
        _messageGroupId = string.IsNullOrWhiteSpace(messageGroupId) ? null : messageGroupId.Trim();
    }

    public string SinkName { get; }

    public async Task PublishAsync(
        YaraXScanJobResult result,
        YaraXVerdictPublishContext? context = null,
        CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        ArgumentNullException.ThrowIfNull(result);

        var body = YaraXScanJobSerializer.SerializeResult(result);
        var attributes = new Dictionary<string, MessageAttributeValue>(StringComparer.Ordinal)
        {
            [YaraXBrokerHeaderNames.Verdict] = CreateStringAttribute(result.Verdict.ToString()),
            [YaraXBrokerHeaderNames.StoreName] = CreateStringAttribute(result.StoreName),
            [YaraXBrokerHeaderNames.JobId] = CreateStringAttribute(result.JobId),
        };

        if (!string.IsNullOrWhiteSpace(result.CorrelationId))
        {
            attributes[YaraXBrokerHeaderNames.CorrelationId] = CreateStringAttribute(result.CorrelationId);
        }

        if (!string.IsNullOrWhiteSpace(context?.TraceParent))
        {
            attributes[YaraXBrokerHeaderNames.TraceParent] = CreateStringAttribute(context.TraceParent);
        }

        if (!string.IsNullOrWhiteSpace(context?.TraceState))
        {
            attributes[YaraXBrokerHeaderNames.TraceState] = CreateStringAttribute(context.TraceState);
        }

        var request = new PublishRequest
        {
            TopicArn = _topicArn,
            Message = body,
            MessageAttributes = attributes,
        };

        if (!string.IsNullOrWhiteSpace(_messageGroupId))
        {
            request.MessageGroupId = _messageGroupId;
            request.MessageDeduplicationId = result.JobId;
        }

        try
        {
            await _snsClient.PublishAsync(request, cancellationToken).ConfigureAwait(false);
        }
        catch (AmazonSimpleNotificationServiceException ex) when (AwsClientHelper.IsTransientError(ex))
        {
            throw new YaraXTransientBrokerException(
                SinkName,
                $"Amazon SNS transient error while publishing verdict for job '{result.JobId}': {ex.Message}",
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

    private static AmazonSimpleNotificationServiceClient CreateSnsClient(AwsSnsVerdictSinkOptions options)
    {
        var config = new AmazonSimpleNotificationServiceConfig();
        AwsClientHelper.ApplyEndpointSettings(config, options.Region, options.ServiceUrl);
        return new AmazonSimpleNotificationServiceClient(config);
    }

    private static MessageAttributeValue CreateStringAttribute(string value) =>
        new()
        {
            DataType = "String",
            StringValue = value,
        };
}
