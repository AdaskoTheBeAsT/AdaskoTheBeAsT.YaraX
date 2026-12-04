using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using AdaskoTheBeAsT.YaraX.Contracts;
using AdaskoTheBeAsT.YaraX.Storage.Abstractions;
using Amazon.SQS;
using Amazon.SQS.Model;

namespace AdaskoTheBeAsT.YaraX.Storage.Aws;

public sealed class AwsSqsVerdictSink
    : IYaraXVerdictSink,
        IDisposable
{
    private readonly AmazonSQSClient? _ownedClient;
    private readonly IAmazonSQS _sqsClient;
    private readonly string _queueUrl;
    private readonly string? _messageGroupId;
    private int _disposed;

    public AwsSqsVerdictSink(AwsSqsVerdictSinkOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        if (string.IsNullOrWhiteSpace(options.SinkName))
        {
            throw new ArgumentException("AwsSqsVerdictSinkOptions.SinkName is required.", nameof(options));
        }

        if (string.IsNullOrWhiteSpace(options.QueueUrl))
        {
            throw new ArgumentException("AwsSqsVerdictSinkOptions.QueueUrl is required.", nameof(options));
        }

        SinkName = options.SinkName.Trim();
        _queueUrl = options.QueueUrl.Trim();
        _messageGroupId = string.IsNullOrWhiteSpace(options.MessageGroupId) ? null : options.MessageGroupId.Trim();
        _ownedClient = CreateSqsClient(options);
        _sqsClient = _ownedClient;
    }

    public AwsSqsVerdictSink(
        string sinkName,
        string queueUrl,
        IAmazonSQS sqsClient,
        string? messageGroupId = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(sinkName);
        ArgumentException.ThrowIfNullOrWhiteSpace(queueUrl);
        ArgumentNullException.ThrowIfNull(sqsClient);

        SinkName = sinkName.Trim();
        _queueUrl = queueUrl.Trim();
        _sqsClient = sqsClient;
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

        var request = new SendMessageRequest
        {
            QueueUrl = _queueUrl,
            MessageBody = body,
            MessageAttributes = attributes,
        };

        if (!string.IsNullOrWhiteSpace(_messageGroupId))
        {
            request.MessageGroupId = _messageGroupId;
            request.MessageDeduplicationId = result.JobId;
        }

        try
        {
            await _sqsClient.SendMessageAsync(request, cancellationToken).ConfigureAwait(false);
        }
        catch (AmazonSQSException ex) when (AwsClientHelper.IsTransientError(ex))
        {
            throw new YaraXTransientBrokerException(
                SinkName,
                $"Amazon SQS transient error while publishing verdict for job '{result.JobId}': {ex.Message}",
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

    private static AmazonSQSClient CreateSqsClient(AwsSqsVerdictSinkOptions options)
    {
        var config = new AmazonSQSConfig();
        AwsClientHelper.ApplyEndpointSettings(config, options.Region, options.ServiceUrl);
        return new AmazonSQSClient(config);
    }

    private static MessageAttributeValue CreateStringAttribute(string value) =>
        new()
        {
            DataType = "String",
            StringValue = value,
        };
}
