using System;
using System.Collections.Generic;
using System.Globalization;
using System.Threading;
using System.Threading.Tasks;
using AdaskoTheBeAsT.YaraX.Contracts;
using AdaskoTheBeAsT.YaraX.Storage.Abstractions;
using Amazon.SQS;
using Amazon.SQS.Model;

namespace AdaskoTheBeAsT.YaraX.Storage.Aws;

public sealed class AwsSqsScanJobSource
    : IYaraXScanJobSource,
        IDisposable
{
    private static readonly List<string> SystemAttributeNames = ["ApproximateReceiveCount"];
    private static readonly List<string> AllMessageAttributeNames = ["All"];

    private readonly AmazonSQSClient? _ownedClient;
    private readonly IAmazonSQS _sqsClient;
    private readonly string _queueUrl;
    private readonly string? _deadLetterQueueUrl;
    private readonly int _visibilityTimeoutSeconds;
    private readonly AwsJobMessageFormat _messageFormat;
    private readonly string? _defaultStoreName;
    private readonly IReadOnlyDictionary<string, string> _bucketStoreMappings;
    private readonly string? _defaultReplySinkName;
    private int _disposed;

    public AwsSqsScanJobSource(AwsSqsJobSourceOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        if (string.IsNullOrWhiteSpace(options.SourceName))
        {
            throw new ArgumentException("AwsSqsJobSourceOptions.SourceName is required.", nameof(options));
        }

        if (string.IsNullOrWhiteSpace(options.QueueUrl))
        {
            throw new ArgumentException("AwsSqsJobSourceOptions.QueueUrl is required.", nameof(options));
        }

        SourceName = options.SourceName.Trim();
        _queueUrl = options.QueueUrl.Trim();
        _deadLetterQueueUrl = string.IsNullOrWhiteSpace(options.DeadLetterQueueUrl)
            ? null
            : options.DeadLetterQueueUrl.Trim();
        _visibilityTimeoutSeconds = Math.Clamp(options.VisibilityTimeoutSeconds, 10, 43200);
        _messageFormat = options.MessageFormat;
        _defaultStoreName = options.DefaultStoreName;
        _bucketStoreMappings = new Dictionary<string, string>(
            options.BucketStoreMappings,
            StringComparer.OrdinalIgnoreCase);
        _defaultReplySinkName = options.DefaultReplySinkName;
        _ownedClient = CreateSqsClient(options);
        _sqsClient = _ownedClient;
    }

    public AwsSqsScanJobSource(
        string sourceName,
        string queueUrl,
        IAmazonSQS sqsClient,
        int visibilityTimeoutSeconds = 60,
        AwsJobMessageFormat messageFormat = AwsJobMessageFormat.Auto,
        string? defaultStoreName = null,
        IReadOnlyDictionary<string, string>? bucketStoreMappings = null,
        string? defaultReplySinkName = null,
        string? deadLetterQueueUrl = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(sourceName);
        ArgumentException.ThrowIfNullOrWhiteSpace(queueUrl);
        ArgumentNullException.ThrowIfNull(sqsClient);

        SourceName = sourceName.Trim();
        _queueUrl = queueUrl.Trim();
        _sqsClient = sqsClient;
        _visibilityTimeoutSeconds = Math.Clamp(visibilityTimeoutSeconds, 10, 43200);
        _messageFormat = messageFormat;
        _defaultStoreName = defaultStoreName;
        _bucketStoreMappings = bucketStoreMappings ?? new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        _defaultReplySinkName = defaultReplySinkName;
        _deadLetterQueueUrl = string.IsNullOrWhiteSpace(deadLetterQueueUrl)
            ? null
            : deadLetterQueueUrl.Trim();
    }

    public string SourceName { get; }

    public async Task<IReadOnlyList<IYaraXScanJobLease>> ReceiveAsync(
        int maxMessages,
        TimeSpan maxWaitTime,
        CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        if (maxMessages <= 0)
        {
            return [];
        }

        var waitSeconds = maxWaitTime <= TimeSpan.Zero
            ? 0
            : Math.Clamp((int)Math.Ceiling(maxWaitTime.TotalSeconds), 0, 20);

        try
        {
            var response = await _sqsClient
                .ReceiveMessageAsync(
                    new ReceiveMessageRequest
                    {
                        QueueUrl = _queueUrl,
                        MaxNumberOfMessages = Math.Clamp(maxMessages, 1, 10),
                        WaitTimeSeconds = waitSeconds,
                        VisibilityTimeout = _visibilityTimeoutSeconds,
                        MessageSystemAttributeNames = SystemAttributeNames,
                        MessageAttributeNames = AllMessageAttributeNames,
                    },
                    cancellationToken)
                .ConfigureAwait(false);

            if (response.Messages is null
                || response.Messages.Count == 0)
            {
                return [];
            }

            var leases = new List<IYaraXScanJobLease>(response.Messages.Count);
            foreach (var message in response.Messages)
            {
                leases.Add(CreateLease(message));
            }

            return leases;
        }
        catch (AmazonSQSException ex) when (AwsClientHelper.IsTransientError(ex))
        {
            throw new YaraXTransientBrokerException(
                SourceName,
                $"Amazon SQS transient error while receiving from '{_queueUrl}': {ex.Message}",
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

    private static AmazonSQSClient CreateSqsClient(AwsSqsJobSourceOptions options)
    {
        var config = new AmazonSQSConfig();
        AwsClientHelper.ApplyEndpointSettings(config, options.Region, options.ServiceUrl);
        return new AmazonSQSClient(config);
    }

    private static int ParseDeliveryCount(Message message)
    {
        if (message.Attributes is not null
            && message.Attributes.TryGetValue("ApproximateReceiveCount", out var raw)
            && int.TryParse(raw, NumberStyles.Integer, CultureInfo.InvariantCulture, out var parsed)
            && parsed > 0)
        {
            return parsed;
        }

        return 1;
    }

    private static string? GetMessageAttribute(
        Message message,
        string name)
    {
        if (message.MessageAttributes is not null
            && message.MessageAttributes.TryGetValue(name, out var attr)
            && !string.IsNullOrWhiteSpace(attr.StringValue))
        {
            return attr.StringValue.Trim();
        }

        return null;
    }

    private AwsSqsJobLease CreateLease(Message message)
    {
        var body = message.Body ?? string.Empty;
        var parsed = AwsScanJobPayloadParser.TryParse(
            body,
            _messageFormat,
            _defaultStoreName,
            _bucketStoreMappings,
            _defaultReplySinkName,
            out var job,
            out var errorReason);

        var traceParent = GetMessageAttribute(message, YaraXBrokerHeaderNames.TraceParent);
        var traceState = GetMessageAttribute(message, YaraXBrokerHeaderNames.TraceState);
        var deliveryCount = ParseDeliveryCount(message);

        return new AwsSqsJobLease(
            _sqsClient,
            _queueUrl,
            _deadLetterQueueUrl,
            _visibilityTimeoutSeconds,
            SourceName,
            message,
            parsed ? job : null,
            parsed ? null : errorReason,
            deliveryCount,
            traceParent,
            traceState);
    }

    private sealed class AwsSqsJobLease(
        IAmazonSQS sqsClient,
        string queueUrl,
        string? deadLetterQueueUrl,
        int visibilityTimeoutSeconds,
        string sourceName,
        Message message,
        YaraXScanJob? job,
        string? parseError,
        int deliveryCount,
        string? traceParent,
        string? traceState)
        : IYaraXScanJobLease
    {
        [System.Diagnostics.CodeAnalysis.SuppressMessage(
            "Usage",
            "CA2213:Disposable fields should be disposed",
            Justification = "IAmazonSQS lifetime is managed by the parent AwsSqsScanJobSource.")]
        private readonly IAmazonSQS _sqsClient = sqsClient;

        private readonly string _queueUrl = queueUrl;
        private readonly string? _deadLetterQueueUrl = deadLetterQueueUrl;
        private readonly int _visibilityTimeoutSeconds = visibilityTimeoutSeconds;
        private readonly string _sourceName = sourceName;
        private readonly Message _message = message;

        public string DeliveryId => _message.MessageId ?? string.Empty;

        public YaraXScanJob? Job { get; } = job;

        public string? ParseFailureReason { get; } = parseError;

        public int DeliveryCount { get; } = deliveryCount;

        public string? TraceParent { get; } = traceParent;

        public string? TraceState { get; } = traceState;

        public TimeSpan? RecommendedRenewInterval => TimeSpan.FromSeconds(Math.Max(5, _visibilityTimeoutSeconds / 2));

        public async Task RenewLockAsync(CancellationToken cancellationToken = default)
        {
            try
            {
                await _sqsClient
                    .ChangeMessageVisibilityAsync(
                        new ChangeMessageVisibilityRequest
                        {
                            QueueUrl = _queueUrl,
                            ReceiptHandle = _message.ReceiptHandle,
                            VisibilityTimeout = _visibilityTimeoutSeconds,
                        },
                        cancellationToken)
                    .ConfigureAwait(false);
            }
            catch (AmazonSQSException ex) when (AwsClientHelper.IsTransientError(ex))
            {
                throw new YaraXTransientBrokerException(
                    _sourceName,
                    $"Amazon SQS transient error while renewing visibility for '{DeliveryId}': {ex.Message}",
                    ex);
            }
        }

        public async Task CompleteAsync(CancellationToken cancellationToken = default)
        {
            try
            {
                await _sqsClient
                    .DeleteMessageAsync(
                        new DeleteMessageRequest
                        {
                            QueueUrl = _queueUrl,
                            ReceiptHandle = _message.ReceiptHandle,
                        },
                        cancellationToken)
                    .ConfigureAwait(false);
            }
            catch (AmazonSQSException ex) when (AwsClientHelper.IsTransientError(ex))
            {
                throw new YaraXTransientBrokerException(
                    _sourceName,
                    $"Amazon SQS transient error while deleting message '{DeliveryId}': {ex.Message}",
                    ex);
            }
        }

        public async Task AbandonAsync(
            TimeSpan? visibilityDelay = null,
            string? reason = null,
            CancellationToken cancellationToken = default)
        {
            var delaySeconds = visibilityDelay is { } delay && delay > TimeSpan.Zero
                ? Math.Clamp((int)Math.Ceiling(delay.TotalSeconds), 0, 43200)
                : 0;

            try
            {
                await _sqsClient
                    .ChangeMessageVisibilityAsync(
                        new ChangeMessageVisibilityRequest
                        {
                            QueueUrl = _queueUrl,
                            ReceiptHandle = _message.ReceiptHandle,
                            VisibilityTimeout = delaySeconds,
                        },
                        cancellationToken)
                    .ConfigureAwait(false);
            }
            catch (AmazonSQSException ex) when (AwsClientHelper.IsTransientError(ex))
            {
                throw new YaraXTransientBrokerException(
                    _sourceName,
                    $"Amazon SQS transient error while abandoning message '{DeliveryId}': {ex.Message}",
                    ex);
            }
        }

        public async Task DeadLetterAsync(
            string reason,
            string? description = null,
            CancellationToken cancellationToken = default)
        {
            try
            {
                if (!string.IsNullOrWhiteSpace(_deadLetterQueueUrl))
                {
                    var sendRequest = new SendMessageRequest
                    {
                        QueueUrl = _deadLetterQueueUrl,
                        MessageBody = _message.Body ?? string.Empty,
                        MessageAttributes = new Dictionary<string, MessageAttributeValue>(StringComparer.Ordinal)
                        {
                            ["yarax-deadletter-reason"] = new()
                            {
                                DataType = "String",
                                StringValue = reason,
                            },
                        },
                    };
                    if (!string.IsNullOrWhiteSpace(description))
                    {
                        sendRequest.MessageAttributes["yarax-deadletter-description"] = new MessageAttributeValue
                        {
                            DataType = "String",
                            StringValue = description,
                        };
                    }

                    await _sqsClient.SendMessageAsync(sendRequest, cancellationToken).ConfigureAwait(false);
                    await _sqsClient
                        .DeleteMessageAsync(
                            new DeleteMessageRequest
                            {
                                QueueUrl = _queueUrl,
                                ReceiptHandle = _message.ReceiptHandle,
                            },
                            cancellationToken)
                        .ConfigureAwait(false);
                    return;
                }

                await _sqsClient
                    .ChangeMessageVisibilityAsync(
                        new ChangeMessageVisibilityRequest
                        {
                            QueueUrl = _queueUrl,
                            ReceiptHandle = _message.ReceiptHandle,
                            VisibilityTimeout = 0,
                        },
                        cancellationToken)
                    .ConfigureAwait(false);
            }
            catch (AmazonSQSException ex) when (AwsClientHelper.IsTransientError(ex))
            {
                throw new YaraXTransientBrokerException(
                    _sourceName,
                    $"Amazon SQS transient error while dead-lettering message '{DeliveryId}': {ex.Message}",
                    ex);
            }
        }

        public ValueTask DisposeAsync() => ValueTask.CompletedTask;
    }
}
