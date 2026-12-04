using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using AdaskoTheBeAsT.YaraX.Contracts;
using AdaskoTheBeAsT.YaraX.Storage.Abstractions;
using Google.Api.Gax;
using Google.Api.Gax.Grpc;
using Google.Cloud.PubSub.V1;
using Grpc.Core;

namespace AdaskoTheBeAsT.YaraX.Storage.GoogleCloud;

public sealed class GoogleCloudPubSubScanJobSource : IYaraXScanJobSource
{
    private readonly SubscriberServiceApiClient _subscriberClient;
    private readonly PublisherServiceApiClient? _deadLetterPublisher;
    private readonly SubscriptionName _subscriptionName;
    private readonly TopicName? _deadLetterTopicName;
    private readonly int _ackDeadlineSeconds;
    private readonly GoogleCloudJobMessageFormat _messageFormat;
    private readonly string? _defaultStoreName;
    private readonly IReadOnlyDictionary<string, string> _bucketStoreMappings;
    private readonly string? _defaultReplySinkName;

    public GoogleCloudPubSubScanJobSource(GoogleCloudPubSubJobSourceOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        if (string.IsNullOrWhiteSpace(options.SourceName))
        {
            throw new ArgumentException("GoogleCloudPubSubJobSourceOptions.SourceName is required.", nameof(options));
        }

        if (string.IsNullOrWhiteSpace(options.ProjectId))
        {
            throw new ArgumentException("GoogleCloudPubSubJobSourceOptions.ProjectId is required.", nameof(options));
        }

        if (string.IsNullOrWhiteSpace(options.SubscriptionId))
        {
            throw new ArgumentException(
                "GoogleCloudPubSubJobSourceOptions.SubscriptionId is required.",
                nameof(options));
        }

        SourceName = options.SourceName.Trim();
        _subscriptionName = SubscriptionName.FromProjectSubscription(
            options.ProjectId.Trim(),
            options.SubscriptionId.Trim());
        _ackDeadlineSeconds = Math.Clamp(options.AckDeadlineSeconds, 10, 600);
        _messageFormat = options.MessageFormat;
        _defaultStoreName = options.DefaultStoreName;
        _bucketStoreMappings = new Dictionary<string, string>(
            options.BucketStoreMappings,
            StringComparer.OrdinalIgnoreCase);
        _defaultReplySinkName = options.DefaultReplySinkName;

        _subscriberClient = CreateSubscriberClient(options.Endpoint, options.UseEmulator);

        if (!string.IsNullOrWhiteSpace(options.DeadLetterTopicId))
        {
            var dlqProject = string.IsNullOrWhiteSpace(options.DeadLetterTopicProjectId)
                ? options.ProjectId.Trim()
                : options.DeadLetterTopicProjectId.Trim();
            _deadLetterTopicName = TopicName.FromProjectTopic(dlqProject, options.DeadLetterTopicId.Trim());
            _deadLetterPublisher = GoogleCloudPubSubVerdictSink.CreatePublisherClient(
                options.Endpoint,
                options.UseEmulator);
        }
    }

    public GoogleCloudPubSubScanJobSource(
        string sourceName,
        SubscriptionName subscriptionName,
        SubscriberServiceApiClient subscriberClient,
        int ackDeadlineSeconds = 60,
        GoogleCloudJobMessageFormat messageFormat = GoogleCloudJobMessageFormat.Auto,
        string? defaultStoreName = null,
        IReadOnlyDictionary<string, string>? bucketStoreMappings = null,
        string? defaultReplySinkName = null,
        TopicName? deadLetterTopicName = null,
        PublisherServiceApiClient? deadLetterPublisher = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(sourceName);
        ArgumentNullException.ThrowIfNull(subscriptionName);
        ArgumentNullException.ThrowIfNull(subscriberClient);

        SourceName = sourceName.Trim();
        _subscriptionName = subscriptionName;
        _subscriberClient = subscriberClient;
        _ackDeadlineSeconds = Math.Clamp(ackDeadlineSeconds, 10, 600);
        _messageFormat = messageFormat;
        _defaultStoreName = defaultStoreName;
        _bucketStoreMappings = bucketStoreMappings ?? new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        _defaultReplySinkName = defaultReplySinkName;
        _deadLetterTopicName = deadLetterTopicName;
        _deadLetterPublisher = deadLetterPublisher;
    }

    public string SourceName { get; }

    public async Task<IReadOnlyList<IYaraXScanJobLease>> ReceiveAsync(
        int maxMessages,
        TimeSpan maxWaitTime,
        CancellationToken cancellationToken = default)
    {
        if (maxMessages <= 0)
        {
            return [];
        }

        var timeout = maxWaitTime > TimeSpan.Zero ? maxWaitTime : TimeSpan.FromSeconds(1);
        var callSettings = CallSettings
            .FromExpiration(Expiration.FromTimeout(timeout))
            .WithCancellationToken(cancellationToken);

        try
        {
            var response = await _subscriberClient
                .PullAsync(
                    new PullRequest
                    {
                        SubscriptionAsSubscriptionName = _subscriptionName,
                        MaxMessages = Math.Clamp(maxMessages, 1, 100),
                    },
                    callSettings)
                .ConfigureAwait(false);

            if (response.ReceivedMessages.Count == 0)
            {
                return [];
            }

            var leases = new List<IYaraXScanJobLease>(response.ReceivedMessages.Count);
            foreach (var received in response.ReceivedMessages)
            {
                leases.Add(CreateLease(received));
            }

            return leases;
        }
        catch (RpcException ex) when (ex.StatusCode == StatusCode.DeadlineExceeded
                                      && !cancellationToken.IsCancellationRequested)
        {
            return [];
        }
        catch (RpcException ex) when (GoogleCloudErrorHelper.IsTransientGrpcError(ex))
        {
            throw new YaraXTransientBrokerException(
                SourceName,
                $"Google Cloud Pub/Sub transient error while pulling from '{_subscriptionName}': {ex.Message}",
                ex);
        }
    }

    private static SubscriberServiceApiClient CreateSubscriberClient(
        string? endpoint,
        bool useEmulator)
    {
        var builder = new SubscriberServiceApiClientBuilder
        {
            EmulatorDetection = useEmulator ? EmulatorDetection.EmulatorOnly : EmulatorDetection.EmulatorOrProduction,
        };
        if (!string.IsNullOrWhiteSpace(endpoint))
        {
            builder.Endpoint = endpoint.Trim();
        }

        return builder.Build();
    }

    private static string? GetAttribute(
        IDictionary<string, string>? attributes,
        string key)
    {
        if (attributes is not null
            && attributes.TryGetValue(key, out var value)
            && !string.IsNullOrWhiteSpace(value))
        {
            return value.Trim();
        }

        return null;
    }

    private GoogleCloudPubSubJobLease CreateLease(ReceivedMessage received)
    {
        var message = received.Message;
        var payload = message?.Data?.ToStringUtf8() ?? string.Empty;
        var attributes = new Dictionary<string, string>(StringComparer.Ordinal);
        if (message?.Attributes is not null)
        {
            foreach (var kvp in message.Attributes)
            {
                attributes[kvp.Key] = kvp.Value;
            }
        }

        var parsed = GoogleCloudScanJobPayloadParser.TryParse(
            payload,
            attributes,
            _messageFormat,
            _defaultStoreName,
            _bucketStoreMappings,
            _defaultReplySinkName,
            out var job,
            out var errorReason);

        var traceParent = GetAttribute(attributes, YaraXBrokerHeaderNames.TraceParent);
        var traceState = GetAttribute(attributes, YaraXBrokerHeaderNames.TraceState);
        var deliveryCount = received.DeliveryAttempt > 0 ? received.DeliveryAttempt : 1;

        return new GoogleCloudPubSubJobLease(
            _subscriberClient,
            _deadLetterPublisher,
            _subscriptionName,
            _deadLetterTopicName,
            _ackDeadlineSeconds,
            SourceName,
            received,
            parsed ? job : null,
            parsed ? null : errorReason,
            deliveryCount,
            traceParent,
            traceState);
    }

    private sealed class GoogleCloudPubSubJobLease(
        SubscriberServiceApiClient subscriberClient,
        PublisherServiceApiClient? deadLetterPublisher,
        SubscriptionName subscriptionName,
        TopicName? deadLetterTopicName,
        int ackDeadlineSeconds,
        string sourceName,
        ReceivedMessage received,
        YaraXScanJob? job,
        string? parseFailureReason,
        int deliveryCount,
        string? traceParent,
        string? traceState)
        : IYaraXScanJobLease
    {
        private readonly SubscriberServiceApiClient _subscriberClient = subscriberClient;
        private readonly PublisherServiceApiClient? _deadLetterPublisher = deadLetterPublisher;
        private readonly SubscriptionName _subscriptionName = subscriptionName;
        private readonly TopicName? _deadLetterTopicName = deadLetterTopicName;
        private readonly int _ackDeadlineSeconds = ackDeadlineSeconds;
        private readonly string _sourceName = sourceName;
        private readonly ReceivedMessage _received = received;

        public string DeliveryId => _received.Message?.MessageId ?? _received.AckId ?? string.Empty;

        public int DeliveryCount { get; } = deliveryCount;

        public YaraXScanJob? Job { get; } = job;

        public string? ParseFailureReason { get; } = parseFailureReason;

        public string? TraceParent { get; } = traceParent;

        public string? TraceState { get; } = traceState;

        public TimeSpan? RecommendedRenewInterval => TimeSpan.FromSeconds(Math.Max(5, _ackDeadlineSeconds / 2));

        public async Task RenewLockAsync(CancellationToken cancellationToken = default)
        {
            try
            {
                await _subscriberClient
                    .ModifyAckDeadlineAsync(
                        _subscriptionName,
                        [_received.AckId],
                        _ackDeadlineSeconds,
                        cancellationToken)
                    .ConfigureAwait(false);
            }
            catch (RpcException ex) when (GoogleCloudErrorHelper.IsTransientGrpcError(ex))
            {
                throw new YaraXTransientBrokerException(
                    _sourceName,
                    $"Google Cloud Pub/Sub transient error while renewing ack deadline for '{DeliveryId}': {ex.Message}",
                    ex);
            }
        }

        public async Task CompleteAsync(CancellationToken cancellationToken = default)
        {
            try
            {
                await _subscriberClient
                    .AcknowledgeAsync(
                        _subscriptionName,
                        [_received.AckId],
                        cancellationToken)
                    .ConfigureAwait(false);
            }
            catch (RpcException ex) when (GoogleCloudErrorHelper.IsTransientGrpcError(ex))
            {
                throw new YaraXTransientBrokerException(
                    _sourceName,
                    $"Google Cloud Pub/Sub transient error while acknowledging message '{DeliveryId}': {ex.Message}",
                    ex);
            }
        }

        public async Task AbandonAsync(
            TimeSpan? visibilityDelay = null,
            string? reason = null,
            CancellationToken cancellationToken = default)
        {
            var delaySeconds = visibilityDelay is { } delay && delay > TimeSpan.Zero
                ? Math.Clamp((int)Math.Ceiling(delay.TotalSeconds), 0, 600)
                : 0;

            try
            {
                await _subscriberClient
                    .ModifyAckDeadlineAsync(
                        _subscriptionName,
                        [_received.AckId],
                        delaySeconds,
                        cancellationToken)
                    .ConfigureAwait(false);
            }
            catch (RpcException ex) when (GoogleCloudErrorHelper.IsTransientGrpcError(ex))
            {
                throw new YaraXTransientBrokerException(
                    _sourceName,
                    $"Google Cloud Pub/Sub transient error while abandoning message '{DeliveryId}': {ex.Message}",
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
                if (_deadLetterPublisher is not null
                    && _deadLetterTopicName is not null)
                {
                    var dlqMessage = new PubsubMessage
                    {
                        Data = _received.Message?.Data ?? Google.Protobuf.ByteString.Empty,
                    };
                    dlqMessage.Attributes["yarax-deadletter-reason"] = reason;
                    if (!string.IsNullOrWhiteSpace(description))
                    {
                        dlqMessage.Attributes["yarax-deadletter-description"] = description;
                    }

                    await _deadLetterPublisher
                        .PublishAsync(_deadLetterTopicName, [dlqMessage], cancellationToken)
                        .ConfigureAwait(false);
                    await _subscriberClient
                        .AcknowledgeAsync(_subscriptionName, [_received.AckId], cancellationToken)
                        .ConfigureAwait(false);
                    return;
                }

                await _subscriberClient
                    .ModifyAckDeadlineAsync(_subscriptionName, [_received.AckId], 0, cancellationToken)
                    .ConfigureAwait(false);
            }
            catch (RpcException ex) when (GoogleCloudErrorHelper.IsTransientGrpcError(ex))
            {
                throw new YaraXTransientBrokerException(
                    _sourceName,
                    $"Google Cloud Pub/Sub transient error while dead-lettering message '{DeliveryId}': {ex.Message}",
                    ex);
            }
        }

        public ValueTask DisposeAsync() => ValueTask.CompletedTask;
    }
}
