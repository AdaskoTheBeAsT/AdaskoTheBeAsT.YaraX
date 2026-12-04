using System;
using System.Threading;
using System.Threading.Tasks;
using AdaskoTheBeAsT.YaraX.Contracts;
using AdaskoTheBeAsT.YaraX.Storage.Abstractions;
using Google.Api.Gax;
using Google.Cloud.PubSub.V1;
using Google.Protobuf;
using Grpc.Core;

namespace AdaskoTheBeAsT.YaraX.Storage.GoogleCloud;

public sealed class GoogleCloudPubSubVerdictSink : IYaraXVerdictSink
{
    private readonly PublisherServiceApiClient _publisherClient;
    private readonly TopicName _topicName;
    private readonly string? _orderingKey;

    public GoogleCloudPubSubVerdictSink(GoogleCloudPubSubVerdictSinkOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        if (string.IsNullOrWhiteSpace(options.SinkName))
        {
            throw new ArgumentException("GoogleCloudPubSubVerdictSinkOptions.SinkName is required.", nameof(options));
        }

        if (string.IsNullOrWhiteSpace(options.ProjectId))
        {
            throw new ArgumentException("GoogleCloudPubSubVerdictSinkOptions.ProjectId is required.", nameof(options));
        }

        if (string.IsNullOrWhiteSpace(options.TopicId))
        {
            throw new ArgumentException("GoogleCloudPubSubVerdictSinkOptions.TopicId is required.", nameof(options));
        }

        SinkName = options.SinkName.Trim();
        _topicName = TopicName.FromProjectTopic(options.ProjectId.Trim(), options.TopicId.Trim());
        _orderingKey = string.IsNullOrWhiteSpace(options.OrderingKey) ? null : options.OrderingKey.Trim();
        _publisherClient = CreatePublisherClient(options.Endpoint, options.UseEmulator);
    }

    public GoogleCloudPubSubVerdictSink(
        string sinkName,
        TopicName topicName,
        PublisherServiceApiClient publisherClient,
        string? orderingKey = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(sinkName);
        ArgumentNullException.ThrowIfNull(topicName);
        ArgumentNullException.ThrowIfNull(publisherClient);

        SinkName = sinkName.Trim();
        _topicName = topicName;
        _publisherClient = publisherClient;
        _orderingKey = string.IsNullOrWhiteSpace(orderingKey) ? null : orderingKey.Trim();
    }

    public string SinkName { get; }

    public async Task PublishAsync(
        YaraXScanJobResult result,
        YaraXVerdictPublishContext? context = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(result);

        var body = YaraXScanJobSerializer.SerializeResult(result);
        var message = new PubsubMessage
        {
            Data = ByteString.CopyFromUtf8(body),
        };

        if (!string.IsNullOrWhiteSpace(_orderingKey))
        {
            message.OrderingKey = _orderingKey;
        }

        message.Attributes[YaraXBrokerHeaderNames.Verdict] = result.Verdict.ToString();
        message.Attributes[YaraXBrokerHeaderNames.StoreName] = result.StoreName;
        message.Attributes[YaraXBrokerHeaderNames.JobId] = result.JobId;

        if (!string.IsNullOrWhiteSpace(result.CorrelationId))
        {
            message.Attributes[YaraXBrokerHeaderNames.CorrelationId] = result.CorrelationId;
        }

        if (!string.IsNullOrWhiteSpace(context?.TraceParent))
        {
            message.Attributes[YaraXBrokerHeaderNames.TraceParent] = context.TraceParent;
        }

        if (!string.IsNullOrWhiteSpace(context?.TraceState))
        {
            message.Attributes[YaraXBrokerHeaderNames.TraceState] = context.TraceState;
        }

        try
        {
            await _publisherClient
                .PublishAsync(_topicName, [message], cancellationToken)
                .ConfigureAwait(false);
        }
        catch (RpcException ex) when (GoogleCloudErrorHelper.IsTransientGrpcError(ex))
        {
            throw new YaraXTransientBrokerException(
                SinkName,
                $"Google Cloud Pub/Sub transient error while publishing verdict for job '{result.JobId}': {ex.Message}",
                ex);
        }
    }

    internal static PublisherServiceApiClient CreatePublisherClient(
        string? endpoint,
        bool useEmulator)
    {
        var builder = new PublisherServiceApiClientBuilder
        {
            EmulatorDetection = useEmulator ? EmulatorDetection.EmulatorOnly : EmulatorDetection.EmulatorOrProduction,
        };
        if (!string.IsNullOrWhiteSpace(endpoint))
        {
            builder.Endpoint = endpoint.Trim();
        }

        return builder.Build();
    }
}
