using System;
using System.Collections.Generic;
using System.Globalization;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using AdaskoTheBeAsT.YaraX.Contracts;
using AdaskoTheBeAsT.YaraX.Storage.Abstractions;
using Azure;
using Azure.Storage.Queues;
using Azure.Storage.Queues.Models;

namespace AdaskoTheBeAsT.YaraX.Storage.Azure;

public sealed class AzureStorageQueueScanJobSource : IYaraXScanJobSource
{
    private readonly QueueClient _queueClient;
    private readonly QueueClient? _deadLetterQueueClient;
    private readonly AzureStorageQueueJobSourceOptions _options;

    public AzureStorageQueueScanJobSource(AzureStorageQueueJobSourceOptions options)
        : this(
            ValidateSourceName(options),
            CreateQueueClient(options, isDeadLetter: false)!,
            CreateQueueClient(options, isDeadLetter: true),
            options)
    {
    }

    public AzureStorageQueueScanJobSource(
        string sourceName,
        QueueClient queueClient,
        QueueClient? deadLetterQueueClient = null,
        AzureStorageQueueJobSourceOptions? options = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(sourceName);
        ArgumentNullException.ThrowIfNull(queueClient);

        SourceName = sourceName.Trim();
        _queueClient = queueClient;
        _deadLetterQueueClient = deadLetterQueueClient;
        _options = options
                   ?? new AzureStorageQueueJobSourceOptions
                   {
                       SourceName = SourceName,
                   };
    }

    public string SourceName { get; }

    public async Task<IReadOnlyList<IYaraXScanJobLease>> ReceiveAsync(
        int maxMessages,
        TimeSpan maxWaitTime,
        CancellationToken cancellationToken = default)
    {
        var batchSize = Math.Clamp(maxMessages, 1, 32);
        var visibilityTimeout = _options.VisibilityTimeout > TimeSpan.Zero
            ? _options.VisibilityTimeout
            : TimeSpan.FromSeconds(60);

        try
        {
            var response = await _queueClient
                .ReceiveMessagesAsync(batchSize, visibilityTimeout, cancellationToken)
                .ConfigureAwait(false);
            var messages = response.Value;
            if (messages is null
                || messages.Length == 0)
            {
                return [];
            }

            var leases = new List<IYaraXScanJobLease>(messages.Length);
            foreach (var message in messages)
            {
                leases.Add(CreateLease(message, visibilityTimeout));
            }

            return leases;
        }
        catch (RequestFailedException ex) when (AzureBlobPayloadStore.IsTransientStatusCode(ex.Status))
        {
            throw new YaraXTransientBrokerException(
                SourceName,
                string.Create(
                    CultureInfo.InvariantCulture,
                    $"Azure Storage Queue returned transient HTTP {ex.Status}."),
                ex);
        }
    }

    internal static string DecodeMessageBody(QueueMessage message)
    {
        var raw = message.Body?.ToString() ?? message.MessageText ?? string.Empty;
        var trimmed = raw.Trim();
        if (trimmed.Length == 0
            || trimmed.StartsWith('{')
            || trimmed.StartsWith('['))
        {
            return trimmed;
        }

        try
        {
            var bytes = Convert.FromBase64String(trimmed);
            var decoded = Encoding.UTF8.GetString(bytes);
            return decoded.TrimStart().StartsWith('{') || decoded.TrimStart().StartsWith('[')
                ? decoded
                : trimmed;
        }
        catch (FormatException)
        {
            return trimmed;
        }
    }

    private static string ValidateSourceName(AzureStorageQueueJobSourceOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        if (string.IsNullOrWhiteSpace(options.SourceName))
        {
            throw new ArgumentException("AzureStorageQueueJobSourceOptions.SourceName is required.", nameof(options));
        }

        return options.SourceName.Trim();
    }

    private static QueueClient? CreateQueueClient(
        AzureStorageQueueJobSourceOptions options,
        bool isDeadLetter)
    {
        ArgumentNullException.ThrowIfNull(options);
        var queueUriText = isDeadLetter ? options.DeadLetterQueueUri : options.QueueUri;
        var queueName = isDeadLetter ? options.DeadLetterQueueName : options.QueueName;

        if (!string.IsNullOrWhiteSpace(options.ConnectionString)
            && !string.IsNullOrWhiteSpace(queueName))
        {
            return new QueueClient(options.ConnectionString.Trim(), queueName.Trim());
        }

        if (!string.IsNullOrWhiteSpace(queueUriText)
            && Uri.TryCreate(queueUriText.Trim(), UriKind.Absolute, out var uri))
        {
            var credential = AzureCredentialFactory.Create(options.Credential, options.ManagedIdentityClientId);
            return new QueueClient(uri, credential);
        }

        if (isDeadLetter)
        {
            return null;
        }

        throw new ArgumentException(
            "AzureStorageQueueJobSourceOptions requires either QueueUri or ConnectionString + QueueName.",
            nameof(options));
    }

    private AzureStorageQueueJobLease CreateLease(
        QueueMessage message,
        TimeSpan visibilityTimeout)
    {
        var decodedBody = DecodeMessageBody(message);
        var parsed = AzureScanJobPayloadParser.TryParse(
            decodedBody,
            _options.MessageFormat,
            _options.DefaultStoreName,
            new Dictionary<string, string>(_options.ContainerStoreMappings, StringComparer.OrdinalIgnoreCase),
            _options.DefaultReplySinkName,
            out var job,
            out var errorReason);

        var renewInterval = _options.RenewInterval > TimeSpan.Zero ? _options.RenewInterval : (TimeSpan?)null;
        return new AzureStorageQueueJobLease(
            _queueClient,
            _deadLetterQueueClient,
            message,
            decodedBody,
            visibilityTimeout,
            parsed ? job : null,
            parsed ? null : errorReason,
            renewInterval);
    }

    private sealed class AzureStorageQueueJobLease(
        QueueClient queueClient,
        QueueClient? deadLetterQueueClient,
        QueueMessage message,
        string decodedBody,
        TimeSpan visibilityTimeout,
        YaraXScanJob? job,
        string? parseFailureReason,
        TimeSpan? recommendedRenewInterval)
        : IYaraXScanJobLease
    {
        private readonly QueueClient _queueClient = queueClient;
        private readonly QueueClient? _deadLetterQueueClient = deadLetterQueueClient;
        private readonly string _messageId = message.MessageId;
        private readonly string _decodedBody = decodedBody;
        private readonly TimeSpan _visibilityTimeout = visibilityTimeout;
        private readonly SemaphoreSlim _receiptGate = new(1, 1);
        private string _popReceipt = message.PopReceipt;
        private int _disposed;

        public string DeliveryId => _messageId;

        public int DeliveryCount => (int)Math.Clamp(message.DequeueCount, 1L, int.MaxValue);

        public YaraXScanJob? Job { get; } = job;

        public string? ParseFailureReason { get; } = parseFailureReason;

        public string? TraceParent => null;

        public string? TraceState => null;

        public TimeSpan? RecommendedRenewInterval { get; } = recommendedRenewInterval;

        public async Task RenewLockAsync(CancellationToken cancellationToken = default)
        {
            await _receiptGate.WaitAsync(cancellationToken).ConfigureAwait(false);
            try
            {
                var updated = await _queueClient
                    .UpdateMessageAsync(
                        _messageId,
                        _popReceipt,
                        visibilityTimeout: _visibilityTimeout,
                        cancellationToken: cancellationToken)
                    .ConfigureAwait(false);
                _popReceipt = updated.Value.PopReceipt;
            }
            finally
            {
                _receiptGate.Release();
            }
        }

        public async Task CompleteAsync(CancellationToken cancellationToken = default)
        {
            await _receiptGate.WaitAsync(cancellationToken).ConfigureAwait(false);
            try
            {
                using var response = await _queueClient
                    .DeleteMessageAsync(_messageId, _popReceipt, cancellationToken)
                    .ConfigureAwait(false);
            }
            finally
            {
                _receiptGate.Release();
            }
        }

        public async Task AbandonAsync(
            TimeSpan? visibilityDelay = null,
            string? reason = null,
            CancellationToken cancellationToken = default)
        {
            var delay = visibilityDelay is { } d && d >= TimeSpan.Zero
                ? d
                : TimeSpan.FromSeconds(5);

            await _receiptGate.WaitAsync(cancellationToken).ConfigureAwait(false);
            try
            {
                var updated = await _queueClient
                    .UpdateMessageAsync(
                        _messageId,
                        _popReceipt,
                        visibilityTimeout: delay,
                        cancellationToken: cancellationToken)
                    .ConfigureAwait(false);
                _popReceipt = updated.Value.PopReceipt;
            }
            finally
            {
                _receiptGate.Release();
            }
        }

        public async Task DeadLetterAsync(
            string reason,
            string? description = null,
            CancellationToken cancellationToken = default)
        {
            await _receiptGate.WaitAsync(cancellationToken).ConfigureAwait(false);
            try
            {
                if (_deadLetterQueueClient is not null)
                {
                    await _deadLetterQueueClient
                        .SendMessageAsync(_decodedBody, cancellationToken)
                        .ConfigureAwait(false);
                }

                using var response = await _queueClient
                    .DeleteMessageAsync(_messageId, _popReceipt, cancellationToken)
                    .ConfigureAwait(false);
            }
            finally
            {
                _receiptGate.Release();
            }
        }

        public ValueTask DisposeAsync()
        {
            if (Interlocked.Exchange(ref _disposed, 1) == 0)
            {
                _receiptGate.Dispose();
            }

            return ValueTask.CompletedTask;
        }
    }
}
