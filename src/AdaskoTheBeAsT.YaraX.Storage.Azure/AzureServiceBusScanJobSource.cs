using System;
using System.Collections.Generic;
using System.Diagnostics.CodeAnalysis;
using System.Threading;
using System.Threading.Tasks;
using AdaskoTheBeAsT.YaraX.Contracts;
using AdaskoTheBeAsT.YaraX.Storage.Abstractions;
using Azure.Messaging.ServiceBus;

namespace AdaskoTheBeAsT.YaraX.Storage.Azure;

public sealed class AzureServiceBusScanJobSource
    : IYaraXScanJobSource,
        IAsyncDisposable
{
    private readonly ServiceBusClient? _ownedClient;
    private readonly ServiceBusReceiver? _ownedReceiver;
    private readonly ServiceBusReceiver _receiver;
    private readonly AzureServiceBusJobSourceOptions _options;
    private int _disposed;

    public AzureServiceBusScanJobSource(AzureServiceBusJobSourceOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        if (string.IsNullOrWhiteSpace(options.SourceName))
        {
            throw new ArgumentException("AzureServiceBusJobSourceOptions.SourceName is required.", nameof(options));
        }

        if (string.IsNullOrWhiteSpace(options.QueueName))
        {
            throw new ArgumentException("AzureServiceBusJobSourceOptions.QueueName is required.", nameof(options));
        }

        _options = options;
        SourceName = options.SourceName.Trim();
        _ownedClient = CreateServiceBusClient(options);
        _ownedReceiver = _ownedClient.CreateReceiver(
            options.QueueName.Trim(),
            new ServiceBusReceiverOptions
            {
                ReceiveMode = ServiceBusReceiveMode.PeekLock,
            });
        _receiver = _ownedReceiver;
    }

    public AzureServiceBusScanJobSource(
        string sourceName,
        ServiceBusReceiver receiver,
        AzureServiceBusJobSourceOptions? options = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(sourceName);
        ArgumentNullException.ThrowIfNull(receiver);

        SourceName = sourceName.Trim();
        _receiver = receiver;
        _options = options
                   ?? new AzureServiceBusJobSourceOptions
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
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        var batchSize = Math.Max(1, maxMessages);

        try
        {
            var messages = await _receiver
                .ReceiveMessagesAsync(batchSize, maxWaitTime, cancellationToken)
                .ConfigureAwait(false);
            if (messages is null
                || messages.Count == 0)
            {
                return [];
            }

            var leases = new List<IYaraXScanJobLease>(messages.Count);
            foreach (var message in messages)
            {
                leases.Add(CreateLease(message));
            }

            return leases;
        }
        catch (ServiceBusException ex) when (ex.IsTransient)
        {
            throw new YaraXTransientBrokerException(
                SourceName,
                $"Azure Service Bus receive failed transiently: {ex.Reason}.",
                ex);
        }
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        if (_ownedReceiver is not null)
        {
            await _ownedReceiver.DisposeAsync().ConfigureAwait(false);
        }

        if (_ownedClient is not null)
        {
            await _ownedClient.DisposeAsync().ConfigureAwait(false);
        }
    }

    private static ServiceBusClient CreateServiceBusClient(AzureServiceBusJobSourceOptions options)
    {
        if (!string.IsNullOrWhiteSpace(options.ConnectionString))
        {
            return new ServiceBusClient(options.ConnectionString.Trim());
        }

        if (string.IsNullOrWhiteSpace(options.FullyQualifiedNamespace))
        {
            throw new ArgumentException(
                "AzureServiceBusJobSourceOptions requires either FullyQualifiedNamespace or ConnectionString.",
                nameof(options));
        }

        var credential = AzureCredentialFactory.Create(options.Credential, options.ManagedIdentityClientId);
        return new ServiceBusClient(options.FullyQualifiedNamespace.Trim(), credential);
    }

    private static string? GetApplicationProperty(
        ServiceBusReceivedMessage message,
        string key) =>
        message.ApplicationProperties.TryGetValue(key, out var raw)
        && raw is string str
        && !string.IsNullOrWhiteSpace(str)
            ? str.Trim()
            : null;

    private TimeSpan? ComputeRenewInterval(ServiceBusReceivedMessage message)
    {
        var remaining = message.LockedUntil - DateTimeOffset.UtcNow;
        if (remaining > TimeSpan.FromSeconds(10))
        {
            var half = TimeSpan.FromMilliseconds(remaining.TotalMilliseconds * 0.5);
            return half > TimeSpan.FromSeconds(60)
                ? TimeSpan.FromSeconds(60)
                : half;
        }

        return _options.FallbackRenewInterval > TimeSpan.Zero
            ? _options.FallbackRenewInterval
            : null;
    }

    private AzureServiceBusJobLease CreateLease(ServiceBusReceivedMessage message)
    {
        var body = message.Body?.ToString() ?? string.Empty;
        IReadOnlyDictionary<string, string> mappings =
            _options.ContainerStoreMappings as IReadOnlyDictionary<string, string>
            ?? new Dictionary<string, string>(_options.ContainerStoreMappings, StringComparer.OrdinalIgnoreCase);

        var parsed = AzureScanJobPayloadParser.TryParse(
            body,
            _options.MessageFormat,
            _options.DefaultStoreName,
            mappings,
            _options.DefaultReplySinkName,
            out var job,
            out var errorReason);

        var traceParent = GetApplicationProperty(message, YaraXBrokerHeaderNames.TraceParent)
                          ?? GetApplicationProperty(message, "Diagnostic-Id");
        var traceState = GetApplicationProperty(message, YaraXBrokerHeaderNames.TraceState);

        return new AzureServiceBusJobLease(
            _receiver,
            message,
            parsed ? job : null,
            parsed ? null : errorReason,
            traceParent,
            traceState,
            ComputeRenewInterval(message));
    }

    private sealed class AzureServiceBusJobLease(
        ServiceBusReceiver receiver,
        ServiceBusReceivedMessage message,
        YaraXScanJob? job,
        string? parseFailureReason,
        string? traceParent,
        string? traceState,
        TimeSpan? recommendedRenewInterval)
        : IYaraXScanJobLease
    {
        [SuppressMessage(
            "Usage",
            "CA2213:Disposable fields should be disposed",
            Justification =
                "Shared ServiceBusReceiver lifetime is owned by AzureServiceBusScanJobSource, not per-message leases.")]
        private readonly ServiceBusReceiver _receiver = receiver;

        private readonly ServiceBusReceivedMessage _message = message;

        public string DeliveryId => _message.MessageId ?? _message.LockToken ?? string.Empty;

        public int DeliveryCount => Math.Max(1, _message.DeliveryCount);

        public YaraXScanJob? Job { get; } = job;

        public string? ParseFailureReason { get; } = parseFailureReason;

        public string? TraceParent { get; } = traceParent;

        public string? TraceState { get; } = traceState;

        public TimeSpan? RecommendedRenewInterval { get; } = recommendedRenewInterval;

        public Task RenewLockAsync(CancellationToken cancellationToken = default) =>
            _receiver.RenewMessageLockAsync(_message, cancellationToken);

        public Task CompleteAsync(CancellationToken cancellationToken = default) =>
            _receiver.CompleteMessageAsync(_message, cancellationToken);

        public Task AbandonAsync(
            TimeSpan? visibilityDelay = null,
            string? reason = null,
            CancellationToken cancellationToken = default)
        {
            IDictionary<string, object>? props = !string.IsNullOrWhiteSpace(reason)
                ? new Dictionary<string, object>(StringComparer.Ordinal)
                {
                    ["yarax-abandon-reason"] = reason,
                }
                : null;
            return _receiver.AbandonMessageAsync(_message, props, cancellationToken);
        }

        public Task DeadLetterAsync(
            string reason,
            string? description = null,
            CancellationToken cancellationToken = default) =>
            _receiver.DeadLetterMessageAsync(_message, reason, description, cancellationToken);

        public ValueTask DisposeAsync() => ValueTask.CompletedTask;
    }
}
