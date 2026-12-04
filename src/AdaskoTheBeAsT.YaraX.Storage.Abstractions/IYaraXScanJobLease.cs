using System;
using System.Threading;
using System.Threading.Tasks;
using AdaskoTheBeAsT.YaraX.Contracts;

namespace AdaskoTheBeAsT.YaraX.Storage.Abstractions;

/// <summary>
/// Represents an active, leased scan job message pulled from a cloud queue or subscription.
/// </summary>
public interface IYaraXScanJobLease : IAsyncDisposable
{
    string DeliveryId { get; }

    int DeliveryCount { get; }

    YaraXScanJob? Job { get; }

    string? ParseFailureReason { get; }

    string? TraceParent { get; }

    string? TraceState { get; }

    TimeSpan? RecommendedRenewInterval { get; }

    Task RenewLockAsync(CancellationToken cancellationToken = default);

    Task CompleteAsync(CancellationToken cancellationToken = default);

    Task AbandonAsync(
        TimeSpan? visibilityDelay = null,
        string? reason = null,
        CancellationToken cancellationToken = default);

    Task DeadLetterAsync(
        string reason,
        string? description = null,
        CancellationToken cancellationToken = default);
}
