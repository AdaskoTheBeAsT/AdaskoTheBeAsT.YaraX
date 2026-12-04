using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;

namespace AdaskoTheBeAsT.YaraX.Storage.Abstractions;

/// <summary>
/// Cloud-agnostic queue/subscription source that delivers leased <see cref="IYaraXScanJobLease"/> instances.
/// </summary>
public interface IYaraXScanJobSource
{
    string SourceName { get; }

    Task<IReadOnlyList<IYaraXScanJobLease>> ReceiveAsync(
        int maxMessages,
        TimeSpan maxWaitTime,
        CancellationToken cancellationToken = default);
}
