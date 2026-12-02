using System.IO;
using System.Threading;
using System.Threading.Tasks;

namespace AdaskoTheBeAsT.YaraX.Storage.Abstractions;

public interface IYaraXPayloadStore
{
    string StoreName { get; }

    YaraXPayloadReadMode ReadMode { get; }

    Task<YaraXPayloadMetadata> GetMetadataAsync(
        string objectKey,
        CancellationToken cancellationToken = default);

    Task<(Stream Stream, YaraXPayloadMetadata Metadata)> OpenReadAsync(
        string objectKey,
        string? expectedVersion = null,
        CancellationToken cancellationToken = default);

    /// <summary>
    /// Returns a validated canonical local file path ONLY when <see cref="ReadMode"/> is
    /// <see cref="YaraXPayloadReadMode.DirectLocalFileMmap"/>. Remote or network-mounted stores must always return <c>false</c>.
    /// </summary>
    bool TryResolveTrustedLocalPath(
        string objectKey,
        out string fullPath);
}
