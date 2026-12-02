using AdaskoTheBeAsT.YaraX.Storage.Abstractions;

namespace AdaskoTheBeAsT.YaraX.Storage.FileSystem;

public sealed class FileSystemPayloadStoreOptions
{
    public string StoreName { get; set; } = string.Empty;

    public string RootDirectory { get; set; } = string.Empty;

    /// <summary>
    /// Defaults to <see cref="YaraXPayloadReadMode.StreamToSpool"/> (safe for SMB/NFS/network mounts).
    /// Set to <see cref="YaraXPayloadReadMode.DirectLocalFileMmap"/> ONLY for trusted node-local immutable volumes
    /// such as a Kubernetes <c>emptyDir</c> or Docker named volume mounted read-only into the YARA-X sidecar.
    /// </summary>
    public YaraXPayloadReadMode ReadMode { get; set; } = YaraXPayloadReadMode.StreamToSpool;

    /// <summary>
    /// Optional SHA-256 digest calculation during metadata reads. Disabled by default to avoid reading payloads twice.
    /// </summary>
    public bool ComputeSha256Metadata { get; set; }
}
