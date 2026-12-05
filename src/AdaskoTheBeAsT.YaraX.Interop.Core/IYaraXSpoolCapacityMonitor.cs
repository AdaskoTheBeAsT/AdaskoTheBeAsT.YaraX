namespace AdaskoTheBeAsT.YaraX.Interop;

/// <summary>
/// Exposes bounded spool capacity availability so async workers can throttle queue pulls
/// before downloading large payloads from remote cloud storage.
/// </summary>
public interface IYaraXSpoolCapacityMonitor
{
    long SpoolBudgetBytes { get; }

    long ReservedBytes { get; }

    long AvailableSpoolBytes { get; }

    int ActiveSpools { get; }

    int MaxConcurrentSpools { get; }

    bool HasCapacity(long requiredBytes = 1);
}
