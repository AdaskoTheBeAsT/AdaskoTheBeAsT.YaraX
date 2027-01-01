using System;
using System.Diagnostics.CodeAnalysis;
using AdaskoTheBeAsT.Interop.Unmanaged;

namespace AdaskoTheBeAsT.YaraX.Interop.Native;

internal sealed class YaraXModuleDataBuffer : IDisposable
{
    private readonly UnmanagedScratchBuffer _nameBuffer;
    private readonly UnmanagedScratchBuffer? _dataBuffer;

    private YaraXModuleDataBuffer(
        UnmanagedScratchBuffer nameBuffer,
        UnmanagedScratchBuffer? dataBuffer,
        int dataLength)
    {
        _nameBuffer = nameBuffer;
        _dataBuffer = dataBuffer;
        DataLength = dataLength;
    }

    [SuppressMessage(
        "Security",
        "S3869:\"SafeHandle.DangerousGetHandle\" should not be called",
        Justification =
            "YaraXModuleDataBuffer retains ownership of the scratch buffer until after the native scan completes.")]
    public nint NamePtr => _nameBuffer.DangerousGetHandle();

    [SuppressMessage(
        "Security",
        "S3869:\"SafeHandle.DangerousGetHandle\" should not be called",
        Justification =
            "YaraXModuleDataBuffer retains ownership of the scratch buffer until after the native scan completes.")]
    public nint DataPtr => _dataBuffer is null ? nint.Zero : _dataBuffer.DangerousGetHandle();

    public int DataLength { get; }

    public static YaraXModuleDataBuffer Allocate(
        string moduleName,
        ReadOnlySpan<byte> data)
    {
#pragma warning disable IDISP001 // Ownership transfers to YaraXModuleDataBuffer on success and is disposed in catch on failure.
        var nameBuffer = NativeUtf8Input.AllocateNullTerminated(moduleName);
        UnmanagedScratchBuffer? dataBuffer = null;
#pragma warning restore IDISP001
        try
        {
            if (!data.IsEmpty)
            {
                dataBuffer = UnmanagedScratchBuffer.AllocateCopy(data);
            }

            return new YaraXModuleDataBuffer(nameBuffer, dataBuffer, data.Length);
        }
        catch
        {
            dataBuffer?.Dispose();
            nameBuffer.Dispose();
            throw;
        }
    }

    public void Dispose()
    {
        _dataBuffer?.Dispose();
        _nameBuffer.Dispose();
    }
}
