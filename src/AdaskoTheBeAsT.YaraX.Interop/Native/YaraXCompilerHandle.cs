using System;
using System.Runtime.InteropServices;

namespace AdaskoTheBeAsT.YaraX.Interop.Native;

internal sealed class YaraXCompilerHandle : SafeHandle
{
    private readonly YaraXNativeApi _api;

    public YaraXCompilerHandle(
        YaraXNativeApi api,
        nint handle)
        : base(nint.Zero, ownsHandle: true)
    {
        ArgumentNullException.ThrowIfNull(api);
        _api = api;
        SetHandle(handle);
    }

    public override bool IsInvalid => handle == nint.Zero;

    public nint RawHandle => handle;

    protected override bool ReleaseHandle()
    {
        if (handle != nint.Zero)
        {
            _api.CompilerDestroy(handle);
        }

        return true;
    }
}
