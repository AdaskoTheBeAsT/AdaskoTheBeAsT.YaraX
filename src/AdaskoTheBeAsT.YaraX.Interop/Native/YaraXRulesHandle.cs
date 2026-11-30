using System;
using System.Runtime.InteropServices;

namespace AdaskoTheBeAsT.YaraX.Interop.Native;

internal sealed class YaraXRulesHandle : SafeHandle
{
    private readonly YaraXNativeApi _api;

    public YaraXRulesHandle(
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
            _api.RulesDestroy(handle);
        }

        return true;
    }
}
