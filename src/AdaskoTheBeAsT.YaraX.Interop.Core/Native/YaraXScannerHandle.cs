using System;
using System.Runtime.InteropServices;

namespace AdaskoTheBeAsT.YaraX.Interop.Native;

internal sealed class YaraXScannerHandle : SafeHandle
{
    private readonly YaraXNativeApi _api;
    private readonly YaraXRulesHandle _rulesHandle;
    private bool _rulesRefAdded;

    public YaraXScannerHandle(
        YaraXNativeApi api,
        YaraXRulesHandle rulesHandle,
        nint scannerHandle)
        : base(nint.Zero, ownsHandle: true)
    {
        ArgumentNullException.ThrowIfNull(api);
        ArgumentNullException.ThrowIfNull(rulesHandle);
        _api = api;
        _rulesHandle = rulesHandle;
        _rulesHandle.DangerousAddRef(ref _rulesRefAdded);
        SetHandle(scannerHandle);
    }

    public override bool IsInvalid => handle == nint.Zero;

    public nint RawHandle => handle;

    protected override bool ReleaseHandle()
    {
        try
        {
            if (handle != nint.Zero)
            {
                _api.ScannerDestroy(handle);
            }
        }
        finally
        {
            if (_rulesRefAdded)
            {
                _rulesRefAdded = false;
                _rulesHandle.DangerousRelease();
            }
        }

        return true;
    }
}
