using System;
using AdaskoTheBeAsT.Interop.Unmanaged;
using AdaskoTheBeAsT.YaraX.Contracts;

namespace AdaskoTheBeAsT.YaraX.Interop.Native;

internal sealed class YaraXScannerHandle : DependentSafeHandle
{
    private readonly YaraXNativeApi _api;

    private YaraXScannerHandle(YaraXNativeApi api)
    {
        _api = api;
    }

    public nint RawHandle => handle;

    public static YaraXScannerHandle Create(
        YaraXNativeApi api,
        YaraXRulesHandle rulesHandle)
    {
        ArgumentNullException.ThrowIfNull(api);
        ArgumentNullException.ThrowIfNull(rulesHandle);

        return Create(
            rulesHandle,
            api,
            rulesRawHandle =>
            {
                var result = api.ScannerCreate(rulesRawHandle, out var scannerPtr);
                api.ThrowIfFailed(result, "yrx_scanner_create");
                if (scannerPtr == nint.Zero)
                {
                    throw new YaraXException(
                        YaraXResultCode.InvalidArgument,
                        "yrx_scanner_create returned a null handle.");
                }

                return scannerPtr;
            },
            api.ScannerDestroy,
            () => new YaraXScannerHandle(api));
    }

    protected override bool ReleaseChildHandle(nint childHandle)
    {
        _api.ScannerDestroy(childHandle);
        return true;
    }
}
