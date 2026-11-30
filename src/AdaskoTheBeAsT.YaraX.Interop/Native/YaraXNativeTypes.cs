using System.Runtime.InteropServices;
using AdaskoTheBeAsT.YaraX.Contracts;

#pragma warning disable MA0048 // Native YARA-X C API callback delegates and ABI structs are intentionally grouped in one interop file.

namespace AdaskoTheBeAsT.YaraX.Interop.Native;

[UnmanagedFunctionPointer(CallingConvention.Cdecl)]
internal delegate void YrxMatchCallback(
    nint match,
    nint userData);

[UnmanagedFunctionPointer(CallingConvention.Cdecl)]
internal delegate void YrxMetadataCallback(
    nint metadata,
    nint userData);

[UnmanagedFunctionPointer(CallingConvention.Cdecl)]
internal delegate void YrxPatternCallback(
    nint pattern,
    nint userData);

[UnmanagedFunctionPointer(CallingConvention.Cdecl)]
internal delegate void YrxTagCallback(
    nint tag,
    nint userData);

[UnmanagedFunctionPointer(CallingConvention.Cdecl)]
internal delegate void YrxRuleCallback(
    nint rule,
    nint userData);

[UnmanagedFunctionPointer(CallingConvention.Cdecl)]
internal delegate void YrxImportCallback(
    nint moduleName,
    nint userData);

[UnmanagedFunctionPointer(CallingConvention.Cdecl)]
internal delegate void YrxConsoleCallback(nint message);

[UnmanagedFunctionPointer(CallingConvention.Cdecl)]
internal delegate void YrxSlowestRulesCallback(
    nint @namespace,
    nint rule,
    double patternMatchingTime,
    double conditionExecTime,
    nint userData);

[StructLayout(LayoutKind.Sequential)]
internal struct NativeYrxBuffer
{
    public nint Data;
    public nuint Length;
}

[StructLayout(LayoutKind.Sequential)]
internal struct NativeYrxMatch
{
    public nuint Offset;
    public nuint Length;
    public short XorKey;
}

[StructLayout(LayoutKind.Sequential)]
internal struct NativeYrxMetadataBytes
{
    public nuint Length;
    public nint Data;
}

[StructLayout(LayoutKind.Explicit)]
internal struct NativeYrxMetadataValue
{
    [FieldOffset(0)]
    public long Int64Value;

    [FieldOffset(0)]
    public double Float64Value;

    [FieldOffset(0)]
    public byte BooleanValue;

    [FieldOffset(0)]
    public nint StringPtr;

    [FieldOffset(0)]
    public NativeYrxMetadataBytes BytesValue;
}

[StructLayout(LayoutKind.Sequential)]
internal struct NativeYrxMetadata
{
    public nint IdentifierPtr;
    public YaraXMetadataType ValueType;
    public NativeYrxMetadataValue Value;
}
#pragma warning restore MA0048
