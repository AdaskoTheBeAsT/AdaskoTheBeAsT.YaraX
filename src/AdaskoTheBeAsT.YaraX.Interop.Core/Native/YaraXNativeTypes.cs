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
internal readonly struct NativeYrxBuffer
{
    public readonly nint Data;
    public readonly nuint Length;
}

[StructLayout(LayoutKind.Sequential)]
internal readonly struct NativeYrxMatch
{
    public readonly nuint Offset;
    public readonly nuint Length;
    public readonly short XorKey;
}

[StructLayout(LayoutKind.Sequential)]
internal readonly struct NativeYrxMetadataBytes
{
    public readonly nuint Length;
    public readonly nint Data;
}

[StructLayout(LayoutKind.Explicit)]
internal readonly struct NativeYrxMetadataValue
{
    [FieldOffset(0)]
    public readonly long Int64Value;

    [FieldOffset(0)]
    public readonly double Float64Value;

    [FieldOffset(0)]
    public readonly byte BooleanValue;

    [FieldOffset(0)]
    public readonly nint StringPtr;

    [FieldOffset(0)]
    public readonly NativeYrxMetadataBytes BytesValue;
}

[StructLayout(LayoutKind.Sequential)]
internal readonly struct NativeYrxMetadata
{
    public readonly nint IdentifierPtr;
    public readonly YaraXMetadataType ValueType;
    public readonly NativeYrxMetadataValue Value;
}
#pragma warning restore MA0048
