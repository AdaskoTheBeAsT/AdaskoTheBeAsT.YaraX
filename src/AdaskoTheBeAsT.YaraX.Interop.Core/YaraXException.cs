using System;
using System.Collections.Generic;
using AdaskoTheBeAsT.YaraX.Contracts;

namespace AdaskoTheBeAsT.YaraX.Interop;

public sealed class YaraXException : Exception
{
    public YaraXException()
    {
    }

    public YaraXException(string message)
        : base(message)
    {
    }

    public YaraXException(
        string message,
        Exception innerException)
        : base(message, innerException)
    {
    }

    public YaraXException(
        YaraXResultCode resultCode,
        string message,
        IReadOnlyList<YaraXCompilerDiagnostic>? diagnostics = null,
        Exception? innerException = null)
        : base(message, innerException)
    {
        ResultCode = resultCode;
        Diagnostics = diagnostics ?? [];
    }

    public YaraXResultCode ResultCode { get; } = YaraXResultCode.ScanError;

    public IReadOnlyList<YaraXCompilerDiagnostic> Diagnostics { get; } = [];
}
