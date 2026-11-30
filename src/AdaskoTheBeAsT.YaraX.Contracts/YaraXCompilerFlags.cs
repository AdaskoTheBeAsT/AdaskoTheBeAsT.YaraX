using System;
using System.Diagnostics.CodeAnalysis;

namespace AdaskoTheBeAsT.YaraX.Contracts;

[Flags]
[SuppressMessage(
    "Minor Code Smell",
    "S2344:Enumeration type names should not have \"Flags\" or \"Enum\" suffixes",
    Justification = "Mirrors native YARA-X compiler flags bitmask naming.")]
#pragma warning disable CA1028 // Native C API defines compiler flags as uint32_t.
public enum YaraXCompilerFlags : uint
#pragma warning restore CA1028
{
    None = 0,
    ColorizeErrors = 1,
    RelaxedRegexSyntax = 2,
    ErrorOnSlowPattern = 4,
    ErrorOnSlowLoop = 8,
    EnableConditionOptimization = 16,
    DisableIncludes = 32,
}
