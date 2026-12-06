using System;
using System.Diagnostics.CodeAnalysis;
using System.Globalization;
using System.Text;

namespace AdaskoTheBeAsT.YaraX.Benchmarks;

internal static class SyntheticScanWorkload
{
    public const int FamilyRuleCount = 512;

    public const string TargetRule = """
                                     rule target : benchmark {
                                         meta: severity = 7
                                         strings: $marker = "detector-sample"
                                         condition: $marker
                                     }
                                     """;

    public static string GetFamilyMarker(int index) =>
        string.Create(CultureInfo.InvariantCulture, $"pattern-{index:X4}-benchmark");

    public static string CreateLargeRuleSource()
    {
        var source = new StringBuilder(TargetRule);
        for (var i = 0; i < FamilyRuleCount; i++)
        {
            source.AppendLine()
                .Append(
                    CultureInfo.InvariantCulture,
                    $"rule extra_{i} {{ strings: $marker = \"{GetFamilyMarker(i)}\" condition: $marker }}");
        }

        return source.ToString();
    }

    [SuppressMessage(
        "Security",
        "S2245:Using pseudorandom number generators is security-sensitive",
        Justification = "A fixed seed produces identical synthetic payloads in the benchmark processes.")]
    [SuppressMessage(
        "Security",
        "SEC0115:Insecure random number generator",
        Justification = "A fixed seed produces identical synthetic payloads in the benchmark processes.")]
    public static byte[] CreateLargePayload()
    {
        var payload = new byte[256 * 1024];
        new Random(42).NextBytes(payload);
        return payload;
    }
}
