using System.IO;
using System.IO.Compression;
using System.Text;

namespace AdaskoTheBeAsT.YaraX.Interop.IntegrationTest.Support;

internal static class ForgeArchiveHelper
{
    public static byte[] CreateYaraForgeZip(
        string entryPath,
        string ruleText)
    {
        using var ms = new MemoryStream();
        using (var archive = new ZipArchive(ms, ZipArchiveMode.Create, leaveOpen: true))
        {
            var entry = archive.CreateEntry(entryPath);
            using var writer = new StreamWriter(
                entry.Open(),
                new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
            writer.Write(ruleText);
        }

        return ms.ToArray();
    }
}
