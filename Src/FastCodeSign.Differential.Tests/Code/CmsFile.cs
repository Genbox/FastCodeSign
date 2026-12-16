using System.Text;
using static System.Buffers.Binary.BinaryPrimitives;

namespace Genbox.FastCodeSign.Differential.Tests.Code;

/// <summary>Reads and replaces the CMS of a signed PE file or script, so tests can change the signature and put it back in a well-formed file.</summary>
internal static class CmsFile
{
    private const string BlockBegin = "SIG # Begin signature block";
    private const string BlockEnd = "SIG # End signature block";

    internal static bool IsPe(string extension) => extension is ".dll" or ".exe" or ".sys" or ".efi" or ".ocx" or ".cpl" or ".scr" or ".drv" or ".ax" or ".mui" or ".mun" or ".winmd";

    internal static byte[] GetCms(byte[] file, string extension)
    {
        if (IsPe(extension))
            return PeLayout.Read(file).GetFirstCms(file);

        (Encoding encoding, int bom) = DetectEncoding(file);
        string text = encoding.GetString(file, bom, file.Length - bom);
        (int first, int end, _, _, _) = FindBlock(text);

        StringBuilder base64 = new StringBuilder();
        foreach (string line in text[first..end].Split('\n'))
            base64.Append(line.Trim().TrimStart('#', '<', '!', '-').TrimEnd('>', '-').Trim());

        return Convert.FromBase64String(base64.ToString());
    }

    /// <summary>Puts <paramref name="cms" /> in place of the file's signature, in the same layout as the signer wrote it.</summary>
    internal static byte[] ReplaceCms(byte[] file, string extension, byte[] cms)
    {
        if (IsPe(extension))
        {
            // WIN_CERTIFICATE { dwLength, wRevision, wCertificateType, bCertificate } padded to 8 bytes, with dwLength covering the padding
            PeLayout layout = PeLayout.Read(file);
            int length = (8 + cms.Length + 7) & ~7;
            byte[] result = new byte[layout.CertTableOffset + length];
            file.AsSpan(0, (int)layout.CertTableOffset + 8).CopyTo(result);
            WriteUInt32LittleEndian(result.AsSpan((int)layout.CertTableOffset), (uint)length);
            cms.CopyTo(result.AsSpan((int)layout.CertTableOffset + 8));
            WriteUInt32LittleEndian(result.AsSpan(layout.SecurityDirectoryOffset + 4), (uint)length);
            return result;
        }

        (Encoding encoding, int bom) = DetectEncoding(file);
        string text = encoding.GetString(file, bom, file.Length - bom);
        (int first, int end, string prefix, string suffix, string newline) = FindBlock(text);

        string base64 = Convert.ToBase64String(cms);
        StringBuilder lines = new StringBuilder();
        for (int i = 0; i < base64.Length; i += 64)
            lines.Append(prefix).Append(base64.AsSpan(i, Math.Min(64, base64.Length - i))).Append(suffix).Append(newline);

        return [.. file.AsSpan(0, bom), .. encoding.GetBytes(text[..first] + lines + text[end..])];
    }

    /// <summary>Finds the Base64 lines of the signature block: from the start of the first line to the start of the end marker line, and the decoration of a line.</summary>
    private static (int First, int End, string Prefix, string Suffix, string Newline) FindBlock(string text)
    {
        int begin = text.IndexOf(BlockBegin, StringComparison.Ordinal);
        int endMarker = text.IndexOf(BlockEnd, begin + 1, StringComparison.Ordinal);
        if (begin < 0 || endMarker < 0)
            throw new InvalidDataException("No signature block found.");

        int first = text.IndexOf('\n', begin) + 1;
        int end = text.LastIndexOf('\n', endMarker) + 1;

        // Script lines are "# <base64>", XML lines are "<!-- <base64> -->"
        string line = text[first..text.IndexOf('\n', first)];
        string newline = line.EndsWith('\r') ? "\r\n" : "\n";
        line = line.TrimEnd('\r');
        int start = line.AsSpan().IndexOfAnyExcept(" #<!-");
        int stop = line.TrimEnd(" ->".ToCharArray()).Length;
        return (first, end, line[..start], line[stop..], newline);
    }

    private static (Encoding Encoding, int Bom) DetectEncoding(byte[] data) => data switch
    {
        [0xFF, 0xFE, ..] => (Encoding.Unicode, 2),
        [0xEF, 0xBB, 0xBF, ..] => (Encoding.UTF8, 3),
        _ => (Encoding.Latin1, 0)
    };
}
