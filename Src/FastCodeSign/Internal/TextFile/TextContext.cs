using System.Text;
using System.Text.Unicode;
using Genbox.FastCodeSign.Abstracts;

namespace Genbox.FastCodeSign.Internal.TextFile;

internal sealed class TextContext : IContext
{
    private const string MagicHeader = "Begin signature block";
    private const string MagicFooter = "End signature block";
    internal const string NewLine = "\r\n";
    private static readonly UTF8Encoding Utf8Encoding = new UTF8Encoding(false, true);
    internal required int HeaderIdx { get; init; }
    internal required byte[] HeaderSig { get; init; }
    internal required int FooterIdx { get; init; }
    internal required byte[] FooterSig { get; init; }
    internal required Encoding Encoding { get; init; }

    /// <summary>True when Windows decodes the file with the system ANSI code page, which is not known to us.</summary>
    internal bool UsesAnsiCodePage { get; init; }

    public required bool IsSigned { get; init; }

    public static TextContext Create(ReadOnlySpan<byte> data, string commentStart, string commentEnd, Encoding? encoding, TextSignatureLayout layout)
    {
        bool usesAnsiCodePage = false;

        if (encoding == null)
        {
            encoding = DetectEncoding(data);

            if (encoding == null)
            {
                //Without a BOM, PowerShell only decodes the file as UTF-8 when the first 32 bytes are valid UTF-8 and contain non-ASCII characters.
                //Otherwise, it decodes the file with the system ANSI code page. Both are ASCII compatible, so we use UTF-8 (throws on invalid bytes) to find the signature.
                ReadOnlySpan<byte> prefix = data[..Math.Min(data.Length, 32)];
                usesAnsiCodePage = !layout.DetectsUtf8WithoutBom || !prefix.ContainsAnyExceptInRange((byte)0, (byte)0x7F) || !Utf8.IsValid(prefix);
                encoding = Utf8Encoding;
            }
        }

        Span<byte> buffer = stackalloc byte[150];

        //We include newlines to be strict in the format
        int headerWritten = encoding.GetBytes(NewLine + commentStart + layout.MarkerPrefix + MagicHeader + commentEnd + NewLine, buffer);
        byte[] header = buffer[..headerWritten].ToArray();

        int footerWritten = encoding.GetBytes(NewLine + commentStart + layout.MarkerPrefix + MagicFooter + commentEnd + NewLine, buffer);
        byte[] footer = buffer[..footerWritten].ToArray();

        //When Windows append the signature, they include a newline before/after the signature.
        //We set the being/end pointer to encase the entire signature, including newlines.
        //This is so that we are strict in our handling of the signature (avoids security issues).
        //As a bonus, RemoveSignature() can just remove the blob with no extra logic.
        //
        //Example of signature:

        //Write-Host "Hello world"
        //[begin]
        //# SIG # Begin signature block
        //# MIIG6QYJKoZIhvcNAQcCoIIG2jCCBtYCAQExDjAMBggqhkiG9w0CBQUAMGgGCisG
        //# pdcP2mPWgcj5SrZxJ+LXCuh5yw/hpngCNRc4eiC6oYvPWLL7VWh1sAxxKEl4
        //# SIG # End signature block
        //[emd]

        int headerIdx = data.IndexOf(header);
        int footerIdx = -1;

        //Look for footerIdx AFTER headerIdx (avoids signature confusion and helps perf)
        //We also take the LAST index to prevent signature confusion (duplicate end markers)
        if (headerIdx >= 0)
            footerIdx = data[headerIdx..].LastIndexOf(footer);

        if (footerIdx >= 0)
        {
            footerIdx += headerIdx; //Convert end index to absolute index
            footerIdx += footerWritten; //Move index to after signature
        }

        bool isSigned = headerIdx != -1 && footerIdx != -1;

        if (isSigned)
        {
            //We expect <start-comment><base64><end-comment><newline>
            // - <base64> must be at least 4 chars long
            // - <newline> must be at least 2 chars long
            int minSize = commentStart.Length + 4 + commentEnd.Length + 2;

            if (Equals(encoding, Encoding.Unicode) || Equals(encoding, Encoding.BigEndianUnicode))
                minSize *= 2;

            if (footerIdx - headerIdx < minSize)
                throw new InvalidDataException("The signature length is too small.");

            //There must not be anything after the signature
            if (data.Length - footerIdx != 0)
                throw new InvalidDataException("There is data after the signature.");
        }

        return new TextContext
        {
            IsSigned = isSigned,
            HeaderIdx = headerIdx,
            HeaderSig = header,
            FooterIdx = footerIdx,
            FooterSig = footer,
            Encoding = encoding,
            UsesAnsiCodePage = usesAnsiCodePage
        };
    }
}