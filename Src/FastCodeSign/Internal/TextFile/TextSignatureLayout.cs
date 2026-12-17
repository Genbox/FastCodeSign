using Genbox.FastCodeSign.Internal.WinPe.Spc;

namespace Genbox.FastCodeSign.Internal.TextFile;

/// <summary>How a SIP lays out the signature block of a text file and what it hashes.</summary>
/// <param name="MarkerPrefix">Written between the comment and "Begin signature block" or "End signature block".</param>
/// <param name="LineLength">The Base64 characters on each line.</param>
/// <param name="SipInfo">The SpcSipInfo of the SpcIndirectDataContent.</param>
/// <param name="HashesCharCount">The digest covers the UTF-16 text followed by its length in characters as a 32-bit little-endian integer.</param>
/// <param name="LastLineMerge">A last line of at most this many Base64 characters is appended to the line before it.</param>
/// <param name="HashesBom">The digest covers the BOM.</param>
/// <param name="SupportsUtf16BigEndian">The SIP signs UTF-16 big-endian files.</param>
/// <param name="DetectsUtf8WithoutBom">
/// A file without a BOM is UTF-8 when its first 32 bytes are valid UTF-8 with non-ASCII characters, as PowerShell decides. Otherwise such files are decoded
/// with the system ANSI code page.
/// </param>
internal sealed record TextSignatureLayout(string MarkerPrefix, int LineLength, int LastLineMerge, SpcSipInfo SipInfo, bool HashesCharCount, bool HashesBom, bool SupportsUtf16BigEndian, bool DetectsUtf8WithoutBom)
{
    internal static readonly TextSignatureLayout PowerShell = new TextSignatureLayout("SIG # ", 64, 0, new SpcSipInfo(65536, SpcSipInfo.SecurityProviderGuid), false, true, false, true);

    // The Windows Script Host SIP (wshext.dll) and its subject GUIDs
    internal static readonly TextSignatureLayout VbScript = new TextSignatureLayout("", 44, 4, new SpcSipInfo(1, new Guid("1629f04e-2799-4db5-8fe5-ace10f17ebab")), true, false, true, false);
    internal static readonly TextSignatureLayout JScript = new TextSignatureLayout("", 44, 4, new SpcSipInfo(1, new Guid("06c9e010-38ce-11d4-a2a3-00104bd35090")), true, false, true, false);
}
