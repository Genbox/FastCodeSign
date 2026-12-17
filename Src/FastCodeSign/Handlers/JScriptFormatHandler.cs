using System.Text;
using Genbox.FastCodeSign.Internal.TextFile;

namespace Genbox.FastCodeSign.Handlers;

/// <summary>
/// Supports Windows Script Host JScript files (js), as the WSH SIP (wshext.dll) signs them
/// </summary>
/// <param name="encoding">The encoding of the file. If null, a BOM selects it, and files without one must be ASCII.</param>
public sealed class JScriptFormatHandler(Encoding? encoding = null) : TextFormatHandler("// SIG // ", "", encoding, TextSignatureLayout.JScript)
{
    public override int MinValidSize => 1; //Windows refuses to sign an empty file
    public override string[] ValidExt => ["js"];
    public override bool IsValidHeader(ReadOnlySpan<byte> data) => true;
}
