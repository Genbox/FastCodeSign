using System.Formats.Asn1;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;

namespace Genbox.FastCodeSign.Internal.WinPe.Spc;

/// <summary>
/// SpcSpOpusInfo is identified by SPC_SP_OPUS_INFO_OBJID (1.3.6.1.4.1.311.2.1.12) and is defined as follows:
/// <![CDATA[
///        SpcSpOpusInfo ::= SEQUENCE {
///         programName             [0] EXPLICIT SpcString OPTIONAL,
///         moreInfo                [1] EXPLICIT SpcLink OPTIONAL,
///     } --#public--
/// ]]>
/// </summary>
/// <param name="ProgramName">If publisher chooses not to specify a description, the SpcString structure contains a zerolength program name.</param>
/// <param name="MoreInfo">This field is set to an SPCLink structure that contains a URL for a Web site with more information about the signer. The URL is an ASCII string.</param>
[StructLayout(LayoutKind.Auto)]
internal readonly record struct SpcSpOpusInfo(SpcString? ProgramName, SpcLink? MoreInfo)
{
    internal static readonly Oid ObjectIdentifier = new Oid("1.3.6.1.4.1.311.2.1.12", "SPC_SP_OPUS_INFO_OBJID");
    private const AsnEncodingRules RuleSet = AsnEncodingRules.DER;

    /// <summary>Like signtool /d and /du: the description as a Unicode SpcString and the URL as the url choice of SpcLink, an IA5String.</summary>
    internal static SpcSpOpusInfo Create(string? description, string? url)
    {
        if (url == null)
            return new SpcSpOpusInfo(description == null ? null : new SpcString(Unicode: description), null);

        // SignerSignEx3 refuses a URL that is not 7-bit ASCII (CRYPT_E_INVALID_IA5_STRING)
        if (!Ascii.IsValid(url))
            throw new ArgumentException("The description URL must be ASCII.", nameof(url));

        // SignerSignEx3 writes a URL of odd length with a space after it, so match it
        if (url.Length % 2 != 0)
            url += " ";

        return new SpcSpOpusInfo(description == null ? null : new SpcString(Unicode: description), new SpcLink(Url: url));
    }

    internal byte[] Encode()
    {
        AsnWriter writer = new AsnWriter(RuleSet);

        using (writer.PushSequence())
        {
            if (ProgramName != null)
            {
                using (writer.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 0, true)))
                    writer.WriteEncodedValue(ProgramName.Value.Encode());
            }

            if (MoreInfo != null)
            {
                using (writer.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 1, true)))
                    writer.WriteEncodedValue(MoreInfo.Value.Encode());
            }
        }

        return writer.Encode();
    }
}