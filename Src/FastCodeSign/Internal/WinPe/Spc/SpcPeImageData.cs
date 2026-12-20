using System.Formats.Asn1;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using Genbox.FastCodeSign.Internal.WinPe.Enums;

namespace Genbox.FastCodeSign.Internal.WinPe.Spc;

/// <summary>
///     <![CDATA[
/// SpcPeImageData ::= SEQUENCE {
///     flags    SpcPeImageFlags DEFAULT { includeResources },
///     file     SpcLink
/// } --#public--
/// 
/// SpcPeImageFlags ::= BIT STRING {
///     includeResources            (0),
///     includeDebugInfo            (1),
///     includeImportAddressTable   (2)
/// }
/// ]]>
/// </summary>
/// <param name="Flags">This field specifies which portions of the Windows PE file are hashed. Although flags is always present, it is ignored when calculating the file hash for both signing and verification purposes.</param>
/// <param name="File">This field is always set to an SPCLink structure, even though the ASN.1 definitions designate file as optional.</param>
[StructLayout(LayoutKind.Auto)]
internal readonly record struct SpcPeImageData(SpcPeImageFlags Flags, SpcLink File)
{
    private const AsnEncodingRules RuleSet = AsnEncodingRules.DER;
    internal static readonly Oid ObjectIdentifier = new Oid("1.3.6.1.4.1.311.2.1.15", "SPC_PE_IMAGE_DATAOBJ");

    /// <summary>Reads the SpcLink of an encoded SpcPeImageData, whose flags are ignored.</summary>
    internal static SpcLink DecodeFile(ReadOnlySpan<byte> encoded)
    {
        AsnReader reader = new AsnReader(encoded.ToArray(), RuleSet).ReadSequence();

        if (reader.HasData && reader.PeekTag().HasSameClassAndValue(Asn1Tag.PrimitiveBitString))
            reader.ReadEncodedValue();

        AsnReader file = reader.ReadSequence(new Asn1Tag(TagClass.ContextSpecific, 0, true));
        SpcLink link = SpcLink.Decode(file.ReadEncodedValue().Span);
        file.ThrowIfNotEmpty();
        reader.ThrowIfNotEmpty();
        return link;
    }

    internal byte[] Encode()
    {
        AsnWriter writer = new AsnWriter(RuleSet);

        using (writer.PushSequence())
        {
            // A named bit list: DER removes trailing zero bits, so no flags encode as an empty BIT STRING (03 01 00)
            writer.WriteNamedBitList(Flags);

            using (writer.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 0, true)))
                writer.WriteEncodedValue(File.Encode());
        }

        return writer.Encode();
    }
}