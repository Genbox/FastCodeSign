using System.Formats.Asn1;
using Genbox.FastCodeSign.Abstracts;
using Genbox.FastCodeSign.Misc;

namespace Genbox.FastCodeSign.Internal.Catalog;

/// <summary>
/// A catalog file is a PKCS #7 ContentInfo { signedData, SignedData } whose content is a certificate trust list (CTL) of file hashes. Signing it adds a signer to the
/// SignedData itself, so the whole file is the signature.
/// </summary>
internal sealed class CatalogContext : IContext
{
    private const AsnEncodingRules RuleSet = AsnEncodingRules.DER;
    private const string SignedDataOid = "1.2.840.113549.1.7.2";

    /// <summary>The offset of the encoded CTL, with its tag and length.</summary>
    internal required int CtlOffset { get; init; }

    internal required int CtlLength { get; init; }

    /// <summary>The offset of the content octets of the CTL, without its tag and length, which the primary signature digests.</summary>
    internal required int ContentOffset { get; init; }

    internal required int ContentLength { get; init; }

    public required bool IsSigned { get; init; }

    internal static bool IsCatalog(ReadOnlySpan<byte> data)
    {
        try
        {
            Create(data);
            return true;
        }
        catch (InvalidFileException)
        {
            return false;
        }
    }

    internal static CatalogContext Create(ReadOnlySpan<byte> data)
    {
        try
        {
            // ContentInfo ::= SEQUENCE { contentType, content [0] EXPLICIT SignedData }, with nothing after it
            AsnDecoder.ReadSequence(data, RuleSet, out int offset, out int length, out int consumed);
            if (consumed != data.Length)
                throw new InvalidFileException("The catalog has data after its ContentInfo.");

            int end = offset + length;
            if (AsnDecoder.ReadObjectIdentifier(data[offset..end], RuleSet, out consumed) != SignedDataOid)
                throw new InvalidFileException("The catalog is not PKCS #7 SignedData.");

            offset += consumed;
            AsnDecoder.ReadSequence(data[offset..end], RuleSet, out int explicitOffset, out int explicitLength, out _, new Asn1Tag(TagClass.ContextSpecific, 0, true));
            offset += explicitOffset;
            end = offset + explicitLength;

            // SignedData ::= SEQUENCE { version, digestAlgorithms, contentInfo, certificates [0] OPTIONAL, crls [1] OPTIONAL, signerInfos }
            AsnDecoder.ReadSequence(data[offset..end], RuleSet, out int signedDataOffset, out int signedDataLength, out _);
            offset += signedDataOffset;
            end = offset + signedDataLength;

            AsnDecoder.ReadEncodedValue(data[offset..end], RuleSet, out _, out _, out consumed); // version
            offset += consumed;
            AsnDecoder.ReadEncodedValue(data[offset..end], RuleSet, out _, out _, out consumed); // digestAlgorithms
            offset += consumed;

            // ContentInfo ::= SEQUENCE { contentType szOID_CTL, content [0] EXPLICIT CertificateTrustList }
            AsnDecoder.ReadSequence(data[offset..end], RuleSet, out int encapOffset, out int encapLength, out consumed);
            ReadOnlySpan<byte> encap = data.Slice(offset + encapOffset, encapLength);
            int encapStart = offset + encapOffset;
            offset += consumed;

            if (AsnDecoder.ReadObjectIdentifier(encap, RuleSet, out int oidLength) != OidConstants.CertificateTrustList)
                throw new InvalidFileException("The catalog does not contain a certificate trust list.");

            AsnDecoder.ReadSequence(encap[oidLength..], RuleSet, out int ctlExplicitOffset, out int ctlExplicitLength, out int ctlExplicitConsumed, new Asn1Tag(TagClass.ContextSpecific, 0, true));
            if (oidLength + ctlExplicitConsumed != encap.Length)
                throw new InvalidFileException("The catalog content info has data after its content.");

            int ctlOffset = encapStart + oidLength + ctlExplicitOffset;
            AsnDecoder.ReadSequence(data.Slice(ctlOffset, ctlExplicitLength), RuleSet, out int contentOffset, out int contentLength, out consumed);
            if (consumed != ctlExplicitLength)
                throw new InvalidFileException("The catalog content has data after its certificate trust list.");

            // The optional certificates [0] and crls [1]
            while (true)
            {
                ReadOnlySpan<byte> rest = data[offset..end];
                Asn1Tag tag = Asn1Tag.Decode(rest, out _);
                AsnDecoder.ReadEncodedValue(rest, RuleSet, out _, out int valueLength, out consumed);

                if (tag.HasSameClassAndValue(Asn1Tag.SetOf))
                {
                    if (offset + consumed != end)
                        throw new InvalidFileException("The catalog SignedData has data after its signer infos.");

                    return new CatalogContext
                    {
                        CtlOffset = ctlOffset,
                        CtlLength = ctlExplicitLength,
                        ContentOffset = ctlOffset + contentOffset,
                        ContentLength = contentLength,
                        IsSigned = valueLength > 0
                    };
                }

                if (tag.TagClass != TagClass.ContextSpecific || tag.TagValue > 1)
                    throw new InvalidFileException("The catalog SignedData is malformed.");

                offset += consumed;
            }
        }
        catch (Exception ex) when (ex is AsnContentException or ArgumentOutOfRangeException)
        {
            throw new InvalidFileException("The catalog is not valid DER.", ex);
        }
    }

    /// <summary>Encodes the catalog without signers, as makecat writes it: no digest algorithms, certificates or signer infos.</summary>
    internal static byte[] EncodeUnsigned(ReadOnlySpan<byte> ctl)
    {
        AsnWriter writer = new AsnWriter(RuleSet);

        using (writer.PushSequence())
        {
            writer.WriteObjectIdentifier(SignedDataOid);

            using (writer.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 0, true)))
            using (writer.PushSequence())
            {
                writer.WriteInteger(1);
                writer.PushSetOf().Dispose();

                using (writer.PushSequence())
                {
                    writer.WriteObjectIdentifier(OidConstants.CertificateTrustList);

                    using (writer.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 0, true)))
                        writer.WriteEncodedValue(ctl);
                }

                writer.PushSetOf().Dispose();
            }
        }

        return writer.Encode();
    }
}
