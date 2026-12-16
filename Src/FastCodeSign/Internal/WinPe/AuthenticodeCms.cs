using System.Formats.Asn1;
using System.Security.Cryptography.Pkcs;
using Genbox.FastCodeSign.Internal.WinPe.Spc;

namespace Genbox.FastCodeSign.Internal.WinPe;

/// <summary>Creates the SignedData of an Authenticode signature (Docs/authenticode_pe.pdf, "Authenticode Signature Format").</summary>
internal static class AuthenticodeCms
{
    private const AsnEncodingRules RuleSet = AsnEncodingRules.DER;

    internal static SignedCms Sign(SpcIndirectDataContent content, CmsSigner signer, bool silent)
    {
        SignedCms signed = new SignedCms(new ContentInfo(SpcIndirectDataContent.ObjectIdentifier, content.Encode()), false);
        signed.ComputeSignature(signer, silent);

        // SignedCms omits the parameters of rsaEncryption, but RFC 3370 section 3.2 requires NULL, as Windows writes.
        // The signature algorithm is outside the signed attributes, so the signature stays valid. SignedCms keeps a decoded encoding when it encodes again.
        SignedCms encoded = new SignedCms();
        encoded.Decode(Reencode(signed.Encode()));
        return encoded;
    }

    /// <summary>Copies ContentInfo { signedData, [0] SignedData } and writes NULL parameters for rsaEncryption signature algorithms.</summary>
    private static byte[] Reencode(byte[] cms)
    {
        AsnReader root = new AsnReader(cms, RuleSet);
        AsnReader contentInfo = root.ReadSequence();
        root.ThrowIfNotEmpty();

        AsnWriter writer = new AsnWriter(RuleSet);

        using (writer.PushSequence())
        {
            writer.WriteObjectIdentifier(contentInfo.ReadObjectIdentifier());

            AsnReader explicitSignedData = contentInfo.ReadSequence(new Asn1Tag(TagClass.ContextSpecific, 0, true));
            AsnReader signedData = explicitSignedData.ReadSequence();

            using (writer.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 0, true)))
            using (writer.PushSequence())
            {
                writer.WriteEncodedValue(signedData.ReadEncodedValue().Span); // version
                writer.WriteEncodedValue(signedData.ReadEncodedValue().Span); // digestAlgorithms, a SET OF like signerInfos

                // encapContentInfo, then the optional certificates [0] and crls [1]
                while (!signedData.PeekTag().HasSameClassAndValue(Asn1Tag.SetOf))
                    writer.WriteEncodedValue(signedData.ReadEncodedValue().Span);

                AsnReader signerInfos = signedData.ReadSetOf();

                using (writer.PushSetOf())
                {
                    while (signerInfos.HasData)
                        WriteSignerInfo(writer, signerInfos.ReadSequence());
                }

                signedData.ThrowIfNotEmpty();
            }
        }

        return writer.Encode();
    }

    // SignerInfo ::= SEQUENCE { version, sid, digestAlgorithm, signedAttrs [0] IMPLICIT OPTIONAL, signatureAlgorithm, signature, unsignedAttrs [1] IMPLICIT OPTIONAL }
    private static void WriteSignerInfo(AsnWriter writer, AsnReader signerInfo)
    {
        using (writer.PushSequence())
        {
            writer.WriteEncodedValue(signerInfo.ReadEncodedValue().Span); // version
            writer.WriteEncodedValue(signerInfo.ReadEncodedValue().Span); // sid
            writer.WriteEncodedValue(signerInfo.ReadEncodedValue().Span); // digestAlgorithm

            if (signerInfo.PeekTag().HasSameClassAndValue(new Asn1Tag(TagClass.ContextSpecific, 0)))
                writer.WriteEncodedValue(signerInfo.ReadEncodedValue().Span);

            ReadOnlyMemory<byte> signatureAlgorithm = signerInfo.ReadEncodedValue();
            AsnReader algorithm = new AsnReader(signatureAlgorithm, RuleSet).ReadSequence();
            string oid = algorithm.ReadObjectIdentifier();

            if (oid == OidConstants.RsaEncryption && !algorithm.HasData)
            {
                using (writer.PushSequence())
                {
                    writer.WriteObjectIdentifier(oid);
                    writer.WriteNull();
                }
            }
            else
                writer.WriteEncodedValue(signatureAlgorithm.Span);

            // signature and unsignedAttrs
            while (signerInfo.HasData)
                writer.WriteEncodedValue(signerInfo.ReadEncodedValue().Span);
        }
    }
}
