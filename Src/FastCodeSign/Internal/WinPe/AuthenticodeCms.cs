using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;
using Genbox.FastCodeSign.Extensions;
using Genbox.FastCodeSign.Internal.Extensions;
using Genbox.FastCodeSign.Internal.WinPe.Spc;

namespace Genbox.FastCodeSign.Internal.WinPe;

/// <summary>
/// Creates the SignedData of an Authenticode signature (Docs/authenticode_pe.pdf, "Authenticode Signature Format"). Authenticode profiles PKCS #7 v1.5:
/// SignedData version 1 with the SpcIndirectDataContent directly in the content field. SignedCms writes the RFC 5652 form instead, with version 3 and the
/// content wrapped in an OCTET STRING, so the encoding is rewritten after signing.
/// </summary>
internal static class AuthenticodeCms
{
    private const AsnEncodingRules RuleSet = AsnEncodingRules.DER;
    private const string EcPublicKeyOid = "1.2.840.10045.2.1";
    private const string EcdsaWithSha1Oid = "1.2.840.10045.4.1";
    private const string EcdsaWithShaPrefix = "1.2.840.10045.4.3."; // ecdsa-with-SHA256, SHA384 and SHA512 are .2, .3 and .4

    internal static SignedCms Sign(SpcIndirectDataContent content, CmsSigner signer, bool silent) => Sign(SpcIndirectDataContent.ObjectIdentifier, content.Encode(), signer, silent);

    /// <summary>Signs <paramref name="encodedContent" />, an encoded SEQUENCE such as a catalog's certificate trust list, as the content of the given type.</summary>
    internal static SignedCms Sign(Oid contentType, byte[] encodedContent, CmsSigner signer, bool silent)
    {
        // PKCS #7 v1.5 section 9.3 and Authenticode digest the content octets of the content: the SpcIndirectDataContent without its tag and length.
        // SignedCms digests the content it is given, so give it exactly those octets.
        AsnDecoder.ReadSequence(encodedContent, RuleSet, out int contentOffset, out int contentLength, out _);
        SignedCms signed = new SignedCms(new ContentInfo(contentType, encodedContent.AsSpan(contentOffset, contentLength).ToArray()), false);
        signed.ComputeSignature(signer, silent);

        // Neither the version nor the content encoding is signed, so the signature stays valid. SignedCms reads the PKCS #7 form, digests the content
        // octets when it checks the signature, and keeps the decoded encoding when it encodes again, also after attributes are added.
        SignedCms encoded = new SignedCms();
        encoded.Decode(Reencode(signed.Encode(), encodedContent));
        return encoded;
    }

    /// <summary>
    /// Signs <paramref name="content" /> as detached id-data, as Windows signs the nested signatures of a catalog. The returned CMS has no content, so it can only
    /// be checked with the content given again.
    /// </summary>
    internal static SignedCms SignDetached(byte[] content, CmsSigner signer, bool silent)
    {
        SignedCms signed = new SignedCms(new ContentInfo(content), true);
        signed.ComputeSignature(signer, silent);

        SignedCms encoded = new SignedCms(new ContentInfo(content), true);
        encoded.Decode(Reencode(signed.Encode(), null));
        return encoded;
    }

    /// <summary>
    /// Creates a signer with the signed attributes Windows (SignerSignEx3) writes in Authenticode: SpcSpOpusInfo always, and SpcStatementType only for a certificate
    /// with the code signing EKU, not for one without an EKU extension or with other EKUs.
    /// </summary>
    internal static CmsSigner CreateSigner(SignOptions signOptions)
    {
        X509Certificate2 certificate = signOptions.Certificate ?? throw new NotSupportedException("Ad hoc signing, without a certificate, is only for Mach-O files and bundles.");
        SigningCertificate.ThrowIfNotValidNow(certificate);

        CmsSigner signer = new CmsSigner(SubjectIdentifierType.IssuerAndSerialNumber, certificate, signOptions.PrivateKey)
        {
            DigestAlgorithm = signOptions.HashAlgorithm.ToOid()
        };

        if (signOptions.AdditionalCertificates != null)
            signer.Certificates.AddRange(signOptions.AdditionalCertificates.ToArray());

        SpcSpOpusInfo oi = SpcSpOpusInfo.Create(signOptions.Description, signOptions.DescriptionUrl?.OriginalString);
        signer.SignedAttributes.Add(new AsnEncodedData(SpcSpOpusInfo.ObjectIdentifier, oi.Encode()));

        if (certificate.HasExtendedKeyUsage(OidConstants.CodeSigningEku))
        {
            SpcStatementType st = new SpcStatementType([new Oid(OidConstants.MsKeyPurpose, "SPC_INDIVIDUAL_SP_KEY_PURPOSE_OBJID")]);
            signer.SignedAttributes.Add(new AsnEncodedData(SpcStatementType.ObjectIdentifier, st.Encode()));
        }

        return signer;
    }

    /// <summary>
    /// Copies ContentInfo { signedData, [0] SignedData } with version 1, the content directly in the content field, and NULL parameters for rsaEncryption
    /// signature algorithms: SignedCms omits them, but RFC 3370 section 3.2 requires NULL, as Windows writes. The digest algorithms, in digestAlgorithms and in
    /// the SignerInfo, get NULL parameters too, only to match Windows 100%: RFC 3370 section 2.1 and RFC 5754 section 2 allow them absent, as SignedCms writes
    /// them, and require verifiers to accept both. The signature covers neither, so it stays valid.
    /// </summary>
    private static byte[] Reencode(byte[] cms, byte[]? encodedContent)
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
                signedData.ReadInteger();
                writer.WriteInteger(1); // Docs/authenticode_pe.pdf, "version: This field must be set to 1"
                AsnReader digestAlgorithms = signedData.ReadSetOf();

                using (writer.PushSetOf())
                {
                    while (digestAlgorithms.HasData)
                        WriteDigestAlgorithm(writer, digestAlgorithms.ReadEncodedValue());
                }

                // EncapsulatedContentInfo ::= SEQUENCE { contentType, content [0] EXPLICIT }
                AsnReader encapsulated = signedData.ReadSequence();

                using (writer.PushSequence())
                {
                    writer.WriteObjectIdentifier(encapsulated.ReadObjectIdentifier());

                    // A detached signature has no content
                    if (encodedContent != null)
                    {
                        using (writer.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 0, true)))
                            writer.WriteEncodedValue(encodedContent);
                    }
                }

                // The optional certificates [0] and crls [1]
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

    /// <summary>
    /// Leaves out unsignedAttrs sets left empty after their last attribute was removed. SignedCms writes them as an empty [1], which DER allows,
    /// but Windows omits the field, as signtool remove /u leaves it.
    /// </summary>
    internal static SignedCms RemoveEmptyUnsignedAttributes(SignedCms signedCms)
    {
        AsnReader root = new AsnReader(signedCms.Encode(), RuleSet);
        AsnReader contentInfo = root.ReadSequence();
        root.ThrowIfNotEmpty();

        AsnWriter writer = new AsnWriter(RuleSet);

        using (writer.PushSequence())
        {
            writer.WriteObjectIdentifier(contentInfo.ReadObjectIdentifier());

            AsnReader signedData = contentInfo.ReadSequence(new Asn1Tag(TagClass.ContextSpecific, 0, true)).ReadSequence();

            using (writer.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 0, true)))
            using (writer.PushSequence())
            {
                // version, digestAlgorithms, encapContentInfo, and the optional certificates [0] and crls [1]
                writer.WriteEncodedValue(signedData.ReadEncodedValue().Span);
                writer.WriteEncodedValue(signedData.ReadEncodedValue().Span);
                writer.WriteEncodedValue(signedData.ReadEncodedValue().Span);

                while (!signedData.PeekTag().HasSameClassAndValue(Asn1Tag.SetOf))
                    writer.WriteEncodedValue(signedData.ReadEncodedValue().Span);

                AsnReader signerInfos = signedData.ReadSetOf();

                using (writer.PushSetOf())
                {
                    while (signerInfos.HasData)
                    {
                        AsnReader signerInfo = signerInfos.ReadSequence();

                        using (writer.PushSequence())
                        {
                            while (signerInfo.HasData)
                            {
                                ReadOnlyMemory<byte> field = signerInfo.ReadEncodedValue();

                                // The empty [1] is the two bytes A1 00
                                if (!signerInfo.HasData && field.Length == 2 && field.Span[0] == 0xA1)
                                    continue;

                                writer.WriteEncodedValue(field.Span);
                            }
                        }
                    }
                }

                signedData.ThrowIfNotEmpty();
            }
        }

        SignedCms result = new SignedCms();
        result.Decode(writer.Encode());
        return result;
    }

    /// <summary>Writes a digest AlgorithmIdentifier with NULL parameters, as Windows does.</summary>
    private static void WriteDigestAlgorithm(AsnWriter writer, ReadOnlyMemory<byte> algorithm)
    {
        using (writer.PushSequence())
        {
            writer.WriteObjectIdentifier(new AsnReader(algorithm, RuleSet).ReadSequence().ReadObjectIdentifier());
            writer.WriteNull();
        }
    }

    // SignerInfo ::= SEQUENCE { version, sid, digestAlgorithm, signedAttrs [0] IMPLICIT OPTIONAL, signatureAlgorithm, signature, unsignedAttrs [1] IMPLICIT OPTIONAL }
    private static void WriteSignerInfo(AsnWriter writer, AsnReader signerInfo)
    {
        using (writer.PushSequence())
        {
            writer.WriteEncodedValue(signerInfo.ReadEncodedValue().Span); // version
            writer.WriteEncodedValue(signerInfo.ReadEncodedValue().Span); // sid
            WriteDigestAlgorithm(writer, signerInfo.ReadEncodedValue());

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
            else if (oid == EcdsaWithSha1Oid || oid.StartsWith(EcdsaWithShaPrefix, StringComparison.Ordinal))
            {
                // Windows names an ECDSA signature by the key type, id-ecPublicKey with NULL parameters, where RFC 5753 names the ecdsa-with-SHA* algorithm with
                // absent parameters. Verifiers take the hash from the digest algorithm either way. Mach-O signatures keep the RFC form, which codesign writes.
                using (writer.PushSequence())
                {
                    writer.WriteObjectIdentifier(EcPublicKeyOid);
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