using System.Diagnostics;
using System.Formats.Asn1;
using System.Reflection;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Genbox.FastCodeSign.Extensions;
using Genbox.FastCodeSign.Internal.Extensions;

namespace Genbox.FastCodeSign.Internal.MachObject;

internal static class MachCmsSigner
{
    private const string CodeSigningEkuOid = "1.3.6.1.5.5.7.3.3";

    /// <summary>Signs the first CodeDirectory, and binds every CodeDirectory (the first and its alternates, in slot order) with the signed hash attributes.</summary>
    internal static SignedCms Sign(SignOptions signOptions, IReadOnlyList<(HashAlgorithmName Algorithm, byte[] Blob, byte[] Hash)> directories, Action<CmsSigner>? configureSigner)
    {
        X509Certificate2 cert = signOptions.Certificate ?? throw new InvalidOperationException("An ad hoc signature has no CMS.");

        // codesign finds no valid identity for a certificate outside its validity period, or without the code signing EKU, even one without an EKU extension
        SigningCertificate.ThrowIfNotValidNow(cert);

        if (!cert.HasExtendedKeyUsage(CodeSigningEkuOid))
            throw new InvalidOperationException("The signing certificate does not have the code signing extended key usage, which Apple requires.");

        // codesign signs the CMS with SHA-256 whatever the CodeDirectory hash is, even for a SHA-1 CodeDirectory: the CodeDirectory hash attribute carries that hash
        CmsSigner signer = new CmsSigner(SubjectIdentifierType.IssuerAndSerialNumber, cert, signOptions.PrivateKey)
        {
            DigestAlgorithm = HashAlgorithmName.SHA256.ToOid(),
            IncludeOption = X509IncludeOption.None
        };

        signer.SignedAttributes.Add(new Pkcs9SigningTime());

        // The hash of each CodeDirectory with its own algorithm, and the list of their hashes cut to 20 bytes, as codesign writes them
        AsnEncodedDataCollection hashes = [];
        foreach ((HashAlgorithmName algorithm, _, byte[] hash) in directories)
            hashes.Add(new AsnEncodedData(OidConstants.AppleHashAttrOid, EncodeSeq(algorithm.ToOidString(), hash)));

        signer.SignedAttributes.Add(new CryptographicAttributeObject(new Oid(OidConstants.AppleHashAttrOid), hashes));

        Dictionary<string, object> cdHashes = new Dictionary<string, object>(StringComparer.Ordinal) { { "cdhashes", directories.Select(x => (object)x.Hash[..20]).ToArray() } };
        signer.SignedAttributes.Add(MakeAttribute(OidConstants.ApplePListAttrOid, EncodeString(PListSerializer.Serialize(cdHashes))));

        configureSigner?.Invoke(signer);

        // Like codesign, embed the chain from the leaf up, as far as it can be built. Certificates the callback added can complete it too.
        X509Certificate2[] added = [.. signer.Certificates];
        X509Certificate2[] chain = BuildChain(cert, [.. signOptions.AdditionalCertificates ?? [], .. added]);
        signer.Certificates.Clear();
        signer.Certificates.AddRange(chain);

        foreach (X509Certificate2 certificate in added)
        {
            if (!Array.Exists(chain, x => x.RawData.AsSpan().SequenceEqual(certificate.RawData)))
                signer.Certificates.Add(certificate);
        }

        ContentInfo contentInfo = new ContentInfo(directories[0].Blob);
        SignedCms signed = new SignedCms(contentInfo, true);
        signed.ComputeSignature(signer, signOptions.Silent);

        // Note: the encoded CMS is patched after signing only to match codesign 100%, byte for byte. Neither patch is needed for a valid signature.
        // 1. codesign writes the digest AlgorithmIdentifiers, in digestAlgorithms and in the SignerInfo, with NULL parameters, and SignedCms omits them.
        //    RFC 3370 section 2.1 and RFC 5754 section 2 allow both and require verifiers to accept both, so absent parameters are not wrong, only not codesign's.
        // 2. codesign names an RSA signature sha256WithRSAEncryption (with NULL parameters), but SignedCms always writes rsaEncryption without parameters.
        //    Setting CmsSigner.SignaturePadding to Pkcs1 does not change that (tried on .NET 10). A PKCS #1 v1.5 signature has the same bytes under either name.
        //    ECDSA signatures are left as they are: SignedCms already writes ecdsa-with-SHA256 like codesign.
        // The patches are safe: the signature covers neither the digest algorithms nor the signatureAlgorithm, so only labels change, and codesign and SignedCms
        // verify both forms. Drop a patch if SignedCms ever writes that form itself. SignedCms keeps the decoded encoding when it encodes again, so the patched
        // bytes are what gets embedded.
        SignedCms encoded = new SignedCms(contentInfo, true);
        encoded.Decode(ReencodeAlgorithmIdentifiers(signed.Encode()));
        return encoded;

        static CryptographicAttributeObject MakeAttribute(string oid, byte[] derValue) => new CryptographicAttributeObject(new Oid(oid), new AsnEncodedDataCollection { new AsnEncodedData(oid, derValue) });

        static byte[] EncodeSeq(string oid, ReadOnlySpan<byte> octets)
        {
            AsnWriter w = new AsnWriter(AsnEncodingRules.DER);

            using (w.PushSequence())
            {
                w.WriteObjectIdentifier(oid);
                w.WriteOctetString(octets);
            }

            return w.Encode();
        }

        static byte[] EncodeString(ReadOnlySpan<byte> value)
        {
            AsnWriter w = new AsnWriter(AsnEncodingRules.DER);
            w.WriteOctetString(value);
            return w.Encode();
        }
    }

    /// <summary>
    /// Builds the signer's chain, leaf first, from the certificate, the given CAs and Apple's CAs, as far as it goes: codesign signs with whatever chain it
    /// finds and leaves trust to the verifier, so an untrusted, expired or incomplete chain is not an error here.
    /// </summary>
    internal static X509Certificate2[] BuildChain(X509Certificate2 certificate, IEnumerable<X509Certificate2>? additionalCertificates)
    {
        using X509Chain chain = new X509Chain();
        chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
        chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
        chain.ChainPolicy.DisableCertificateDownloads = true;
        chain.ChainPolicy.CustomTrustStore.Add(certificate); // It might be self-signed
        chain.ChainPolicy.CustomTrustStore.AddRange(AppleCertificates.Value);

        foreach (X509Certificate2 additional in additionalCertificates ?? [])
        {
            // A self-signed CA is a root the chain can end at
            if (additional.SubjectName.RawData.AsSpan().SequenceEqual(additional.IssuerName.RawData))
                chain.ChainPolicy.CustomTrustStore.Add(additional);
            else
                chain.ChainPolicy.ExtraStore.Add(additional);
        }

        chain.Build(certificate);

        X509Certificate2[] elements = [.. chain.ChainElements.Select(x => x.Certificate)];
        return elements.Length == 0 ? [certificate] : elements;
    }

    private static readonly Lazy<X509Certificate2Collection> AppleCertificates = new Lazy<X509Certificate2Collection>(() => [.. GetCerts()]);

    /// <summary>
    /// Copies ContentInfo { signedData, [0] SignedData } with each digest algorithm written with NULL parameters, and each rsaEncryption signature algorithm written as the PKCS #1 v1.5 algorithm of the signer's digest,
    /// with NULL parameters (RFC 4055 section 5), as codesign writes. SignedCms writes rsaEncryption without parameters, even when the padding is given.
    /// </summary>
    private static byte[] ReencodeAlgorithmIdentifiers(byte[] cms)
    {
        AsnReader root = new AsnReader(cms, AsnEncodingRules.DER);
        AsnReader contentInfo = root.ReadSequence();
        root.ThrowIfNotEmpty();

        AsnWriter writer = new AsnWriter(AsnEncodingRules.DER);

        using (writer.PushSequence())
        {
            writer.WriteObjectIdentifier(contentInfo.ReadObjectIdentifier());

            AsnReader explicitSignedData = contentInfo.ReadSequence(new Asn1Tag(TagClass.ContextSpecific, 0, true));
            AsnReader signedData = explicitSignedData.ReadSequence();

            using (writer.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 0, true)))
            using (writer.PushSequence())
            {
                writer.WriteEncodedValue(signedData.ReadEncodedValue().Span); // version

                AsnReader digestAlgorithms = signedData.ReadSetOf();
                using (writer.PushSetOf())
                {
                    while (digestAlgorithms.HasData)
                        WriteDigestAlgorithm(writer, digestAlgorithms.ReadEncodedValue());
                }

                // encapContentInfo and the optional certificates [0] and crls [1]
                while (!signedData.PeekTag().HasSameClassAndValue(Asn1Tag.SetOf) || !IsLastElement(signedData))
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

        // digestAlgorithms is a SET OF too, so the signerInfos are the SET OF that ends the SignedData
        static bool IsLastElement(AsnReader reader)
        {
            AsnReader copy = reader.Clone();
            copy.ReadEncodedValue();
            return !copy.HasData;
        }
    }

    /// <summary>Writes a digest AlgorithmIdentifier with NULL parameters, as codesign does, and returns its OID.</summary>
    private static string WriteDigestAlgorithm(AsnWriter writer, ReadOnlyMemory<byte> algorithm)
    {
        string oid = new AsnReader(algorithm, AsnEncodingRules.DER).ReadSequence().ReadObjectIdentifier();

        using (writer.PushSequence())
        {
            writer.WriteObjectIdentifier(oid);
            writer.WriteNull();
        }

        return oid;
    }

    // SignerInfo ::= SEQUENCE { version, sid, digestAlgorithm, signedAttrs [0] IMPLICIT OPTIONAL, signatureAlgorithm, signature, unsignedAttrs [1] IMPLICIT OPTIONAL }
    private static void WriteSignerInfo(AsnWriter writer, AsnReader signerInfo)
    {
        using (writer.PushSequence())
        {
            writer.WriteEncodedValue(signerInfo.ReadEncodedValue().Span); // version
            writer.WriteEncodedValue(signerInfo.ReadEncodedValue().Span); // sid

            string digestOid = WriteDigestAlgorithm(writer, signerInfo.ReadEncodedValue());

            if (signerInfo.PeekTag().HasSameClassAndValue(new Asn1Tag(TagClass.ContextSpecific, 0)))
                writer.WriteEncodedValue(signerInfo.ReadEncodedValue().Span);

            ReadOnlyMemory<byte> signatureAlgorithm = signerInfo.ReadEncodedValue();
            string signatureOid = new AsnReader(signatureAlgorithm, AsnEncodingRules.DER).ReadSequence().ReadObjectIdentifier();
            string? pkcs1Oid = digestOid switch
            {
                OidConstants.SHA1 => "1.2.840.113549.1.1.5", // sha1WithRSAEncryption
                OidConstants.SHA256 => "1.2.840.113549.1.1.11", // sha256WithRSAEncryption
                OidConstants.SHA384 => "1.2.840.113549.1.1.12", // sha384WithRSAEncryption
                OidConstants.SHA512 => "1.2.840.113549.1.1.13", // sha512WithRSAEncryption
                _ => null
            };

            if (signatureOid == OidConstants.RsaEncryption && pkcs1Oid != null)
            {
                using (writer.PushSequence())
                {
                    writer.WriteObjectIdentifier(pkcs1Oid);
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

    private static IEnumerable<X509Certificate2> GetCerts()
    {
        Assembly assembly = typeof(MachCmsSigner).Assembly;

        using MemoryStream memoryStream = new MemoryStream();

        foreach (string resourceName in assembly.GetManifestResourceNames())
        {
            Debug.Assert(resourceName.StartsWith("Genbox.FastCodeSign.Internal.MachObject.Certificates.", StringComparison.OrdinalIgnoreCase));

            memoryStream.SetLength(0); //Reuse the buffer
            using (Stream? manifestStream = assembly.GetManifestResourceStream(resourceName))
                manifestStream!.CopyTo(memoryStream);

            yield return X509CertificateLoader.LoadCertificate(memoryStream.ToArray());
        }
    }
}