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

    internal static SignedCms Sign(SignOptions signOptions, byte[] directory, byte[] cdHash, Action<CmsSigner>? configureSigner)
    {
        HashAlgorithmName hashAlgo = signOptions.HashAlgorithm;
        X509Certificate2 cert = signOptions.Certificate;

        // codesign finds no valid identity for a certificate outside its validity period, so it does not sign with it
        DateTime now = DateTime.UtcNow;
        if (now < cert.NotBefore.ToUniversalTime() || now > cert.NotAfter.ToUniversalTime())
            throw new InvalidOperationException($"The signing certificate is valid from {cert.NotBefore:O} to {cert.NotAfter:O}, so it cannot sign now.");

        // Nor for a certificate without the code signing EKU, even one without an EKU extension
        if (!cert.HasExtendedKeyUsage(CodeSigningEkuOid))
            throw new InvalidOperationException("The signing certificate does not have the code signing extended key usage, which Apple requires.");

        // codesign signs the CMS with SHA-256 whatever the CodeDirectory hash is, even for a SHA-1 CodeDirectory: the CodeDirectory hash attribute carries that hash
        CmsSigner signer = new CmsSigner(SubjectIdentifierType.IssuerAndSerialNumber, cert, signOptions.PrivateKey)
        {
            DigestAlgorithm = HashAlgorithmName.SHA256.ToOid(),
            IncludeOption = X509IncludeOption.None
        };

        signer.SignedAttributes.Add(new Pkcs9SigningTime());

        signer.SignedAttributes.Add(MakeAttribute(OidConstants.AppleHashAttrOid,
            EncodeSeq(hashAlgo.ToOidString(), cdHash)));

        signer.SignedAttributes.Add(MakeAttribute(OidConstants.ApplePListAttrOid,
            EncodeString(Encoding.UTF8.GetBytes($"""
                                                 <?xml version="1.0" encoding="UTF-8"?>
                                                 <!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
                                                 <plist version="1.0">
                                                 <dict>
                                                     <key>cdhashes</key>
                                                     <array>
                                                         <data>
                                                         {Convert.ToBase64String(cdHash.AsSpan(0, 20))}
                                                         </data>
                                                     </array>
                                                 </dict>
                                                 </plist>

                                                 """.Replace("    ", "\t", StringComparison.Ordinal).ReplaceLineEndings("\n")))));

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

        ContentInfo contentInfo = new ContentInfo(directory);
        SignedCms signed = new SignedCms(contentInfo, true);
        signed.ComputeSignature(signer, signOptions.Silent);

        // Note: the encoded CMS is patched after signing, to match codesign. codesign names an RSA signature sha256WithRSAEncryption (with NULL parameters),
        // but SignedCms always writes rsaEncryption without parameters. Setting CmsSigner.SignaturePadding to Pkcs1 does not change that (tried on .NET 10).
        // The patch is safe: a SignerInfo's signatureAlgorithm is not covered by its signature, and a PKCS #1 v1.5 signature has the same bytes under either
        // name, so only the label changes. codesign and SignedCms verify both forms. ECDSA signatures are left as they are: SignedCms already writes
        // ecdsa-with-SHA256 like codesign. Drop the patch if SignedCms ever writes the hash-specific RSA identifier itself.
        // SignedCms keeps the decoded encoding when it encodes again, so the patched bytes are what gets embedded.
        SignedCms encoded = new SignedCms(contentInfo, true);
        encoded.Decode(ReencodeRsaSignatureAlgorithms(signed.Encode()));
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
    /// Copies ContentInfo { signedData, [0] SignedData } with each rsaEncryption signature algorithm written as the PKCS #1 v1.5 algorithm of the signer's digest,
    /// with NULL parameters (RFC 4055 section 5), as codesign writes. SignedCms writes rsaEncryption without parameters, even when the padding is given.
    /// </summary>
    private static byte[] ReencodeRsaSignatureAlgorithms(byte[] cms)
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
                // version, digestAlgorithms, encapContentInfo and the optional certificates [0] and crls [1]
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

    // SignerInfo ::= SEQUENCE { version, sid, digestAlgorithm, signedAttrs [0] IMPLICIT OPTIONAL, signatureAlgorithm, signature, unsignedAttrs [1] IMPLICIT OPTIONAL }
    private static void WriteSignerInfo(AsnWriter writer, AsnReader signerInfo)
    {
        using (writer.PushSequence())
        {
            writer.WriteEncodedValue(signerInfo.ReadEncodedValue().Span); // version
            writer.WriteEncodedValue(signerInfo.ReadEncodedValue().Span); // sid

            ReadOnlyMemory<byte> digestAlgorithm = signerInfo.ReadEncodedValue();
            writer.WriteEncodedValue(digestAlgorithm.Span);
            string digestOid = new AsnReader(digestAlgorithm, AsnEncodingRules.DER).ReadSequence().ReadObjectIdentifier();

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