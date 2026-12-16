using System.Diagnostics;
using System.Formats.Asn1;
using System.Reflection;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Genbox.FastCodeSign.Internal.Extensions;

namespace Genbox.FastCodeSign.Internal.MachObject;

internal static class MachCmsSigner
{
    internal static SignedCms Sign(SignOptions signOptions, byte[] directory, byte[] cdHash, Action<CmsSigner>? configureSigner)
    {
        HashAlgorithmName hashAlgo = signOptions.HashAlgorithm;
        X509Certificate2 cert = signOptions.Certificate;
        using X509Chain chain = new X509Chain();
        X509ChainPolicy chainPolicy = new X509ChainPolicy { TrustMode = X509ChainTrustMode.CustomRootTrust };
        chainPolicy.CustomTrustStore.Add(cert); //We add itself because it might be self-signed

        foreach (X509Certificate2 appleCert in GetCerts())
            chainPolicy.CustomTrustStore.Add(appleCert);

        chain.ChainPolicy = chainPolicy;

        if (!chain.Build(cert) && !Array.TrueForAll(chain.ChainStatus, s => s.Status is X509ChainStatusFlags.InvalidExtension or X509ChainStatusFlags.HasNotSupportedCriticalExtension))
            throw new InvalidOperationException("Unable to build certificate chain");

        // codesign signs the CMS with SHA-256 whatever the CodeDirectory hash is, even for a SHA-1 CodeDirectory: the CodeDirectory hash attribute carries that hash
        CmsSigner signer = new CmsSigner(SubjectIdentifierType.IssuerAndSerialNumber, cert, signOptions.PrivateKey)
        {
            DigestAlgorithm = HashAlgorithmName.SHA256.ToOid(),
            IncludeOption = X509IncludeOption.None
        };

        signer.Certificates.AddRange(chain.ChainElements.Select(x => x.Certificate).ToArray());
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

        ContentInfo contentInfo = new ContentInfo(directory);
        SignedCms signed = new SignedCms(contentInfo, true);
        signed.ComputeSignature(signer, signOptions.Silent);

        return signed;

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