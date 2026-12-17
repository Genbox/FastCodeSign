using System.Formats.Asn1;
using System.Numerics;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;
using Genbox.FastCodeSign.Internal.Helpers;

namespace Genbox.FastCodeSign.Internal;

// Timestamps that Windows accepts but .NET rejects. Each check here runs only after .NET's own check failed, and checks the same things except the one rule
// Windows does not apply.
internal static class WindowsTimestamps
{
    private const string TstInfoOid = "1.2.840.113549.1.9.16.1.4";
    private const string SigningCertificateOid = "1.2.840.113549.1.9.16.2.12";
    private const string SigningCertificateV2Oid = "1.2.840.113549.1.9.16.2.47";

    // Checks a legacy PKCS #9 countersignature whose RSA signature holds the bare hash of its signed attributes, without the DigestInfo that PKCS #1 v1.5
    // wraps it in. Windows accepts such signatures, which some timestamp authorities wrote, such as "Symantec Time Stamping Services Signer - G4".
    internal static bool IsValidBareHashCounterSignature(SignerInfo parent, int index, SignerInfo counterSigner)
    {
        using RSA? key = counterSigner.Certificate?.GetRSAPublicKey();
        byte[]? encoded = GetCounterSignature(parent, index);
        if (key == null || encoded == null)
            return false;

        try
        {
            // SignerInfo ::= SEQUENCE { version, sid, digestAlgorithm, signedAttrs [0] IMPLICIT, signatureAlgorithm, signature, unsignedAttrs [1] IMPLICIT OPTIONAL }
            AsnReader signerInfo = new AsnReader(encoded, AsnEncodingRules.BER).ReadSequence();
            signerInfo.ReadInteger();
            signerInfo.ReadEncodedValue();
            HashAlgorithmName hash = OidHelper.OidToHashAlgorithm(signerInfo.ReadSequence().ReadObjectIdentifier());

            if (!signerInfo.PeekTag().HasSameClassAndValue(new Asn1Tag(TagClass.ContextSpecific, 0)))
                return false;

            // The signature covers the attributes as a SET OF, not with their implicit tag
            byte[] signedAttributes = signerInfo.ReadEncodedValue().ToArray();
            signedAttributes[0] = 0x31;

            signerInfo.ReadSequence();
            byte[] signature = signerInfo.ReadOctetString();

            byte[]? messageDigest = counterSigner.SignedAttributes.Cast<CryptographicAttributeObject>().SelectMany(static x => x.Values.Cast<AsnEncodedData>()).OfType<Pkcs9MessageDigest>().FirstOrDefault()?.MessageDigest;
            if (messageDigest == null || !messageDigest.AsSpan().SequenceEqual(CryptographicOperations.HashData(hash, parent.GetSignature())))
                return false;

            return HoldsBareHash(key, signature, CryptographicOperations.HashData(hash, signedAttributes));
        }
        catch (Exception ex) when (ex is AsnContentException or NotSupportedException or CryptographicException)
        {
            return false;
        }
    }

    // Checks an RFC 3161 timestamp token as Rfc3161TimestampToken does, except that the timestamping EKU of the authority certificate may be non-critical, which
    // Windows accepts and RFC 3161 forbids. Microsoft's timestamp authority issued such certificates.
    // Returns null when the token is valid for the parent signer, otherwise why it is not
    internal static string? CheckRfc3161Token(byte[] encoded, SignerInfo parent, out SignedCms? token, out DateTimeOffset? timestamp, out X509Certificate2? certificate)
    {
        token = null;
        timestamp = null;
        certificate = null;

        SignedCms cms = new SignedCms();
        Rfc3161TimestampTokenInfo? info;

        try
        {
            cms.Decode(encoded);
            if (cms.ContentInfo.ContentType.Value != TstInfoOid || cms.SignerInfos.Count != 1 || !Rfc3161TimestampTokenInfo.TryDecode(cms.ContentInfo.Content, out info, out _))
                return "The RFC3161 timestamp token is invalid.";
        }
        catch (CryptographicException)
        {
            return "The RFC3161 timestamp token is invalid.";
        }

        token = cms;
        timestamp = info.Timestamp;
        SignerInfo signer = cms.SignerInfos[0];
        certificate = signer.Certificate;

        if (certificate == null)
            return "The timestamp authority certificate is not present in the token.";

        try
        {
            if (!MatchesSigningCertificate(signer, certificate))
                return "The timestamp authority certificate does not match the token.";
        }
        catch (Exception ex) when (ex is AsnContentException or NotSupportedException)
        {
            return "The timestamp authority certificate does not match the token.";
        }

        if (info.Timestamp.UtcDateTime < certificate.NotBefore.ToUniversalTime() || info.Timestamp.UtcDateTime > certificate.NotAfter.ToUniversalTime())
            return "The timestamp is outside the validity of the timestamp authority certificate.";

        try
        {
            signer.CheckSignature(new X509Certificate2Collection(certificate), true);

            if (!info.GetMessageHash().Span.SequenceEqual(CryptographicOperations.HashData(OidHelper.OidToHashAlgorithm(info.HashAlgorithmId.Value!), parent.GetSignature())))
                return "The RFC3161 timestamp does not match the signer.";
        }
        catch (Exception ex) when (ex is CryptographicException or NotSupportedException)
        {
            return "The RFC3161 timestamp does not match the signer.";
        }

        return null;
    }

    private static byte[]? GetCounterSignature(SignerInfo parent, int index)
    {
        // SignerInfo.CounterSignerInfos lists the countersignature values in the order they are stored
        return parent.UnsignedAttributes.Cast<CryptographicAttributeObject>()
                     .Where(static x => x.Oid.Value == OidConstants.CounterSignature)
                     .SelectMany(static x => x.Values.Cast<AsnEncodedData>())
                     .ElementAtOrDefault(index)?.RawData;
    }

    // PKCS #1 v1.5 padding (00 01 FF..FF 00) followed by the hash alone
    private static bool HoldsBareHash(RSA key, byte[] signature, byte[] hash)
    {
        RSAParameters parameters = key.ExportParameters(false);
        BigInteger modulus = new BigInteger(parameters.Modulus, true, true);
        BigInteger value = new BigInteger(signature, true, true);
        int length = parameters.Modulus!.Length;

        if (signature.Length != length || value >= modulus)
            return false;

        byte[] message = new byte[length];
        byte[] decoded = BigInteger.ModPow(value, new BigInteger(parameters.Exponent, true, true), modulus).ToByteArray(true, true);
        decoded.CopyTo(message.AsSpan(length - decoded.Length));

        int padding = length - hash.Length - 3;
        return padding >= 8
               && message[0] == 0 && message[1] == 1
               && !message.AsSpan(2, padding).ContainsAnyExcept((byte)0xFF)
               && message[2 + padding] == 0
               && message.AsSpan(3 + padding).SequenceEqual(hash);
    }

    // The first entry of SigningCertificateV2 or SigningCertificate is the hash of the authority certificate; the others constrain its chain
    private static bool MatchesSigningCertificate(SignerInfo signer, X509Certificate2 certificate)
    {
        bool found = false;

        foreach (CryptographicAttributeObject attribute in signer.SignedAttributes)
        {
            if (attribute.Oid.Value is not (SigningCertificateOid or SigningCertificateV2Oid) || attribute.Values.Count != 1)
                continue;

            AsnReader certIds = new AsnReader(attribute.Values[0].RawData, AsnEncodingRules.DER).ReadSequence().ReadSequence();
            AsnReader certId = certIds.ReadSequence();
            HashAlgorithmName hash = HashAlgorithmName.SHA1;

            if (attribute.Oid.Value == SigningCertificateV2Oid)
            {
                hash = HashAlgorithmName.SHA256;
                if (certId.PeekTag().HasSameClassAndValue(Asn1Tag.Sequence))
                    hash = OidHelper.OidToHashAlgorithm(certId.ReadSequence().ReadObjectIdentifier());
            }

            if (!certId.ReadOctetString().AsSpan().SequenceEqual(CryptographicOperations.HashData(hash, certificate.RawData)))
                return false;

            found = true;
        }

        return found;
    }
}