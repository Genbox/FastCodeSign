using System.Formats.Asn1;
using System.Numerics;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Genbox.FastCodeSign.Handlers;
using Genbox.FastCodeSign.Models;

namespace Genbox.FastCodeSign.Tests;

// Timestamps that Windows accepts and .NET rejects, as found in real installer files
public sealed class WindowsTimestampTests : IDisposable
{
    private const string CounterSignatureOid = "1.2.840.113549.1.9.6";
    private const string MsCounterSignOid = "1.3.6.1.4.1.311.3.3.1";

    private readonly X509Certificate2 _certificate = CreateCodeSigningCertificate();

    public void Dispose() => _certificate.Dispose();

    // Symantec's "Time Stamping Services Signer - G4" signed the bare SHA-1 hash, without the DigestInfo of PKCS #1 v1.5
    [Fact]
    public void BareHashCounterSignatureIsTrusted()
    {
        using X509Certificate2 tsa = TimestampTransportTests.CreateTimestampCertificate();
        DateTime signingTime = DateTime.UtcNow.AddMinutes(-5);

        CodeSignVerificationResult result = Verify(SignWithCounterSignature(tsa, signingTime, false), tsa);

        Assert.True(result.Success, result.Diagnostic);
        TimestampVerificationResult timestamp = Assert.Single(Assert.Single(result.Signers).Timestamps);
        Assert.Equal(TimestampVerificationStatus.Trusted, timestamp.Status);
        Assert.Equal(signingTime, timestamp.Timestamp!.Value.UtcDateTime, TimeSpan.FromSeconds(1));
    }

    [Fact]
    public void BrokenBareHashCounterSignatureIsInvalid()
    {
        using X509Certificate2 tsa = TimestampTransportTests.CreateTimestampCertificate();

        CodeSignVerificationResult result = Verify(SignWithCounterSignature(tsa, DateTime.UtcNow.AddMinutes(-5), true), tsa);

        Assert.Equal(SignatureIntegrityStatus.Invalid, result.IntegrityStatus);
    }

    // Microsoft's timestamp authority certificates had a non-critical timestamping EKU, which RFC 3161 forbids and Windows accepts
    [Fact]
    public void TokenFromAuthorityWithNonCriticalEkuIsTrusted()
    {
        using X509Certificate2 tsa = TimestampTransportTests.CreateTimestampCertificate(criticalEku: false);

        CodeSignVerificationResult result = Verify(SignWithToken(tsa, false), tsa);

        Assert.True(result.Success, result.Diagnostic);
        Assert.Equal(TimestampVerificationStatus.Trusted, Assert.Single(Assert.Single(result.Signers).Timestamps).Status);
    }

    [Fact]
    public void TokenFromAuthorityWithNonCriticalEkuOverOtherHashIsInvalid()
    {
        using X509Certificate2 tsa = TimestampTransportTests.CreateTimestampCertificate(criticalEku: false);

        CodeSignVerificationResult result = Verify(SignWithToken(tsa, true), tsa);

        Assert.Equal(SignatureIntegrityStatus.Invalid, result.IntegrityStatus);
        Assert.Contains("does not match the signer", result.Diagnostic, StringComparison.Ordinal);
    }

    private CodeSignProvider SignWithCounterSignature(X509Certificate2 tsa, DateTime signingTime, bool breakSignature)
    {
        CodeSignProvider provider = CreateProvider();
        Signature signature = provider.CreateSignature(new SignOptions { Certificate = _certificate });
        SignedCms cms = signature.SignedCms!;

        cms.SignerInfos[0].AddUnsignedAttribute(new AsnEncodedData(CounterSignatureOid, CreateBareHashCounterSignature(tsa, cms.SignerInfos[0].GetSignature(), signingTime, breakSignature)));
        cms.AddCertificate(tsa);
        provider.WriteSignature(signature);
        return provider;
    }

    private CodeSignProvider SignWithToken(X509Certificate2 tsa, bool otherHash)
    {
        CodeSignProvider provider = CreateProvider();
        Signature signature = provider.CreateSignature(new SignOptions { Certificate = _certificate });
        SignedCms cms = signature.SignedCms!;

        byte[] signed = cms.SignerInfos[0].GetSignature();
        if (otherHash)
            signed[0] ^= 1;

        byte[] token = TimestampTransportTests.CreateTimestampToken(tsa, new Oid("2.16.840.1.101.3.4.2.1"), SHA256.HashData(signed));
        cms.SignerInfos[0].AddUnsignedAttribute(new AsnEncodedData(MsCounterSignOid, token));
        provider.WriteSignature(signature);
        return provider;
    }

    // A PKCS #9 countersignature SignerInfo over SHA-256, whose RSA signature is the PKCS #1 v1.5 padding around the bare hash of the signed attributes
    private static byte[] CreateBareHashCounterSignature(X509Certificate2 tsa, byte[] parentSignature, DateTime signingTime, bool breakSignature)
    {
        AsnWriter attributes = new AsnWriter(AsnEncodingRules.DER);
        using (attributes.PushSetOf())
        {
            WriteAttribute(attributes, "1.2.840.113549.1.9.3", w => w.WriteObjectIdentifier("1.2.840.113549.1.7.1"));
            WriteAttribute(attributes, "1.2.840.113549.1.9.5", w => w.WriteUtcTime(new DateTimeOffset(signingTime)));
            WriteAttribute(attributes, "1.2.840.113549.1.9.4", w => w.WriteOctetString(SHA256.HashData(parentSignature)));
        }

        byte[] signedAttributes = attributes.Encode();
        using RSA key = tsa.GetRSAPrivateKey()!;
        byte[] signature = SignBareHash(key, SHA256.HashData(signedAttributes));
        if (breakSignature)
            signature[^1] ^= 1;

        AsnWriter writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence())
        {
            writer.WriteInteger(1);

            using (writer.PushSequence())
            {
                writer.WriteEncodedValue(tsa.IssuerName.RawData);
                writer.WriteInteger(new BigInteger(tsa.GetSerialNumber(), true, false));
            }

            WriteAlgorithm(writer, "2.16.840.1.101.3.4.2.1");

            // signedAttrs [0] IMPLICIT: the SET OF with its tag replaced
            byte[] implicitAttributes = signedAttributes.ToArray();
            implicitAttributes[0] = 0xA0;
            writer.WriteEncodedValue(implicitAttributes);

            WriteAlgorithm(writer, "1.2.840.113549.1.1.1");
            writer.WriteOctetString(signature);
        }

        return writer.Encode();
    }

    private static byte[] SignBareHash(RSA key, byte[] hash)
    {
        RSAParameters parameters = key.ExportParameters(true);
        int length = parameters.Modulus!.Length;

        byte[] message = new byte[length];
        message[1] = 1;
        message.AsSpan(2, length - hash.Length - 3).Fill(0xFF);
        hash.CopyTo(message.AsSpan(length - hash.Length));

        BigInteger value = BigInteger.ModPow(new BigInteger(message, true, true), new BigInteger(parameters.D, true, true), new BigInteger(parameters.Modulus, true, true));
        byte[] signature = new byte[length];
        byte[] encoded = value.ToByteArray(true, true);
        encoded.CopyTo(signature.AsSpan(length - encoded.Length));
        return signature;
    }

    private static void WriteAttribute(AsnWriter writer, string oid, Action<AsnWriter> value)
    {
        using (writer.PushSequence())
        {
            writer.WriteObjectIdentifier(oid);
            using (writer.PushSetOf())
                value(writer);
        }
    }

    private static void WriteAlgorithm(AsnWriter writer, string oid)
    {
        using (writer.PushSequence())
        {
            writer.WriteObjectIdentifier(oid);
            writer.WriteNull();
        }
    }

    private CodeSignVerificationResult Verify(CodeSignProvider provider, X509Certificate2 tsa) => provider.VerifySignature(new CodeSignVerificationOptions
    {
        TrustMode = X509ChainTrustMode.CustomRootTrust,
        CustomTrustRoots = [_certificate, tsa],
        RevocationMode = X509RevocationMode.NoCheck
    });

    private static CodeSignProvider CreateProvider() => CodeSignProvider.FromData(Encoding.UTF8.GetBytes("Write-Output 'Windows timestamp test'\r\n"), new PowerShellScriptFormatHandler(Encoding.UTF8));

    private static X509Certificate2 CreateCodeSigningCertificate()
    {
        using RSA key = RSA.Create(2048);
        CertificateRequest request = new CertificateRequest("CN=Windows Timestamp Test", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid("1.3.6.1.5.5.7.3.3")], false));
        return request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
    }
}