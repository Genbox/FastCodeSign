using System.Formats.Asn1;
using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Genbox.FastCodeSign.Extensions;
using Genbox.FastCodeSign.Handlers;
using Genbox.FastCodeSign.Models;
using Genbox.FastCodeSign.Tests.Code;

namespace Genbox.FastCodeSign.Tests;

public class TimestampTransportTests
{
    private const string NestedSignatureOid = "1.3.6.1.4.1.311.2.4.1";

    private static CodeSignProvider CreateProvider() => CodeSignProvider.FromData("Write-Output 'timestamp transport test'\r\n"u8.ToArray(), new PowerShellScriptFormatHandler(Encoding.UTF8));

    private static SignOptions CreateOptions(X509Certificate2 certificate, HttpClient client) => new SignOptions
    {
        Certificate = certificate,
        Timestamp = new TimestampOptions
        {
            TimestampAuthorityUri = new Uri("https://timestamp.example.test"),
            HttpClient = client
        }
    };

    private static X509Certificate2 CreateCertificate(int validFromDays = -1, int validToDays = 1)
    {
        using RSA key = RSA.Create(2048);
        CertificateRequest request = new CertificateRequest("CN=Timestamp Transport Test", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid("1.3.6.1.5.5.7.3.3")], false));
        return request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(validFromDays), DateTimeOffset.UtcNow.AddDays(validToDays));
    }

    internal static X509Certificate2 CreateTimestampCertificate(int validFromDays = -1, int validToDays = 1, bool criticalEku = true)
    {
        using RSA key = RSA.Create(2048);
        CertificateRequest request = new CertificateRequest("CN=Timestamp Authority Test", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid("1.3.6.1.5.5.7.3.8")], criticalEku));
        return request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(validFromDays), DateTimeOffset.UtcNow.AddDays(validToDays));
    }

    // An RFC 3161 timestamp token over the message hash, signed by the certificate with an ESS signing-certificate-v2 (RFC 5035) of the default SHA-256
    internal static byte[] CreateTimestampToken(X509Certificate2 certificate, Oid hashAlgorithm, ReadOnlyMemory<byte> messageHash, ReadOnlyMemory<byte>? nonce = null)
    {
        Rfc3161TimestampTokenInfo tokenInfo = new Rfc3161TimestampTokenInfo(new Oid("1.2.3.4"), hashAlgorithm, messageHash, new byte[] { 1 }, DateTimeOffset.UtcNow, nonce: nonce);

        AsnWriter essWriter = new AsnWriter(AsnEncodingRules.DER);
        using (essWriter.PushSequence())
        using (essWriter.PushSequence())
        using (essWriter.PushSequence())
            essWriter.WriteOctetString(SHA256.HashData(certificate.RawData));

        CmsSigner signer = new CmsSigner(SubjectIdentifierType.IssuerAndSerialNumber, certificate);
        signer.SignedAttributes.Add(new AsnEncodedData("1.2.840.113549.1.9.16.2.47", essWriter.Encode()));

        SignedCms token = new SignedCms(new ContentInfo(new Oid("1.2.840.113549.1.9.16.1.4"), tokenInfo.Encode()));
        token.ComputeSignature(signer);
        return token.Encode();
    }

    /// <summary>A minimal RFC3161 timestamp authority</summary>
    internal sealed class TimestampAuthorityHandler(X509Certificate2 certificate) : HttpMessageHandler
    {
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            byte[] encodedRequest = await request.Content!.ReadAsByteArrayAsync(cancellationToken);
            Assert.True(Rfc3161TimestampRequest.TryDecode(encodedRequest, out Rfc3161TimestampRequest? timestampRequest, out _));

            AsnWriter writer = new AsnWriter(AsnEncodingRules.DER);

            using (writer.PushSequence())
            {
                using (writer.PushSequence())
                    writer.WriteInteger(0); // granted

                writer.WriteEncodedValue(CreateTimestampToken(certificate, timestampRequest.HashAlgorithmId, timestampRequest.GetMessageHash(), timestampRequest.GetNonce()));
            }

            ByteArrayContent content = new ByteArrayContent(writer.Encode());
            content.Headers.ContentType = new MediaTypeHeaderValue("application/timestamp-reply");
            return new HttpResponseMessage(HttpStatusCode.OK) { Content = content };
        }
    }

    private sealed class TimestampResponseHandler(byte[] response, string contentType) : HttpMessageHandler
    {
        internal string? RequestContentType { get; private set; }

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            RequestContentType = request.Content?.Headers.ContentType?.MediaType;
            ByteArrayContent content = new ByteArrayContent(response);
            content.Headers.ContentType = new MediaTypeHeaderValue(contentType);
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = content });
        }
    }

    [Fact]
    public async Task ApplyTimestampAsync_RejectsResponseLargerThanConfiguredLimit()
    {
        using X509Certificate2 certificate = CreateCertificate();
        TimestampResponseHandler handler = new TimestampResponseHandler(new byte[5], "application/timestamp-reply");
        using HttpClient client = new HttpClient(handler);
        CodeSignProvider provider = CreateProvider();
        SignOptions options = CreateOptions(certificate, client);
        options.Timestamp!.MaximumResponseSizeBytes = 4;

        InvalidOperationException exception = await Assert.ThrowsAsync<InvalidOperationException>(() => provider.SignAsync(options, cancellationToken: TestContext.Current.CancellationToken));

        Assert.Contains("maximum size", exception.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task ApplyTimestampAsync_RejectsUnexpectedResponseContentType()
    {
        using X509Certificate2 certificate = CreateCertificate();
        TimestampResponseHandler handler = new TimestampResponseHandler(Array.Empty<byte>(), "text/plain");
        using HttpClient client = new HttpClient(handler);
        CodeSignProvider provider = CreateProvider();

        InvalidOperationException exception = await Assert.ThrowsAsync<InvalidOperationException>(() => provider.SignAsync(CreateOptions(certificate, client), cancellationToken: TestContext.Current.CancellationToken));

        Assert.Contains("Content-Type", exception.Message, StringComparison.Ordinal);
        Assert.Equal("application/timestamp-query", handler.RequestContentType);
    }

    [Fact]
    public async Task BrokenTimestampMakesSignatureInvalid()
    {
        // A valid token for another signature: its message imprint does not match this signature value. WinVerifyTrust rejects the file (NTE_BAD_UID).
        using X509Certificate2 certificate = CreateCertificate();
        using X509Certificate2 tsaCertificate = CreateTimestampCertificate();
        using HttpClient client = new HttpClient(new TimestampAuthorityHandler(tsaCertificate));

        CodeSignProvider other = CodeSignProvider.FromData("Write-Output 'another script'\r\n"u8.ToArray(), new PowerShellScriptFormatHandler(Encoding.UTF8));
        await other.SignAsync(CreateOptions(certificate, client), cancellationToken: TestContext.Current.CancellationToken);
        AsnEncodedData token = other.GetSignature()!.SignerInfos[0].UnsignedAttributes[0].Values[0];

        CodeSignProvider provider = CreateProvider();
        Signature signature = provider.CreateSignature(new SignOptions { Certificate = certificate });
        signature.SignedCms!.SignerInfos[0].AddUnsignedAttribute(token);
        provider.WriteSignature(signature);

        CodeSignVerificationResult result = provider.VerifySignature(new CodeSignVerificationOptions
        {
            TrustMode = X509ChainTrustMode.CustomRootTrust,
            CustomTrustRoots = [certificate, tsaCertificate],
            RevocationMode = X509RevocationMode.NoCheck,
            ApplicationPolicyOids = []
        });

        Assert.Equal(SignatureIntegrityStatus.Invalid, result.IntegrityStatus);
        Assert.False(result.Success);
        Assert.Equal(TimestampVerificationStatus.Invalid, Assert.Single(result.Signers[0].Timestamps).Status);
    }

    [Fact]
    public async Task CounterSignAsyncTest()
    {
        using X509Certificate2 tsa = CreateTimestampCertificate();
        using HttpClient client = new HttpClient(new TimestampAuthorityHandler(tsa));
        byte[] data = await File.ReadAllBytesAsync(Path.Combine(Constants.FilesDir, "Signed/PowerShell/ps1_signed.dat"), TestContext.Current.CancellationToken);
        CodeSignProvider provider = CodeSignProvider.FromData(data, new PowerShellScriptFormatHandler(Encoding.UTF8));
        SignedCms? cms = provider.GetSignature();
        Assert.NotNull(cms);

        Assert.Empty(cms.SignerInfos[0].UnsignedAttributes);
        await cms.SignerInfos[0].CounterSignAsync(new Uri("https://timestamp.example.test"), HashAlgorithmName.SHA256, client, TestContext.Current.CancellationToken);
        Assert.Single(cms.SignerInfos[0].UnsignedAttributes);

        CounterSignature counterSig = Assert.Single(cms.SignerInfos[0].GetCounterSignatures());
        Assert.NotEqual(counterSig.TimeStamp, default);
        Assert.NotNull(counterSig.Certificate);
        Assert.NotEqual(counterSig.HashAlgorithm, default);
    }

    /// <summary>A timestamp request carries a nonce by default, which the response must echo. Without one, it is the request Windows (SignerSignEx3) sends.</summary>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task SignAsync_SendsNonceUnlessTurnedOff(bool useNonce)
    {
        using X509Certificate2 certificate = CreateCertificate();
        using X509Certificate2 tsaCertificate = CreateTimestampCertificate();
        using HttpClient client = new HttpClient(new TimestampAuthorityHandler(tsaCertificate));
        byte[] data = await File.ReadAllBytesAsync(Path.Combine(Constants.FilesDir, "Unsigned/WinPe/exe_unsigned.dat"), TestContext.Current.CancellationToken);
        CodeSignProvider provider = CodeSignProvider.FromData(data, fileName: "exe_unsigned.exe");

        SignOptions options = CreateOptions(certificate, client);
        options.Timestamp!.UseNonce = useNonce;
        await provider.SignAsync(options, cancellationToken: TestContext.Current.CancellationToken);

        // The test authority echoes the nonce of the request into the token
        CryptographicAttributeObject attribute = Assert.Single(provider.GetSignature()!.SignerInfos[0].UnsignedAttributes.Cast<CryptographicAttributeObject>());
        Assert.True(Rfc3161TimestampToken.TryDecode(attribute.Values[0].RawData, out Rfc3161TimestampToken? token, out _));
        Assert.Equal(useNonce, token.TokenInfo.GetNonce().HasValue);
    }

    [Theory]
    [InlineData("Unsigned/MachO/macho_unsigned.dat", "macho_unsigned", "1.2.840.113549.1.9.16.2.14")]
    [InlineData("Unsigned/WinPe/exe_unsigned.dat", "exe_unsigned.exe", "1.3.6.1.4.1.311.3.3.1")]
    public async Task SignAsync_UsesTimestampAttributeOfFormat(string file, string fileName, string expectedOid)
    {
        // Apple's SecCmsSignerInfoAddTimeStamp stores the token as id-aa-timeStampToken, while Authenticode uses szOID_RFC3161_counterSign
        using X509Certificate2 certificate = CreateCertificate();
        using X509Certificate2 tsaCertificate = CreateTimestampCertificate();
        using HttpClient client = new HttpClient(new TimestampAuthorityHandler(tsaCertificate));
        byte[] data = await File.ReadAllBytesAsync(Path.Combine(Constants.FilesDir, file), TestContext.Current.CancellationToken);
        CodeSignProvider provider = CodeSignProvider.FromData(data, fileName: fileName);

        await provider.SignAsync(CreateOptions(certificate, client), cancellationToken: TestContext.Current.CancellationToken);

        SignedCms? signature = provider.GetSignature();
        Assert.NotNull(signature);
        CryptographicAttributeObject attribute = Assert.Single(signature.SignerInfos[0].UnsignedAttributes.Cast<CryptographicAttributeObject>());
        Assert.Equal(expectedOid, attribute.Oid.Value);

        CodeSignVerificationResult result = provider.VerifySignature(new CodeSignVerificationOptions
        {
            TrustMode = X509ChainTrustMode.CustomRootTrust,
            CustomTrustRoots = [certificate, tsaCertificate],
            RevocationMode = X509RevocationMode.NoCheck,
            ApplicationPolicyOids = []
        });

        Assert.Equal(SignatureIntegrityStatus.Valid, result.IntegrityStatus);
        Assert.Equal(TimestampVerificationStatus.Trusted, Assert.Single(result.Signers[0].Timestamps).Status);
    }

    [Fact]
    public void VerifySignature_IncludesNestedSignersAndCounterSignatureTimestamps()
    {
        using X509Certificate2 certificate = CreateCertificate();
        CodeSignProvider provider = CreateProvider();
        Signature signature = provider.CreateSignature(new SignOptions { Certificate = certificate });
        SignerInfo signer = signature.SignedCms!.SignerInfos[0];

        SignedCms nested = new SignedCms();
        nested.Decode(signature.SignedCms.Encode());
        signer.AddUnsignedAttribute(new AsnEncodedData(NestedSignatureOid, nested.Encode()));
        CmsSigner counterSigner = new CmsSigner(certificate);
        counterSigner.SignedAttributes.Add(new Pkcs9SigningTime()); // Without a signing time the timestamp is broken, which makes the signature invalid
        signer.ComputeCounterSignature(counterSigner);
        provider.WriteSignature(signature);

        CodeSignVerificationResult result = provider.VerifySignature(new CodeSignVerificationOptions
        {
            TrustMode = X509ChainTrustMode.CustomRootTrust,
            CustomTrustRoots = [certificate],
            RevocationMode = X509RevocationMode.NoCheck,
            ApplicationPolicyOids = []
        });

        Assert.Equal(SignatureIntegrityStatus.Valid, result.IntegrityStatus);

        // The PKCS#9 counter-signature is an Authenticode timestamp of the primary signer, not a signer of the file
        Assert.Equal(2, result.Signers.Count);
        Assert.Single(result.Signers[0].Timestamps);
    }

    [Fact]
    public void VerifySignature_RejectsMalformedNestedCms()
    {
        using X509Certificate2 certificate = CreateCertificate();
        CodeSignProvider provider = CreateProvider();
        Signature signature = provider.CreateSignature(new SignOptions { Certificate = certificate });
        signature.SignedCms!.SignerInfos[0].AddUnsignedAttribute(new AsnEncodedData(NestedSignatureOid, [0x01, 0x01, 0xff]));
        provider.WriteSignature(signature);

        CodeSignVerificationResult result = provider.VerifySignature();

        Assert.Equal(SignatureIntegrityStatus.Invalid, result.IntegrityStatus);
    }

    [Fact]
    public void VerifySignature_TrustsLegacyCounterSignatureWithTimeStampingCertificate()
    {
        // Legacy Authenticode timestamps are PKCS#9 counter-signatures. The TSA certificate only has the time stamping EKU,
        // and both certificates have expired, so the chains only build at the time the counter-signature asserts.
        using X509Certificate2 certificate = CreateCertificate(-10, -5);
        using X509Certificate2 tsaCertificate = CreateTimestampCertificate(-10, -5);
        DateTime signingTime = DateTime.UtcNow.AddDays(-7);

        CodeSignProvider provider = CreateProvider();

        // No certificate signs outside its validity period, so the signature is made with a valid one and the callback puts in the expired one, as if it were old
        using X509Certificate2 current = CreateCertificate();

        // CreateSignature invokes the callback synchronously.
        // ReSharper disable once AccessToDisposedClosure
        Signature signature = provider.CreateSignature(new SignOptions { Certificate = current }, null, signer => signer.Certificate = certificate);
        CmsSigner counterSigner = new CmsSigner(SubjectIdentifierType.IssuerAndSerialNumber, tsaCertificate);
        counterSigner.SignedAttributes.Add(new Pkcs9SigningTime(signingTime));
        signature.SignedCms!.SignerInfos[0].ComputeCounterSignature(counterSigner);
        provider.WriteSignature(signature);

        CodeSignVerificationResult result = provider.VerifySignature(new CodeSignVerificationOptions
        {
            TrustMode = X509ChainTrustMode.CustomRootTrust,
            CustomTrustRoots = [certificate, tsaCertificate],
            RevocationMode = X509RevocationMode.NoCheck
        });

        Assert.True(result.Success);
        SignerVerificationResult signer = Assert.Single(result.Signers);
        TimestampVerificationResult timestamp = Assert.Single(signer.Timestamps);
        Assert.Equal(TimestampVerificationStatus.Trusted, timestamp.Status);
        Assert.Equal(signingTime, timestamp.Timestamp!.Value.UtcDateTime, TimeSpan.FromSeconds(1));
    }
}