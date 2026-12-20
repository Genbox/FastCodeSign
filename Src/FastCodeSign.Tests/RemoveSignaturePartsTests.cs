using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;
using Genbox.FastCodeSign.Enums;
using Genbox.FastCodeSign.Models;
using Genbox.FastCodeSign.Tests.Code;

namespace Genbox.FastCodeSign.Tests;

/// <summary>
/// <see cref="CodeSign.RemoveSignatureParts(byte[], SignatureParts, string?, bool)" /> strips timestamps and nested signatures (signtool remove /u) and the
/// certificates other than the signers' (signtool remove /c) without signing again.
/// </summary>
public sealed class RemoveSignaturePartsTests : IDisposable
{
    private readonly HttpClient _client;
    private readonly X509Certificate2 _tsa = TimestampTransportTests.CreateTimestampCertificate();

    public RemoveSignaturePartsTests()
    {
        _client = new HttpClient(new TimestampTransportTests.TimestampAuthorityHandler(_tsa));
    }

    public void Dispose()
    {
        _client.Dispose();
        _tsa.Dispose();
    }

    private TimestampOptions Timestamp() => new TimestampOptions { TimestampAuthorityUri = new Uri("https://timestamp.example.test"), HttpClient = _client };

    private CodeSignVerificationResult Verify(byte[] data, string fileName, X509Certificate2 root) => CodeSignProvider.FromData(data, fileName: fileName).VerifySignature(new CodeSignVerificationOptions
    {
        TrustMode = X509ChainTrustMode.CustomRootTrust,
        CustomTrustRoots = [root, _tsa],
        RevocationMode = X509RevocationMode.NoCheck
    });

    // The SignerInfo is the last field of the SignedData, and unsignedAttrs the last field of the SignerInfo
    private static bool ContainsEmptyUnsignedAttributes(byte[] cms) => cms.AsSpan().EndsWith((ReadOnlySpan<byte>)[0xA1, 0x00]);

    private static SignerInfo Primary(byte[] data, string fileName) => CodeSignProvider.FromData(data, fileName: fileName).GetSignature()!.SignerInfos[0];

    private static byte[] Unsigned() => File.ReadAllBytes(Path.Combine(Constants.FilesDir, "Unsigned/WinPe/exe_unsigned.dat"));

    private static byte[] Sign(byte[] data, X509Certificate2 certificate, ExistingSignatureBehavior behavior) => CodeSign.SignData(data, new SignOptions { Certificate = certificate, ExistingSignatureBehavior = behavior }, "file.exe").ToArray();

    private static X509Certificate2 CreateCertificate(string subject)
    {
        using RSA key = RSA.Create(2048);
        CertificateRequest request = new CertificateRequest(subject, key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid("1.3.6.1.5.5.7.3.3")], false));
        return request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(10));
    }

    [Fact]
    public void LeavesSignatureWithoutUnsignedAttributesUnchanged()
    {
        using X509Certificate2 certificate = CreateCertificate("CN=Primary");
        byte[] data = Sign(Unsigned(), certificate, ExistingSignatureBehavior.Fail);

        byte[] removed = CodeSign.RemoveSignatureParts(data, SignatureParts.UnsignedAttributes | SignatureParts.Certificates, "file.exe").ToArray();

        Assert.Equal(data, removed);
    }

    [Fact]
    public void RefusesUnsignedFile() => Assert.Throws<InvalidOperationException>(() => CodeSign.RemoveSignatureParts(Unsigned(), SignatureParts.UnsignedAttributes, "file.exe"));

    [Fact]
    public void RemovesCertificatesOtherThanSigners()
    {
        using X509Certificate2 certificate = CreateCertificate("CN=Primary");
        using X509Certificate2 extra = CreateCertificate("CN=Extra");
        byte[] data = CodeSign.SignData(Unsigned(), new SignOptions { Certificate = certificate, AdditionalCertificates = [extra], Timestamp = Timestamp() }, "file.exe").ToArray();
        Assert.Equal(2, CodeSignProvider.FromData(data, fileName: "file.exe").GetSignature()!.Certificates.Count);

        data = CodeSign.RemoveSignatureParts(data, SignatureParts.Certificates, "file.exe").ToArray();

        SignedCms signedCms = CodeSignProvider.FromData(data, fileName: "file.exe").GetSignature()!;
        Assert.Equal(certificate.RawData, Assert.Single(signedCms.Certificates).RawData);

        // The timestamp stays, with the certificates of its own token
        Assert.Single(signedCms.SignerInfos[0].UnsignedAttributes);
        CodeSignVerificationResult result = Verify(data, "file.exe", certificate);
        Assert.True(result.Success, result.Diagnostic);
        Assert.Equal(TimestampVerificationStatus.Trusted, Assert.Single(result.Signers).TimestampStatus);
    }

    [Fact]
    public void RemovesFromFile()
    {
        using X509Certificate2 certificate = CreateCertificate("CN=Primary");
        string path = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString("N") + ".exe");

        try
        {
            File.WriteAllBytes(path, CodeSign.SignData(Unsigned(), new SignOptions { Certificate = certificate, Timestamp = Timestamp() }, "file.exe").ToArray());

            CodeSign.RemoveSignatureParts(path, SignatureParts.UnsignedAttributes);

            Assert.Empty(Primary(File.ReadAllBytes(path), "file.exe").UnsignedAttributes);
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Fact]
    public void RemovesNestedSignatures()
    {
        using X509Certificate2 first = CreateCertificate("CN=First");
        using X509Certificate2 second = CreateCertificate("CN=Second");
        byte[] data = Sign(Unsigned(), first, ExistingSignatureBehavior.Fail);
        data = Sign(data, second, ExistingSignatureBehavior.Append);

        data = CodeSign.RemoveSignatureParts(data, SignatureParts.UnsignedAttributes, "file.exe").ToArray();

        SignerInfo signer = Primary(data, "file.exe");
        Assert.Empty(signer.UnsignedAttributes);
        Assert.Equal("CN=First", signer.Certificate!.Subject);

        CodeSignVerificationResult result = Verify(data, "file.exe", first);
        Assert.True(result.Success, result.Diagnostic);
        Assert.Single(result.Signers);
    }

    [Theory]
    [InlineData("Unsigned/WinPe/exe_unsigned.dat", "file.exe")]
    [InlineData("Unsigned/PowerShell/ps1_unsigned.dat", "file.ps1")]
    public void RemovesTimestamp(string file, string fileName)
    {
        using X509Certificate2 certificate = CreateCertificate("CN=Primary");
        byte[] signed = CodeSign.SignData(File.ReadAllBytes(Path.Combine(Constants.FilesDir, file)), new SignOptions { Certificate = certificate, Timestamp = Timestamp() }, fileName).ToArray();
        byte[] signature = Primary(signed, fileName).GetSignature();

        byte[] removed = CodeSign.RemoveSignatureParts(signed, SignatureParts.UnsignedAttributes, fileName).ToArray();

        SignerInfo signer = Primary(removed, fileName);
        Assert.Empty(signer.UnsignedAttributes);
        Assert.Equal(signature, signer.GetSignature());
        Assert.False(ContainsEmptyUnsignedAttributes(CodeSignProvider.FromData(removed, fileName: fileName).GetSignature()!.Encode()));

        CodeSignVerificationResult result = Verify(removed, fileName, certificate);
        Assert.True(result.Success, result.Diagnostic);
        Assert.Equal(TimestampVerificationStatus.Absent, Assert.Single(result.Signers).TimestampStatus);
    }
}