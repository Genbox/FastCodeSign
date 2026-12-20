using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;
using Genbox.FastCodeSign.Enums;
using Genbox.FastCodeSign.Internal.Extensions;
using Genbox.FastCodeSign.Models;
using Genbox.FastCodeSign.Tests.Code;

namespace Genbox.FastCodeSign.Tests;

/// <summary>
/// <see cref="CodeSign.TimestampData" /> timestamps a signed file as signtool timestamp /tr /td /tp does (SignerTimeStampEx3): the timestamp replaces the one the
/// signature has, and index 1 and up pick nested signatures, the most recently appended first.
/// </summary>
public sealed class TimestampSignedFileTests : IDisposable
{
    private readonly HttpClient _client;

    private readonly X509Certificate2 _tsa = TimestampTransportTests.CreateTimestampCertificate();

    public TimestampSignedFileTests()
    {
        _client = new HttpClient(new TimestampTransportTests.TimestampAuthorityHandler(_tsa));
    }

    public void Dispose()
    {
        _client.Dispose();
        _tsa.Dispose();
    }

    private const string MsCounterSignOid = "1.3.6.1.4.1.311.3.3.1";
    private const string Pkcs9CounterSignatureOid = "1.2.840.113549.1.9.6";
    private const string NestedSignatureOid = "1.3.6.1.4.1.311.2.4.1";

    private TimestampOptions Options(HashAlgorithmName hash) => new TimestampOptions { TimestampAuthorityUri = new Uri("https://timestamp.example.test"), HashAlgorithm = hash, HttpClient = _client };

    private CodeSignVerificationResult Verify(byte[] data, string fileName, params X509Certificate2[] roots) => CodeSignProvider.FromData(data, fileName: fileName).VerifySignature(new CodeSignVerificationOptions
    {
        TrustMode = X509ChainTrustMode.CustomRootTrust,
        CustomTrustRoots = [.. roots, _tsa],
        RevocationMode = X509RevocationMode.NoCheck
    });

    private static SignerInfo Primary(byte[] data, string fileName) => CodeSignProvider.FromData(data.ToArray(), fileName: fileName).GetSignature()!.SignerInfos[0];

    private static byte[] SignPe(X509Certificate2 certificate) => Sign(File.ReadAllBytes(Path.Combine(Constants.FilesDir, "Unsigned/WinPe/exe_unsigned.dat")), certificate, ExistingSignatureBehavior.Fail);

    private static byte[] Sign(byte[] data, X509Certificate2 certificate, ExistingSignatureBehavior behavior, string fileName = "file.exe") => CodeSign.SignData(data, new SignOptions { Certificate = certificate, ExistingSignatureBehavior = behavior }, fileName).ToArray();

    private static X509Certificate2 CreateCertificate(string subject)
    {
        using RSA key = RSA.Create(2048);
        CertificateRequest request = new CertificateRequest(subject, key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid("1.3.6.1.5.5.7.3.3")], false));
        return request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(10));
    }

    private sealed class FailingHandler : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) => Task.FromResult(new HttpResponseMessage(HttpStatusCode.InternalServerError));
    }

    [Fact]
    public async Task FailedRequestLeavesDataUnchanged()
    {
        using X509Certificate2 certificate = CreateCertificate("CN=Primary");
        byte[] data = SignPe(certificate);
        byte[] copy = data.ToArray();
        CodeSignProvider provider = CodeSignProvider.FromData(data, fileName: "file.exe");

        using HttpClient failing = new HttpClient(new FailingHandler());
        TimestampOptions options = Options(HashAlgorithmName.SHA256);
        options.HttpClient = failing;

        await Assert.ThrowsAnyAsync<Exception>(() => provider.TimestampAsync(options, cancellationToken: TestContext.Current.CancellationToken));
        Assert.Equal(copy, provider.Allocation.GetSpan().ToArray());
    }

    [Fact]
    public void RefusesIndexOutOfRange()
    {
        using X509Certificate2 certificate = CreateCertificate("CN=Primary");
        byte[] data = SignPe(certificate);

        Assert.Throws<ArgumentOutOfRangeException>(() => CodeSign.TimestampData(data, Options(HashAlgorithmName.SHA256), 1, "file.exe"));
        Assert.Throws<ArgumentOutOfRangeException>(() => CodeSign.TimestampData(data, Options(HashAlgorithmName.SHA256), -1, "file.exe"));
    }

    [Fact]
    public void RefusesMachO()
    {
        byte[] data = File.ReadAllBytes(Path.Combine(Constants.FilesDir, "Signed/MachO/macho_signed.dat"));
        Assert.Throws<NotSupportedException>(() => CodeSign.TimestampData(data, Options(HashAlgorithmName.SHA256)));
    }

    [Fact]
    public void RefusesUnsignedFile()
    {
        byte[] data = File.ReadAllBytes(Path.Combine(Constants.FilesDir, "Unsigned/WinPe/exe_unsigned.dat"));
        Assert.Throws<InvalidOperationException>(() => CodeSign.TimestampData(data, Options(HashAlgorithmName.SHA256), fileName: "file.exe"));
    }

    [Fact]
    public void ReplacesExistingTimestamp()
    {
        using X509Certificate2 certificate = CreateCertificate("CN=Primary");
        byte[] data = SignPe(certificate);

        data = CodeSign.TimestampData(data, Options(HashAlgorithmName.SHA1), fileName: "file.exe").ToArray();
        data = CodeSign.TimestampData(data, Options(HashAlgorithmName.SHA512), fileName: "file.exe").ToArray();

        CryptographicAttributeObject attribute = Assert.Single(Primary(data, "file.exe").UnsignedAttributes.Cast<CryptographicAttributeObject>());
        Assert.True(Rfc3161TimestampToken.TryDecode(Assert.Single(attribute.Values.Cast<AsnEncodedData>()).RawData, out Rfc3161TimestampToken? token, out _));
        Assert.Equal(HashAlgorithmName.SHA512.ToOidString(), token.TokenInfo.HashAlgorithmId.Value);
    }

    [Fact]
    public void ReplacesLegacyCounterSignature()
    {
        using X509Certificate2 certificate = CreateCertificate("CN=Primary");
        CodeSignProvider provider = CodeSignProvider.FromData(File.ReadAllBytes(Path.Combine(Constants.FilesDir, "Unsigned/WinPe/exe_unsigned.dat")), fileName: "file.exe");
        Signature signature = provider.CreateSignature(new SignOptions { Certificate = certificate });
        CmsSigner counterSigner = new CmsSigner(SubjectIdentifierType.IssuerAndSerialNumber, _tsa);
        counterSigner.SignedAttributes.Add(new Pkcs9SigningTime());
        signature.SignedCms!.SignerInfos[0].ComputeCounterSignature(counterSigner);
        provider.WriteSignature(signature);
        byte[] data = provider.Allocation.GetSpan().ToArray();
        Assert.Contains(Primary(data, "file.exe").UnsignedAttributes.Cast<CryptographicAttributeObject>(), x => x.Oid.Value == Pkcs9CounterSignatureOid);

        data = CodeSign.TimestampData(data, Options(HashAlgorithmName.SHA256), fileName: "file.exe").ToArray();

        Assert.Equal(MsCounterSignOid, Assert.Single(Primary(data, "file.exe").UnsignedAttributes.Cast<CryptographicAttributeObject>()).Oid.Value);
        Assert.True(Verify(data, "file.exe", certificate).Success);
    }

    [Fact]
    public async Task TimestampsFileOnDisk()
    {
        using X509Certificate2 certificate = CreateCertificate("CN=Primary");
        string path = Path.Combine(Path.GetTempPath(), $"FastCodeSign-{Guid.NewGuid():N}.exe");
        await File.WriteAllBytesAsync(path, SignPe(certificate), TestContext.Current.CancellationToken);

        try
        {
            await CodeSign.TimestampFileAsync(path, Options(HashAlgorithmName.SHA256), cancellationToken: TestContext.Current.CancellationToken);
            CodeSignVerificationResult result = Verify(await File.ReadAllBytesAsync(path, TestContext.Current.CancellationToken), "file.exe", certificate);
            Assert.Equal(TimestampVerificationStatus.Trusted, Assert.Single(result.Signers).TimestampStatus);
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Theory]
    [InlineData(1, "CN=Third")]
    [InlineData(2, "CN=Second")]
    public void TimestampsNestedSignatureMostRecentFirst(int index, string expected)
    {
        using X509Certificate2 first = CreateCertificate("CN=First");
        using X509Certificate2 second = CreateCertificate("CN=Second");
        using X509Certificate2 third = CreateCertificate("CN=Third");
        byte[] data = SignPe(first);
        data = Sign(data, second, ExistingSignatureBehavior.Append);
        data = Sign(data, third, ExistingSignatureBehavior.Append);

        data = CodeSign.TimestampData(data, Options(HashAlgorithmName.SHA256), index, "file.exe").ToArray();

        SignerInfo primary = Primary(data, "file.exe");
        Assert.DoesNotContain(primary.UnsignedAttributes.Cast<CryptographicAttributeObject>(), x => x.Oid.Value == MsCounterSignOid);

        List<SignerInfo> nested = [];

        foreach (AsnEncodedData value in primary.UnsignedAttributes.Cast<CryptographicAttributeObject>().Single(x => x.Oid.Value == NestedSignatureOid).Values)
        {
            SignedCms cms = new SignedCms();
            cms.Decode(value.RawData);
            nested.Add(cms.SignerInfos[0]);
        }

        Assert.Equal(2, nested.Count);
        SignerInfo timestamped = Assert.Single(nested, x => x.UnsignedAttributes.Count != 0);
        Assert.Equal(expected, timestamped.Certificate!.Subject);

        CodeSignVerificationResult result = Verify(data, "file.exe", first, second, third);
        Assert.True(result.Success, result.Diagnostic);
        Assert.Equal(3, result.Signers.Count);
    }

    [Theory]
    [InlineData("Unsigned/WinPe/exe_unsigned.dat", "file.exe")]
    [InlineData("Unsigned/PowerShell/ps1_unsigned.dat", "file.ps1")]
    public void TimestampsPrimarySignature(string file, string fileName)
    {
        using X509Certificate2 certificate = CreateCertificate("CN=Primary");
        byte[] signed = Sign(File.ReadAllBytes(Path.Combine(Constants.FilesDir, file)), certificate, ExistingSignatureBehavior.Fail, fileName);
        byte[] original = Primary(signed, fileName).GetSignature();

        byte[] timestamped = CodeSign.TimestampData(signed, Options(HashAlgorithmName.SHA384), fileName: fileName).ToArray();

        SignerInfo signer = Primary(timestamped, fileName);
        Assert.Equal(original, signer.GetSignature());
        CryptographicAttributeObject attribute = Assert.Single(signer.UnsignedAttributes.Cast<CryptographicAttributeObject>());
        Assert.Equal(MsCounterSignOid, attribute.Oid.Value);
        Assert.True(Rfc3161TimestampToken.TryDecode(Assert.Single(attribute.Values.Cast<AsnEncodedData>()).RawData, out Rfc3161TimestampToken? token, out _));
        Assert.Equal(HashAlgorithmName.SHA384.ToOidString(), token.TokenInfo.HashAlgorithmId.Value);

        CodeSignVerificationResult result = Verify(timestamped, fileName, certificate);
        Assert.True(result.Success, result.Diagnostic);
        Assert.Equal(TimestampVerificationStatus.Trusted, Assert.Single(result.Signers).TimestampStatus);
    }
}