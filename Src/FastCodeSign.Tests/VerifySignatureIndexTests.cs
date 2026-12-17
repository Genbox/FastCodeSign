using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;
using Genbox.FastCodeSign.Enums;
using Genbox.FastCodeSign.Models;
using Genbox.FastCodeSign.Tests.Code;

namespace Genbox.FastCodeSign.Tests;

/// <summary><see cref="CodeSignVerificationOptions.SignatureIndex" /> verifies one signature alone, numbered as signtool verify /ds numbers them.</summary>
public sealed class VerifySignatureIndexTests : IDisposable
{
    private const string NestedSignatureOid = "1.3.6.1.4.1.311.2.4.1";

    private readonly X509Certificate2 _first = CreateCertificate("CN=First");
    private readonly X509Certificate2 _second = CreateCertificate("CN=Second");
    private readonly X509Certificate2 _third = CreateCertificate("CN=Third");

    public void Dispose()
    {
        _first.Dispose();
        _second.Dispose();
        _third.Dispose();
    }

    [Fact]
    public void VerifiesEverySignatureByDefault()
    {
        CodeSignVerificationResult result = Verify(SignThree(), null);

        Assert.True(result.Success, result.Diagnostic);
        Assert.Equal(3, result.Signers.Count);
    }

    [Theory]
    [InlineData(0, "CN=First")]
    [InlineData(1, "CN=Third")]
    [InlineData(2, "CN=Second")]
    public void VerifiesChosenSignatureAlone(int index, string subject)
    {
        CodeSignVerificationResult result = Verify(SignThree(), index);

        Assert.True(result.Success, result.Diagnostic);
        Assert.Equal(subject, Assert.Single(result.Signers).Certificate!.Subject);
    }

    [Fact]
    public void ReportsMissingSignatureAsNotSigned()
    {
        CodeSignVerificationResult result = Verify(SignThree(), 3);

        Assert.Equal(SignatureIntegrityStatus.NotSigned, result.IntegrityStatus);
        Assert.Empty(result.Signers);
    }

    [Fact]
    public void IgnoresBrokenSignatureThatIsNotChosen()
    {
        byte[] data = SignThree();
        SignedCms primary = CodeSignProvider.FromData(data.ToArray(), fileName: "file.exe").GetSignature()!;
        SignedCms second = primary.SignerInfos[0].UnsignedAttributes.Cast<CryptographicAttributeObject>()
                                  .Where(static x => x.Oid.Value == NestedSignatureOid)
                                  .SelectMany(static x => x.Values.Cast<AsnEncodedData>())
                                  .Select(static x =>
                                  {
                                      SignedCms cms = new SignedCms();
                                      cms.Decode(x.RawData);
                                      return cms;
                                  })
                                  .Single(static x => x.SignerInfos[0].Certificate!.Subject == "CN=Second");

        byte[] value = second.SignerInfos[0].GetSignature();
        int at = data.AsSpan().IndexOf(value);
        data[at + 10] ^= 1;

        Assert.False(Verify(data, null).Success);
        Assert.False(Verify(data, 2).Success);
        Assert.True(Verify(data, 0).Success);
        Assert.True(Verify(data, 1).Success);
    }

    [Fact]
    public void RefusesNegativeIndex() => Assert.Throws<ArgumentOutOfRangeException>(static () => new CodeSignVerificationOptions { SignatureIndex = -1 });

    private byte[] SignThree()
    {
        byte[] data = Sign(File.ReadAllBytes(Path.Combine(Constants.FilesDir, "Unsigned/WinPe/exe_unsigned.dat")), _first, ExistingSignatureBehavior.Fail);
        data = Sign(data, _second, ExistingSignatureBehavior.Append);
        return Sign(data, _third, ExistingSignatureBehavior.Append);
    }

    private CodeSignVerificationResult Verify(byte[] data, int? index) => CodeSignProvider.FromData(data, fileName: "file.exe").VerifySignature(new CodeSignVerificationOptions
    {
        TrustMode = X509ChainTrustMode.CustomRootTrust,
        CustomTrustRoots = [_first, _second, _third],
        RevocationMode = X509RevocationMode.NoCheck,
        SignatureIndex = index
    });

    private static byte[] Sign(byte[] data, X509Certificate2 certificate, ExistingSignatureBehavior behavior)
        => CodeSign.SignData(data, new SignOptions { Certificate = certificate, ExistingSignatureBehavior = behavior }, "file.exe").ToArray();

    private static X509Certificate2 CreateCertificate(string subject)
    {
        using RSA key = RSA.Create(2048);
        CertificateRequest request = new CertificateRequest(subject, key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid("1.3.6.1.5.5.7.3.3")], false));
        return request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(10));
    }
}
