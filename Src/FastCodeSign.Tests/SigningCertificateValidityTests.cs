using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Genbox.FastCodeSign.Tests.Code;

namespace Genbox.FastCodeSign.Tests;

/// <summary>Like Windows (SignerSignEx3) and codesign, no format is signed with a certificate outside its validity period.</summary>
public class SigningCertificateValidityTests
{
    [Theory]
    [InlineData("Unsigned/WinPe/dll_unsigned.dat", "file.dll", -10, -1)]
    [InlineData("Unsigned/WinPe/dll_unsigned.dat", "file.dll", 1, 10)]
    [InlineData("Unsigned/MachO/macho_unsigned.dat", "macho_unsigned", -10, -1)]
    public void CertificateOutsideItsValidityPeriodDoesNotSign(string file, string fileName, int notBeforeDays, int notAfterDays)
    {
        using RSA key = RSA.Create(2048);
        CertificateRequest request = new CertificateRequest("CN=Validity", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid("1.3.6.1.5.5.7.3.3")], false));
        using X509Certificate2 certificate = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(notBeforeDays), DateTimeOffset.UtcNow.AddDays(notAfterDays));

        byte[] data = File.ReadAllBytes(Path.Combine(Constants.FilesDir, file));
        Assert.Throws<InvalidOperationException>(() => CodeSign.SignData(data, new SignOptions { Certificate = certificate }, fileName, true));
    }

    [Fact]
    public void ScriptIsNotSignedWithExpiredCertificate()
    {
        using RSA key = RSA.Create(2048);
        CertificateRequest request = new CertificateRequest("CN=Validity", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        using X509Certificate2 certificate = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-10), DateTimeOffset.UtcNow.AddDays(-1));

        Assert.Throws<InvalidOperationException>(() => CodeSign.SignData("Write-Output 1\r\n"u8.ToArray(), new SignOptions { Certificate = certificate }, "file.ps1"));
    }
}
