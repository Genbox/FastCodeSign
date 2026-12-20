using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Genbox.FastCodeSign.Models;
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

    /// <summary>
    /// Each format follows its platform's tools on expiry by default: codesign accepts a Mach-O signature after its certificate expires, unless asked to consider
    /// expiration, and Windows does not accept a PE signature. <see cref="CodeSignVerificationOptions.ConsiderExpiration" /> overrides both.
    /// </summary>
    [Theory]
    [InlineData("Unsigned/MachO/macho_unsigned.dat", "macho_unsigned", null, true)]
    [InlineData("Unsigned/MachO/macho_unsigned.dat", "macho_unsigned", true, false)]
    [InlineData("Unsigned/WinPe/dll_unsigned.dat", "file.dll", null, false)]
    [InlineData("Unsigned/WinPe/dll_unsigned.dat", "file.dll", false, true)]
    public void ExpiredSignerIsTrustedAsThePlatformDecides(string file, string fileName, bool? considerExpiration, bool trusted)
    {
        using RSA key = RSA.Create(2048);
        CertificateRequest request = new CertificateRequest("CN=Expiry", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid("1.3.6.1.5.5.7.3.3")], false));
        using X509Certificate2 valid = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(10));
        using X509Certificate2 expired = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-10), DateTimeOffset.UtcNow.AddDays(-1));

        // A certificate outside its validity period does not sign, so sign with a valid one and embed the expired one, which has the same key
        CodeSignProvider provider = CodeSignProvider.FromData(File.ReadAllBytes(Path.Combine(Constants.FilesDir, file)), null, fileName, true);

        // CreateSignature invokes the callback synchronously.
        // ReSharper disable AccessToDisposedClosure
        provider.WriteSignature(provider.CreateSignature(new SignOptions { Certificate = valid }, null, signer =>
        {
            signer.Certificate = expired;
            signer.Certificates.Clear();
            signer.Certificates.Add(expired);
        }));

        // ReSharper restore AccessToDisposedClosure

        CodeSignVerificationResult result = provider.VerifySignature(new CodeSignVerificationOptions
        {
            TrustMode = X509ChainTrustMode.CustomRootTrust,
            CustomTrustRoots = [expired],
            RevocationMode = X509RevocationMode.NoCheck,
            ConsiderExpiration = considerExpiration
        });

        Assert.Equal(SignatureIntegrityStatus.Valid, result.IntegrityStatus);
        Assert.Equal(trusted, result.Success);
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