using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;
using Genbox.FastCodeSign.Tests.Code;

namespace Genbox.FastCodeSign.Tests;

/// <summary>
/// Like Windows (SignerSignEx3), an Authenticode signature carries the optional SpcStatementType attribute only when the certificate has the code signing EKU,
/// not when it has no EKU extension or only other EKUs.
/// </summary>
public class StatementTypeTests
{
    private const string SpcStatementTypeOid = "1.3.6.1.4.1.311.2.1.11";

    [Theory]
    [InlineData("Unsigned/WinPe/dll_unsigned.dat", "file.dll", "1.3.6.1.5.5.7.3.3", true)]
    [InlineData("Unsigned/WinPe/dll_unsigned.dat", "file.dll", "1.3.6.1.5.5.7.3.1", false)]
    [InlineData("Unsigned/WinPe/dll_unsigned.dat", "file.dll", null, false)]
    [InlineData(null, "file.ps1", "1.3.6.1.5.5.7.3.3", true)]
    [InlineData(null, "file.ps1", null, false)]
    public void StatementTypeOnlyWithCodeSigningUsage(string? file, string fileName, string? eku, bool written)
    {
        using RSA key = RSA.Create(2048);
        CertificateRequest request = new CertificateRequest("CN=Statement", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        if (eku != null)
            request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid(eku)], false));

        using X509Certificate2 certificate = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(10));

        byte[] data = file == null ? "Write-Output 1\r\n"u8.ToArray() : File.ReadAllBytes(Path.Combine(Constants.FilesDir, file));
        CodeSignProvider provider = CodeSignProvider.FromData(data, null, fileName, true);
        provider.WriteSignature(provider.CreateSignature(new SignOptions { Certificate = certificate }));

        SignedCms cms = Assert.IsType<SignedCms>(provider.GetSignature());
        Assert.Equal(written, cms.SignerInfos[0].SignedAttributes.Cast<CryptographicAttributeObject>().Any(x => x.Oid.Value == SpcStatementTypeOid));
    }
}
