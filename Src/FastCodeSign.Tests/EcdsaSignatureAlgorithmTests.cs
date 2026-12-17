using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;
using Genbox.FastCodeSign.Models;
using Genbox.FastCodeSign.Tests.Code;

namespace Genbox.FastCodeSign.Tests;

/// <summary>
/// Each format names an ECDSA signature as its platform's tools do: Windows formats by the key type, id-ecPublicKey with NULL parameters, as SignerSignEx3
/// writes, and Mach-O files by ecdsa-with-SHA256 with absent parameters, as codesign writes. Either verifies.
/// </summary>
public class EcdsaSignatureAlgorithmTests
{
    // AlgorithmIdentifier { id-ecPublicKey, NULL }. A certificate's key names its curve there instead, so only the signer can hold this.
    private static readonly byte[] EcPublicKeyWithNull = Convert.FromHexString("300B06072A8648CE3D02010500");

    [Theory]
    [InlineData("Unsigned/WinPe/dll_unsigned.dat", "file.dll", true)]
    [InlineData(null, "file.ps1", true)]
    [InlineData("Unsigned/MachO/macho_unsigned.dat", "macho_unsigned", false)]
    public void SignatureAlgorithmFollowsThePlatform(string? file, string fileName, bool windows)
    {
        using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        CertificateRequest request = new CertificateRequest("CN=Ecdsa", key, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid("1.3.6.1.5.5.7.3.3")], false));
        using X509Certificate2 certificate = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(10));

        byte[] data = file == null ? "Write-Output 1\r\n"u8.ToArray() : File.ReadAllBytes(Path.Combine(Constants.FilesDir, file));
        CodeSignProvider provider = CodeSignProvider.FromData(data, null, fileName, true);
        provider.WriteSignature(provider.CreateSignature(new SignOptions { Certificate = certificate }));

        SignedCms cms = Assert.IsType<SignedCms>(provider.GetSignature());
        byte[] encoded = cms.Encode();
        Assert.Equal(windows ? "1.2.840.10045.2.1" : "1.2.840.10045.4.3.2", cms.SignerInfos[0].SignatureAlgorithm.Value);
        Assert.Equal(windows, encoded.AsSpan().IndexOf(EcPublicKeyWithNull) >= 0);

        CodeSignVerificationResult result = provider.VerifySignature(new CodeSignVerificationOptions
        {
            TrustMode = X509ChainTrustMode.CustomRootTrust,
            CustomTrustRoots = [certificate],
            RevocationMode = X509RevocationMode.NoCheck
        });

        Assert.True(result.Success, result.Diagnostic);
    }
}
