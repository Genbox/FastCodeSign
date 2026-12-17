using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;
using Genbox.FastCodeSign.Enums;
using Genbox.FastCodeSign.Models;
using Genbox.FastCodeSign.Tests.Code;

namespace Genbox.FastCodeSign.Tests;

/// <summary>
/// <see cref="ExistingSignatureBehavior.Append" /> adds a signature as signtool /as does: as a value of the unsigned Ms-SpcNestedSignature attribute of the first
/// signer, numbered with a signed sequenceNumber attribute. Windows nests signatures only in PE files.
/// </summary>
public class AppendSignatureTests
{
    private const string NestedSignatureOid = "1.3.6.1.4.1.311.2.4.1";
    private const string SequenceNumberOid = "1.2.840.113549.1.9.25.4";

    [Fact]
    public void AppendNestsNumberedSignaturesInTheFirstSigner()
    {
        using X509Certificate2 first = CreateCertificate("CN=First");
        using X509Certificate2 second = CreateCertificate("CN=Second");
        using X509Certificate2 third = CreateCertificate("CN=Third");

        byte[] data = File.ReadAllBytes(Path.Combine(Constants.FilesDir, "Unsigned/WinPe/exe_unsigned.dat"));
        data = Sign(data, first, HashAlgorithmName.SHA1, ExistingSignatureBehavior.Fail);
        byte[] original = CodeSignProvider.FromData(data.ToArray(), fileName: "file.exe").GetSignature()!.SignerInfos[0].GetSignature();

        data = Sign(data, second, HashAlgorithmName.SHA256, ExistingSignatureBehavior.Append);
        data = Sign(data, third, HashAlgorithmName.SHA512, ExistingSignatureBehavior.Append);

        CodeSignProvider provider = CodeSignProvider.FromData(data, fileName: "file.exe");
        SignerInfo primary = Assert.Single(provider.GetSignature()!.SignerInfos.Cast<SignerInfo>());
        Assert.Equal(original, primary.GetSignature());

        // One attribute with a value per appended signature, in the order they were added
        CryptographicAttributeObject nested = Assert.Single(primary.UnsignedAttributes.Cast<CryptographicAttributeObject>(), x => x.Oid.Value == NestedSignatureOid);
        Assert.Equal(2, nested.Values.Count);

        for (int i = 0; i < nested.Values.Count; i++)
        {
            SignedCms cms = new SignedCms();
            cms.Decode(nested.Values[i].RawData);
            SignerInfo signer = cms.SignerInfos[0];

            Assert.Equal(i == 0 ? second.Thumbprint : third.Thumbprint, signer.Certificate!.Thumbprint);
            CryptographicAttributeObject sequence = Assert.Single(signer.SignedAttributes.Cast<CryptographicAttributeObject>(), x => x.Oid.Value == SequenceNumberOid);
            Assert.Equal(i + 1, (int)new AsnReader(sequence.Values[0].RawData, AsnEncodingRules.DER).ReadInteger());
        }

        CodeSignVerificationResult result = provider.VerifySignature(new CodeSignVerificationOptions
        {
            TrustMode = X509ChainTrustMode.CustomRootTrust,
            CustomTrustRoots = [first, second, third],
            RevocationMode = X509RevocationMode.NoCheck
        });

        Assert.Equal(SignatureIntegrityStatus.Valid, result.IntegrityStatus);
        Assert.Equal(CertificateTrustStatus.Trusted, result.TrustStatus);
        Assert.Equal(3, result.Signers.Count);
    }

    [Fact]
    public void AppendToUnsignedFileSignsIt()
    {
        using X509Certificate2 certificate = CreateCertificate("CN=Only");
        byte[] data = Sign(File.ReadAllBytes(Path.Combine(Constants.FilesDir, "Unsigned/WinPe/dll_unsigned.dat")), certificate, HashAlgorithmName.SHA256, ExistingSignatureBehavior.Append);

        SignerInfo signer = Assert.Single(CodeSignProvider.FromData(data, fileName: "file.dll").GetSignature()!.SignerInfos.Cast<SignerInfo>());
        Assert.Empty(signer.UnsignedAttributes);
        Assert.DoesNotContain(signer.SignedAttributes.Cast<CryptographicAttributeObject>(), x => x.Oid.Value == SequenceNumberOid);
    }

    [Theory]
    [InlineData("Unsigned/PowerShell/ps1_unsigned.dat", "file.ps1", false)]
    [InlineData("Unsigned/PowerShell/ps1_unsigned.dat", "file.ps1", true)]
    [InlineData("Unsigned/MachO/macho_unsigned.dat", "file", false)]
    public void AppendIsRefusedForFormatsWithoutNestedSignatures(string file, string fileName, bool signed)
    {
        using X509Certificate2 certificate = CreateCertificate("CN=Refused");
        byte[] data = File.ReadAllBytes(Path.Combine(Constants.FilesDir, file));
        if (signed)
            data = Sign(data, certificate, HashAlgorithmName.SHA256, ExistingSignatureBehavior.Fail, fileName);

        Assert.Throws<NotSupportedException>(() => Sign(data, certificate, HashAlgorithmName.SHA256, ExistingSignatureBehavior.Append, fileName));
    }

    private static byte[] Sign(byte[] data, X509Certificate2 certificate, HashAlgorithmName hash, ExistingSignatureBehavior behavior, string fileName = "file.exe")
        => CodeSign.SignData(data, new SignOptions { Certificate = certificate, HashAlgorithm = hash, ExistingSignatureBehavior = behavior }, fileName).ToArray();

    private static X509Certificate2 CreateCertificate(string subject)
    {
        using RSA key = RSA.Create(2048);
        CertificateRequest request = new CertificateRequest(subject, key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid("1.3.6.1.5.5.7.3.3")], false));
        return request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(10));
    }
}
