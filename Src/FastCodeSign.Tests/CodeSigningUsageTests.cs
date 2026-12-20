using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Genbox.FastCodeSign.Allocations;
using Genbox.FastCodeSign.Handlers;
using Genbox.FastCodeSign.Models;
using Genbox.FastCodeSign.Tests.Code;

namespace Genbox.FastCodeSign.Tests;

/// <summary>
/// Apple's code signing policy wants the code signing EKU on the leaf, even when the certificate has no EKU extension at all: codesign finds no identity for such a
/// certificate and its verifier reports "Invalid Extended Key Usage for policy". Windows signs with a certificate without an EKU extension, and trusts it.
/// </summary>
public class CodeSigningUsageTests
{
    private const string CodeSigning = "1.3.6.1.5.5.7.3.3";
    private const string ServerAuth = "1.3.6.1.5.5.7.3.1";

    private static byte[] ReadUnsigned() => File.ReadAllBytes(Path.Combine(Constants.FilesDir, "Unsigned/MachO/macho_unsigned.dat"));

    private static X509Certificate2 CreateCertificate(string? usage)
    {
        using RSA key = RSA.Create(2048);
        CertificateRequest request = new CertificateRequest($"CN=Usage {usage ?? "none"}", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);

        if (usage != null)
            request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid(usage)], false));

        return request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
    }

    [Theory]
    [InlineData(null)]
    [InlineData(ServerAuth)]
    public void MachObjectIsNotSignedWithoutCodeSigningUsage(string? usage)
    {
        using X509Certificate2 certificate = CreateCertificate(usage);
        MemoryAllocation allocation = new MemoryAllocation(ReadUnsigned());
        CodeSignProvider provider = CodeSignProvider.FromAllocation(allocation, new MachObjectFormatHandler());

        Assert.Throws<InvalidOperationException>(() => provider.CreateSignature(new SignOptions { Certificate = certificate }, new MachObjectFormatOptions { Identifier = "a" }));
    }

    [Theory]
    [InlineData(null, CertificateTrustStatus.Untrusted)]
    [InlineData(ServerAuth, CertificateTrustStatus.Untrusted)]
    [InlineData(CodeSigning, CertificateTrustStatus.Trusted)]
    public void MachObjectSignerNeedsCodeSigningUsageToBeTrusted(string? usage, CertificateTrustStatus expected)
    {
        using X509Certificate2 signing = CreateCertificate(CodeSigning);
        using X509Certificate2 certificate = CreateCertificate(usage);
        MemoryAllocation allocation = new MemoryAllocation(ReadUnsigned());
        CodeSignProvider provider = CodeSignProvider.FromAllocation(allocation, new MachObjectFormatHandler());

        // The signer refuses the certificate, so it signs with one that has the usage and the callback swaps in the certificate under test
        // CreateSignature invokes the callback synchronously.
        // ReSharper disable AccessToDisposedClosure
        Signature signature = provider.CreateSignature(new SignOptions { Certificate = signing }, new MachObjectFormatOptions { Identifier = "a" }, signer =>
        {
            signer.Certificate = certificate;
            signer.Certificates.Add(certificate);
        });

        // ReSharper restore AccessToDisposedClosure

        provider.WriteSignature(signature);

        CodeSignVerificationResult result = CodeSignProvider.FromData(allocation.GetSpan().ToArray(), new MachObjectFormatHandler()).VerifySignature(new CodeSignVerificationOptions
        {
            TrustMode = X509ChainTrustMode.CustomRootTrust,
            CustomTrustRoots = [certificate],
            RevocationMode = X509RevocationMode.NoCheck
        });

        Assert.Equal(SignatureIntegrityStatus.Valid, result.IntegrityStatus);
        Assert.Equal(expected, result.TrustStatus);
    }

    [Fact]
    public void PortableExecutableSignerWithoutUsageIsTrusted()
    {
        using X509Certificate2 certificate = CreateCertificate(null);
        byte[] signed = CodeSign.SignData(File.ReadAllBytes(Path.Combine(Constants.FilesDir, "Unsigned/WinPe/dll_unsigned.dat")), new SignOptions { Certificate = certificate }, "file.dll", true).ToArray();

        CodeSignVerificationResult result = CodeSignProvider.FromData(signed, null, "file.dll", true).VerifySignature(new CodeSignVerificationOptions
        {
            TrustMode = X509ChainTrustMode.CustomRootTrust,
            CustomTrustRoots = [certificate],
            RevocationMode = X509RevocationMode.NoCheck
        });

        Assert.Equal(CertificateTrustStatus.Trusted, result.TrustStatus);
    }
}