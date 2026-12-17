using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Genbox.FastCodeSign.Handlers;
using Genbox.FastCodeSign.MachObjects;
using Genbox.FastCodeSign.Models;
using Genbox.FastCodeSign.Tests.Code;

namespace Genbox.FastCodeSign.Tests;

/// <summary>codesign's signing options for Mach-O files, checked on the CodeDirectory FastCodeSign writes.</summary>
public class MachSigningOptionsTests
{
    private static byte[] Unsigned() => File.ReadAllBytes(Path.Combine(Constants.FilesDir, "Unsigned/MachO/macho_unsigned.dat"));

    private static byte[] CodeDirectory(MachObjectFormatOptions options)
    {
        using X509Certificate2 certificate = Constants.GetCert();
        return CodeSignProvider.FromData(Unsigned(), new MachObjectFormatHandler()).CreateSignature(new SignOptions { Certificate = certificate }, options).SignedCms!.ContentInfo.Content;
    }

    [Theory]
    [InlineData(MachObjectSigningFlags.Host, 0x1U)]
    [InlineData(MachObjectSigningFlags.Hard, 0x100U)]
    [InlineData(MachObjectSigningFlags.Kill, 0x200U)]
    [InlineData(MachObjectSigningFlags.Expires, 0x400U)]
    [InlineData(MachObjectSigningFlags.LibraryValidation, 0x2000U)]
    [InlineData(MachObjectSigningFlags.HardenedRuntime, 0x10000U)]
    [InlineData(MachObjectSigningFlags.Kill | MachObjectSigningFlags.Hard | MachObjectSigningFlags.Host | MachObjectSigningFlags.Expires | MachObjectSigningFlags.LibraryValidation, 0x2701U)] // codesign -o kill,hard,host,expires,library
    public void FlagsAreWrittenAsCodesignWritesThem(MachObjectSigningFlags flags, uint expected)
    {
        byte[] codeDirectory = CodeDirectory(new MachObjectFormatOptions { Identifier = "macho_unsigned", SigningFlags = flags });
        Assert.Equal(expected, BinaryPrimitives.ReadUInt32BigEndian(codeDirectory.AsSpan(12)));
    }

    [Fact]
    public void UnknownFlagsAreRefused() => Assert.Throws<ArgumentOutOfRangeException>(() => CodeDirectory(new MachObjectFormatOptions { Identifier = "macho_unsigned", SigningFlags = (MachObjectSigningFlags)64 }));

    [Theory]
    [InlineData("12.3.4", 0x000C0304U)]
    [InlineData("12.3", 0x000C0300U)]
    [InlineData("255.255.255", 0x00FFFFFFU)]
    [InlineData("0.0.1", 0x00000001U)]
    public void RuntimeVersionReplacesTheSdkVersion(string version, uint expected)
    {
        byte[] codeDirectory = CodeDirectory(new MachObjectFormatOptions { Identifier = "macho_unsigned", SigningFlags = MachObjectSigningFlags.HardenedRuntime, RuntimeVersion = Version.Parse(version) });

        Assert.Equal(0x20500U, BinaryPrimitives.ReadUInt32BigEndian(codeDirectory.AsSpan(8)));
        Assert.Equal(expected, BinaryPrimitives.ReadUInt32BigEndian(codeDirectory.AsSpan(88)));
    }

    [Fact]
    public void RuntimeVersionWithoutTheRuntimeIsIgnored()
    {
        byte[] codeDirectory = CodeDirectory(new MachObjectFormatOptions { Identifier = "macho_unsigned", RuntimeVersion = new Version(12, 3, 4) });
        Assert.Equal(0x20400U, BinaryPrimitives.ReadUInt32BigEndian(codeDirectory.AsSpan(8)));
    }

    // codesign refuses these with "an invalid runtime version was explicitly set"
    [Theory]
    [InlineData("256.0")]
    [InlineData("12.256")]
    [InlineData("12.3.256")]
    [InlineData("0.0")]
    [InlineData("0.0.0")]
    [InlineData("1.2.3.4")]
    public void InvalidRuntimeVersionIsRefused(string version)
        => Assert.Throws<ArgumentOutOfRangeException>(() => CodeDirectory(new MachObjectFormatOptions { Identifier = "macho_unsigned", SigningFlags = MachObjectSigningFlags.HardenedRuntime, RuntimeVersion = Version.Parse(version) }));

    [Theory]
    [InlineData("tool", null, "tool")]
    [InlineData("libfoo.1.2.3.dylib", null, "libfoo.1")]
    [InlineData("tool", "com.example.", "com.example.tool")]
    [InlineData("libfoo.1.dylib", "com.example.", "libfoo.1")] // Already has a dot
    public void IdentifierIsDerivedFromTheFileName(string fileName, string? prefix, string expected)
    {
        using X509Certificate2 certificate = Constants.GetCert();
        Signature signature = CodeSignProvider.FromData(Unsigned(), null, fileName, true).CreateSignature(new SignOptions { Certificate = certificate }, new MachObjectFormatOptions { IdentifierPrefix = prefix });
        Assert.Equal(expected, Identifier(signature.SignedCms!.ContentInfo.Content));
    }

    [Fact]
    public void ExplicitIdentifierIsNotPrefixed()
        => Assert.Equal("tool", Identifier(CodeDirectory(new MachObjectFormatOptions { Identifier = "tool", IdentifierPrefix = "com.example." })));

    [Fact]
    public void IdentifierNeedsAFileName()
    {
        using X509Certificate2 certificate = Constants.GetCert();
        Assert.Throws<InvalidOperationException>(() => CodeSignProvider.FromData(Unsigned(), new MachObjectFormatHandler()).CreateSignature(new SignOptions { Certificate = certificate }));
    }

    private static string Identifier(byte[] codeDirectory)
    {
        int offset = (int)BinaryPrimitives.ReadUInt32BigEndian(codeDirectory.AsSpan(20));
        return System.Text.Encoding.UTF8.GetString(codeDirectory.AsSpan(offset, codeDirectory.AsSpan(offset).IndexOf((byte)0)));
    }

    /// <summary>A signature with the expires flag is checked for expiry whatever the verifier asks for, as codesign does (kSecCodeSignatureForceExpiration).</summary>
    [Theory]
    [InlineData(MachObjectSigningFlags.None, null, true)]
    [InlineData(MachObjectSigningFlags.None, false, true)]
    [InlineData(MachObjectSigningFlags.Expires, null, false)]
    [InlineData(MachObjectSigningFlags.Expires, false, false)]
    public void ExpiresFlagForcesExpiryCheck(MachObjectSigningFlags flags, bool? considerExpiration, bool trusted)
    {
        using RSA key = RSA.Create(2048);
        CertificateRequest request = new CertificateRequest("CN=Expires", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid("1.3.6.1.5.5.7.3.3")], false));
        using X509Certificate2 certificate = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(10));

        CodeSignProvider provider = CodeSignProvider.FromData(Unsigned(), new MachObjectFormatHandler());
        provider.WriteSignature(provider.CreateSignature(new SignOptions { Certificate = certificate }, new MachObjectFormatOptions { Identifier = "macho_unsigned", SigningFlags = flags }));

        CodeSignVerificationResult result = provider.VerifySignature(new CodeSignVerificationOptions
        {
            TrustMode = X509ChainTrustMode.CustomRootTrust,
            CustomTrustRoots = [certificate],
            RevocationMode = X509RevocationMode.NoCheck,
            VerificationTime = DateTime.UtcNow.AddDays(20),
            ConsiderExpiration = considerExpiration
        });

        Assert.Equal(SignatureIntegrityStatus.Valid, result.IntegrityStatus);
        Assert.Equal(trusted ? CertificateTrustStatus.Trusted : CertificateTrustStatus.Untrusted, result.TrustStatus);
    }
}