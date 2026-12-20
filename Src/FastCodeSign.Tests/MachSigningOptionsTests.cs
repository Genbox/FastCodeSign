using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Genbox.FastCodeSign.Enums;
using Genbox.FastCodeSign.Handlers;
using Genbox.FastCodeSign.MachObjects;
using Genbox.FastCodeSign.MachObjects.Enums;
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

    private const MachObjectPreserveMetadata PreserveAll = MachObjectPreserveMetadata.Identifier | MachObjectPreserveMetadata.Entitlements | MachObjectPreserveMetadata.Requirements | MachObjectPreserveMetadata.Flags | MachObjectPreserveMetadata.Runtime | MachObjectPreserveMetadata.LaunchConstraints;

    private static byte[] SignedWithMetadata()
    {
        Entitlements entitlements = new Entitlements();
        entitlements.Add("get-task-allow", true);
        Requirements requirements = new Requirements();
        requirements.Add(RequirementType.Designated, Expr.Ident("com.example.old"));

        return CodeSign.SignData(Unsigned(), new SignOptions { Certificate = null }, new MachObjectFormatOptions
        {
            Identifier = "com.example.old",
            SigningFlags = MachObjectSigningFlags.HardenedRuntime | MachObjectSigningFlags.Kill,
            RuntimeVersion = new Version(12, 1),
            Entitlements = entitlements,
            Requirements = requirements,
            LaunchConstraintSelf = new LaunchConstraint(new Dictionary<string, object>(StringComparer.Ordinal) { ["team-identifier"] = "ABCDE12345" })
        }, "macho_unsigned", true).ToArray();
    }

    private static string Identifier(byte[] codeDirectory)
    {
        int offset = (int)BinaryPrimitives.ReadUInt32BigEndian(codeDirectory.AsSpan(20));
        return Encoding.UTF8.GetString(codeDirectory.AsSpan(offset, codeDirectory.AsSpan(offset).IndexOf((byte)0)));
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

    [Fact]
    public void ExplicitIdentifierIsNotPrefixed() => Assert.Equal("tool", Identifier(CodeDirectory(new MachObjectFormatOptions { Identifier = "tool", IdentifierPrefix = "com.example." })));

    [Fact]
    public void ExplicitOptionsTakePrecedenceOverPreservedMetadata()
    {
        using X509Certificate2 certificate = Constants.GetCert();
        byte[] signed = CodeSign.SignData(SignedWithMetadata(), new SignOptions { Certificate = certificate, ExistingSignatureBehavior = ExistingSignatureBehavior.Replace }, new MachObjectFormatOptions
        {
            Identifier = "com.example.new",
            SigningFlags = MachObjectSigningFlags.Hard,
            PreserveMetadata = PreserveAll
        }, null, true).ToArray();

        byte[] codeDirectory = signed[signed.AsSpan().IndexOf((ReadOnlySpan<byte>)[0xfa, 0xde, 0x0c, 0x02])..];
        Assert.Equal("com.example.new", Identifier(codeDirectory));
        Assert.Equal(0x100U, BinaryPrimitives.ReadUInt32BigEndian(codeDirectory.AsSpan(12))); // hard; the explicit flags leave out the runtime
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
    public void IdentifierNeedsAFileName()
    {
        using X509Certificate2 certificate = Constants.GetCert();
        Assert.Throws<InvalidOperationException>(() => CodeSignProvider.FromData(Unsigned(), new MachObjectFormatHandler()).CreateSignature(new SignOptions { Certificate = certificate }));
    }

    // codesign refuses a size that is not a power of two, and signs with size 1 a file it then calls unsigned, as log2(1) is the 0 of "one page"
    [Theory]
    [InlineData(1)]
    [InlineData(3000)]
    [InlineData(-4096)]
    [InlineData(int.MinValue)]
    public void InvalidPageSizeIsRefused(int pageSize) => Assert.Throws<ArgumentOutOfRangeException>(() => CodeDirectory(new MachObjectFormatOptions { Identifier = "macho_unsigned", PageSize = pageSize }));

    // codesign refuses these with "an invalid runtime version was explicitly set"
    [Theory]
    [InlineData("256.0")]
    [InlineData("12.256")]
    [InlineData("12.3.256")]
    [InlineData("0.0")]
    [InlineData("0.0.0")]
    [InlineData("1.2.3.4")]
    public void InvalidRuntimeVersionIsRefused(string version) => Assert.Throws<ArgumentOutOfRangeException>(() => CodeDirectory(new MachObjectFormatOptions { Identifier = "macho_unsigned", SigningFlags = MachObjectSigningFlags.HardenedRuntime, RuntimeVersion = Version.Parse(version) }));

    [Theory]
    [InlineData(false, 0U)]
    [InlineData(true, 0x50U)] // Allow unsigned and JIT, without the main binary flag
    public void LibraryEntitlementsAreEmbeddedWhenForced(bool force, uint execSegFlags)
    {
        // The file type is all that tells a library from an executable here
        byte[] library = Unsigned();
        BinaryPrimitives.WriteUInt32LittleEndian(library.AsSpan(12), 6); // MH_DYLIB

        Entitlements entitlements = new Entitlements();
        entitlements.Add("get-task-allow", true);
        entitlements.Add("dynamic-codesigning", true);

        byte[] signed = CodeSign.SignData(library, new SignOptions { Certificate = null }, new MachObjectFormatOptions { Identifier = "macho_unsigned", Entitlements = entitlements, ForceLibraryEntitlements = force }, "macho_unsigned", true).ToArray();

        int cd = signed.AsSpan().IndexOf((ReadOnlySpan<byte>)[0xfa, 0xde, 0x0c, 0x02]);
        Assert.Equal(force ? 7U : 2U, BinaryPrimitives.ReadUInt32BigEndian(signed.AsSpan(cd + 24)));
        Assert.Equal(execSegFlags, (uint)BinaryPrimitives.ReadUInt64BigEndian(signed.AsSpan(cd + 80)));
        Assert.Equal(force, signed.AsSpan().IndexOf("dynamic-codesigning"u8) >= 0);
    }

    [Fact]
    public void MetadataIsPreserved()
    {
        byte[] old = SignedWithMetadata();
        using X509Certificate2 certificate = Constants.GetCert();
        byte[] signed = CodeSign.SignData(old, new SignOptions { Certificate = certificate, ExistingSignatureBehavior = ExistingSignatureBehavior.Replace }, new MachObjectFormatOptions { PreserveMetadata = PreserveAll }, null, true).ToArray();

        byte[] codeDirectory = signed[signed.AsSpan().IndexOf((ReadOnlySpan<byte>)[0xfa, 0xde, 0x0c, 0x02])..];
        Assert.Equal("com.example.old", Identifier(codeDirectory));
        Assert.Equal(0x10200U, BinaryPrimitives.ReadUInt32BigEndian(codeDirectory.AsSpan(12))); // kill, runtime; not adhoc
        Assert.Equal(0x000C0100U, BinaryPrimitives.ReadUInt32BigEndian(codeDirectory.AsSpan(88)));
        Assert.Equal(8U, BinaryPrimitives.ReadUInt32BigEndian(codeDirectory.AsSpan(24))); // The self constraint, in slot 8, is the last special slot

        // The entitlements and the requirements are kept byte for byte
        foreach (byte[] magic in (byte[][])[[0xfa, 0xde, 0x71, 0x71], [0xfa, 0xde, 0x0c, 0x01], [0xfa, 0xde, 0x81, 0x81]])
        {
            int at = old.AsSpan().IndexOf(magic);
            byte[] blob = old.AsSpan(at, (int)BinaryPrimitives.ReadUInt32BigEndian(old.AsSpan(at + 4))).ToArray();
            Assert.True(signed.AsSpan().IndexOf(blob) >= 0);
        }
    }

    [Theory]
    [InlineData(0, 0)]
    [InlineData(2, 1)]
    [InlineData(1024, 10)]
    [InlineData(16384, 14)]
    [InlineData(1 << 30, 30)]
    public void PageSizeIsWrittenAndVerified(int pageSize, byte log2)
    {
        byte[] data = CodeSign.SignData(Unsigned(), new SignOptions { Certificate = null }, new MachObjectFormatOptions { Identifier = "macho_unsigned", PageSize = pageSize }, "macho_unsigned", true).ToArray();

        int cd = data.AsSpan().IndexOf((ReadOnlySpan<byte>)[0xfa, 0xde, 0x0c, 0x02]);
        uint codeLimit = BinaryPrimitives.ReadUInt32BigEndian(data.AsSpan(cd + 32));
        uint slots = pageSize == 0 ? 1 : (uint)(((codeLimit + (ulong)pageSize) - 1) / (ulong)pageSize);

        Assert.Equal(log2, data[cd + 39]);
        Assert.Equal(slots, BinaryPrimitives.ReadUInt32BigEndian(data.AsSpan(cd + 28)));
        Assert.Equal(SignatureIntegrityStatus.Valid, CodeSignProvider.FromData(data, new MachObjectFormatHandler()).VerifySignature().IntegrityStatus);
    }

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

    [Fact]
    public void UnknownFlagsAreRefused() => Assert.Throws<ArgumentOutOfRangeException>(() => CodeDirectory(new MachObjectFormatOptions { Identifier = "macho_unsigned", SigningFlags = (MachObjectSigningFlags)64 }));
}