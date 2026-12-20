using System.Buffers.Binary;
using System.Security.Cryptography.X509Certificates;
using Genbox.FastCodeSign.Allocations;
using Genbox.FastCodeSign.Enums;
using Genbox.FastCodeSign.Handlers;
using Genbox.FastCodeSign.Internal.MachObject;
using Genbox.FastCodeSign.Models;
using Genbox.FastCodeSign.Tests.Code;

namespace Genbox.FastCodeSign.Tests;

/// <summary>Ad hoc signing, as codesign -s - does it: no certificate, no CMS, and the code identified by its CDHash.</summary>
public class AdHocSigningTests
{
    private static readonly SignOptions AdHoc = new SignOptions { Certificate = null };

    private static byte[] SignedAdHoc() => CodeSign.SignData(File.ReadAllBytes(Path.Combine(Constants.FilesDir, "Unsigned/MachO/macho_unsigned.dat")), AdHoc, new MachObjectFormatOptions { Identifier = "macho_unsigned" }, "macho_unsigned", true).ToArray();

    private static int IndexOf(byte[] data, byte[] value) => data.AsSpan().IndexOf(value);

    private static int Count(byte[] data, byte[] value)
    {
        int count = 0;
        ReadOnlySpan<byte> remaining = data;

        while (!remaining.IsEmpty)
        {
            int index = remaining.IndexOf(value);
            if (index < 0)
                break;

            count++;
            remaining = remaining[(index + 1)..];
        }

        return count;
    }

    [Fact]
    public void BlobsAreWrittenAsCodesignWritesThem()
    {
        byte[] data = SignedAdHoc();

        // codesign writes an empty requirement set, and an empty blob wrapper in the signature slot
        Assert.Equal(1, Count(data, [0xfa, 0xde, 0x0c, 0x01, 0, 0, 0, 12, 0, 0, 0, 0]));
        Assert.Equal(1, Count(data, [0xfa, 0xde, 0x0b, 0x01, 0, 0, 0, 8]));

        int codeDirectory = IndexOf(data, [0xfa, 0xde, 0x0c, 0x02]);
        Assert.Equal(0x2U, BinaryPrimitives.ReadUInt32BigEndian(data.AsSpan(codeDirectory + 12)) & 0x2U); // adhoc
        Assert.Equal(0U, BinaryPrimitives.ReadUInt32BigEndian(data.AsSpan(codeDirectory + 48))); // no team
    }

    [Fact]
    public void ChangedCodeDirectoryIsInvalid()
    {
        byte[] data = SignedAdHoc();
        int codeDirectory = IndexOf(data, [0xfa, 0xde, 0x0c, 0x02]);
        int hashOffset = (int)BinaryPrimitives.ReadUInt32BigEndian(data.AsSpan(codeDirectory + 16));
        data[codeDirectory + hashOffset] ^= 0xFF; // The hash of the first page

        CodeSignVerificationResult result = CodeSignProvider.FromData(data, null, "macho_unsigned", true).VerifySignature();
        Assert.Equal(SignatureIntegrityStatus.Invalid, result.IntegrityStatus);
    }

    [Fact]
    public void ChangedCodeIsInvalid()
    {
        byte[] data = SignedAdHoc();
        data[0x1000] ^= 0xFF; // A code page that the CodeDirectory hashes

        CodeSignVerificationResult result = CodeSignProvider.FromData(data, null, "macho_unsigned", true).VerifySignature();
        Assert.Equal(SignatureIntegrityStatus.Invalid, result.IntegrityStatus);
    }

    /// <summary>codesign gives ad hoc code an implicit identifier without a dot a unique suffix: "UUID" and the LC_UUID of the code, in hex.</summary>
    [Fact]
    public void ImplicitAdHocIdentifierIsMadeUnique()
    {
        byte[] data = File.ReadAllBytes(Path.Combine(Constants.FilesDir, "Unsigned/MachO/macho_unsigned.dat"));
        MachOContext context = MachOContext.Create(data);
        Assert.NotNull(context.UuidCommand);

        string expected = "tool-55554944" + Convert.ToHexStringLower(data.AsSpan(context.UuidCommand.Value.Offset + 8, 16));
        Assert.Equal(expected, CodeIdentifier.Implicit("tool", null, true, data));
        Assert.Equal("tool", CodeIdentifier.Implicit("tool", null, false, data));
        Assert.Equal("com.example.tool", CodeIdentifier.Implicit("tool", "com.example.", true, data));
        Assert.Equal("com.example.tool", CodeIdentifier.Implicit("com.example.tool", null, true, data));
    }

    [Theory]
    [InlineData("Unsigned/WinPe/dll_unsigned.dat", "file.dll")]
    [InlineData("Unsigned/PowerShell/ps1_unsigned.dat", "file.ps1")]
    public void OtherFormatsNeedACertificate(string file, string fileName) => Assert.Throws<NotSupportedException>(() => CodeSign.SignData(File.ReadAllBytes(Path.Combine(Constants.FilesDir, file)), AdHoc, fileName, true));

    /// <summary>codesign --remove-signature shrinks the __LINKEDIT file size, but leaves its vmsize and the padding before the signature as signing made them.</summary>
    [Fact]
    public void RemovalLeavesLinkEditVmSize()
    {
        byte[] signed = SignedAdHoc();
        int linkEdit = IndexOf(signed, "__LINKEDIT"u8.ToArray()) - 8; // segname follows cmd and cmdsize
        ulong vmSize = BinaryPrimitives.ReadUInt64LittleEndian(signed.AsSpan(linkEdit + 32));
        ulong fileSize = BinaryPrimitives.ReadUInt64LittleEndian(signed.AsSpan(linkEdit + 48));
        uint signatureSize = BinaryPrimitives.ReadUInt32LittleEndian(signed.AsSpan(IndexOf(signed, [0x1d, 0, 0, 0, 0x10, 0, 0, 0]) + 12)); // LC_CODE_SIGNATURE datasize

        MemoryAllocation allocation = new MemoryAllocation(signed);
        Assert.True(CodeSignProvider.FromAllocation(allocation, null, "macho_unsigned", true).TryRemoveSignature(true));
        byte[] removed = allocation.GetSpan().ToArray();

        Assert.Equal(vmSize, BinaryPrimitives.ReadUInt64LittleEndian(removed.AsSpan(linkEdit + 32)));
        Assert.Equal(fileSize - signatureSize, BinaryPrimitives.ReadUInt64LittleEndian(removed.AsSpan(linkEdit + 48)));
        Assert.Equal(signed.Length - (int)signatureSize, removed.Length);
    }

    [Fact]
    public void ResignsAnAdHocSignature()
    {
        using X509Certificate2 certificate = Constants.GetCert();
        byte[] data = CodeSign.SignData(SignedAdHoc(), new SignOptions { Certificate = certificate, ExistingSignatureBehavior = ExistingSignatureBehavior.Replace }, new MachObjectFormatOptions { Identifier = "macho_unsigned" }, "macho_unsigned", true).ToArray();

        Assert.Single(CodeSignProvider.FromData(data, null, "macho_unsigned", true).GetSignatures());
    }

    [Fact]
    public void SignatureHasNoCms()
    {
        CodeSignProvider provider = CodeSignProvider.FromData(File.ReadAllBytes(Path.Combine(Constants.FilesDir, "Unsigned/MachO/macho_unsigned.dat")), new MachObjectFormatHandler());
        Signature signature = provider.CreateSignature(AdHoc, new MachObjectFormatOptions { Identifier = "macho_unsigned" });

        Assert.Null(signature.SignedCms);
        Assert.Empty(signature.SignedCmsSignatures);
    }

    [Fact]
    public void VerifiesWithoutCertificate()
    {
        CodeSignProvider provider = CodeSignProvider.FromData(SignedAdHoc(), null, "macho_unsigned", true);

        Assert.True(provider.HasSignature());
        Assert.Empty(provider.GetSignatures());

        CodeSignVerificationResult result = provider.VerifySignature();
        Assert.Equal(SignatureIntegrityStatus.Valid, result.IntegrityStatus);
        Assert.Equal(CertificateTrustStatus.NoCertificate, result.TrustStatus);
        Assert.False(result.Success);
    }
}