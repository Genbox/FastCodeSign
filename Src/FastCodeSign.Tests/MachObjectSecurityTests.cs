using System.Buffers.Binary;
using System.Formats.Asn1;
using System.Globalization;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Genbox.FastCodeSign.Abstracts;
using Genbox.FastCodeSign.Allocations;
using Genbox.FastCodeSign.Enums;
using Genbox.FastCodeSign.Handlers;
using Genbox.FastCodeSign.Helpers;
using Genbox.FastCodeSign.Internal.MachObject;
using Genbox.FastCodeSign.MachObjects;
using Genbox.FastCodeSign.MachObjects.Enums;
using Genbox.FastCodeSign.Models;
using Genbox.FastCodeSign.Tests.Code;

namespace Genbox.FastCodeSign.Tests;

public class MachObjectSecurityTests
{
    private static void WriteFatArch(Span<byte> data, int offset, uint sliceOffset)
    {
        BinaryPrimitives.WriteUInt32BigEndian(data[offset..], (uint)CpuType.X86_64);
        BinaryPrimitives.WriteUInt32BigEndian(data[(offset + 4)..], 3);
        BinaryPrimitives.WriteUInt32BigEndian(data[(offset + 8)..], sliceOffset);
        BinaryPrimitives.WriteUInt32BigEndian(data[(offset + 12)..], 256);
    }

    private static byte[] CreateThinMachO(bool signed, uint signatureOffset, uint signatureSize, ulong linkEditSize)
    {
        byte[] data = new byte[256];
        BinaryPrimitives.WriteUInt32BigEndian(data, 0xcffaedfe);
        BinaryPrimitives.WriteUInt32LittleEndian(data.AsSpan(16), signed ? 3U : 2U);
        BinaryPrimitives.WriteUInt32LittleEndian(data.AsSpan(20), signed ? 160U : 144U);
        WriteSegment(data, 32, "__TEXT", 0, 256);
        WriteSegment(data, 104, "__LINKEDIT", 0, linkEditSize);

        if (signed)
        {
            BinaryPrimitives.WriteUInt32LittleEndian(data.AsSpan(176), 0x1d);
            BinaryPrimitives.WriteUInt32LittleEndian(data.AsSpan(180), 16);
            BinaryPrimitives.WriteUInt32LittleEndian(data.AsSpan(184), signatureOffset);
            BinaryPrimitives.WriteUInt32LittleEndian(data.AsSpan(188), signatureSize);
        }

        return data;
    }

    private static void WriteSegment(Span<byte> data, int offset, string name, ulong fileOffset, ulong fileSize)
    {
        BinaryPrimitives.WriteUInt32LittleEndian(data[offset..], 0x19);
        BinaryPrimitives.WriteUInt32LittleEndian(data[(offset + 4)..], 72);
        Encoding.ASCII.GetBytes(name).CopyTo(data[(offset + 8)..]);
        BinaryPrimitives.WriteUInt64LittleEndian(data[(offset + 40)..], fileOffset);
        BinaryPrimitives.WriteUInt64LittleEndian(data[(offset + 48)..], fileSize);
    }

    /// <summary>codesign signed this x86_64 file, whose deployment target is macOS 10.9, with a SHA-1 CodeDirectory and an alternate SHA-256 one.</summary>
    private static byte[] DualSigned() => File.ReadAllBytes(Path.Combine(Constants.FilesDir, "Signed/MachO/macho_dual_signed.dat"));

    private static bool TryFindBlob(byte[] data, uint slot, out int blob)
    {
        try
        {
            blob = FindBlob(data, slot).Blob;
            return true;
        }
        catch (InvalidOperationException)
        {
            blob = 0;
            return false;
        }
    }

    /// <summary>Returns the offsets of a blob's index entry and of the blob, in the embedded signature SuperBlob.</summary>
    private static (int IndexEntry, int Blob) FindBlob(byte[] data, uint slot)
    {
        int superBlob = data.AsSpan().IndexOf((ReadOnlySpan<byte>)[0xFA, 0xDE, 0x0C, 0xC0]);
        Assert.True(superBlob > 0);

        uint count = BinaryPrimitives.ReadUInt32BigEndian(data.AsSpan(superBlob + 8));

        for (int i = 0; i < count; i++)
        {
            int entry = superBlob + 12 + (i * 8);
            if (BinaryPrimitives.ReadUInt32BigEndian(data.AsSpan(entry)) == slot)
                return (entry, superBlob + (int)BinaryPrimitives.ReadUInt32BigEndian(data.AsSpan(entry + 4)));
        }

        throw new InvalidOperationException($"The signature has no blob in slot {slot}.");
    }

    [Fact]
    public void AnchorHashWritesCertificateIndex()
    {
        Expr expression = Expr.AnchorHash(-1, [1, 2, 3]);
        byte[] buffer = new byte[expression.Size];

        expression.Write(buffer);

        Assert.Equal(-1, BinaryPrimitives.ReadInt32BigEndian(buffer.AsSpan(4)));
    }

    [Fact]
    public void CdHashRejectsWrongLength() => Assert.Throws<ArgumentException>(() => Expr.CdHash(new byte[32]));

    [Fact]
    public void CdHashUsesLengthPrefixedData()
    {
        byte[] hash = Enumerable.Range(1, 20).Select(x => (byte)x).ToArray();
        Expr expression = Expr.And(Expr.CdHash(hash), Expr.Ident("a"));
        byte[] buffer = new byte[expression.Size];

        expression.Write(buffer);

        // opAnd, opCDHash, uint32 length 20, hash, then the identifier expression
        Assert.Equal(4 + 28 + 12, buffer.Length);
        Assert.Equal(8u, BinaryPrimitives.ReadUInt32BigEndian(buffer.AsSpan(4)));
        Assert.Equal(20, BinaryPrimitives.ReadInt32BigEndian(buffer.AsSpan(8)));
        Assert.Equal(hash, buffer.AsSpan(12, 20).ToArray());

        Expr decoded = Expr.Decode(buffer, out int bytesConsumed);
        Assert.Equal(buffer.Length, bytesConsumed);
        Assert.Equal("cdhash H\"0102030405060708090a0b0c0d0e0f1011121314\" and identifier a", decoded.ToString());
    }

    /// <summary>
    /// Like codesign, write the lowest CodeDirectory version that holds the fields that are set: code that names its platform gets the executable segment and
    /// version 0x20400, and code that does not, like a 32-bit file without a deployment target, gets 0x20200 with a team and 0x20100 without.
    /// </summary>
    [Theory]
    [InlineData(true, null, 0x20400u)]
    [InlineData(false, null, 0x20100u)]
    [InlineData(false, "TEAMID1234", 0x20200u)]
    public void CodeDirectoryVersionFollowsItsFields(bool namesPlatform, string? teamId, uint version)
    {
        byte[] data = File.ReadAllBytes(Path.Combine(Constants.FilesDir, "Unsigned/MachO/macho_unsigned.dat"));

        if (!namesPlatform)
        {
            // The platform of LC_BUILD_VERSION (0x32) is at offset 8 of the command
            int offset = 32;
            uint commands = BinaryPrimitives.ReadUInt32LittleEndian(data.AsSpan(16));
            for (int i = 0; i < commands && BinaryPrimitives.ReadUInt32LittleEndian(data.AsSpan(offset)) != 0x32; i++)
                offset += (int)BinaryPrimitives.ReadUInt32LittleEndian(data.AsSpan(offset + 4));

            Assert.Equal(0x32u, BinaryPrimitives.ReadUInt32LittleEndian(data.AsSpan(offset)));
            BinaryPrimitives.WriteUInt32LittleEndian(data.AsSpan(offset + 8), 0);
        }

        MemoryAllocation allocation = new MemoryAllocation(data);
        CodeSignProvider provider = CodeSignProvider.FromAllocation(allocation, new MachObjectFormatHandler());
        using X509Certificate2 certificate = Constants.GetCert();
        provider.WriteSignature(provider.CreateSignature(new SignOptions { Certificate = certificate }, new MachObjectFormatOptions { Identifier = "macho", TeamId = teamId }));

        byte[] signed = allocation.GetSpan().ToArray();
        Assert.Equal(version, BinaryPrimitives.ReadUInt32BigEndian(signed.AsSpan(FindBlob(signed, 0).Blob + 8)));
        Assert.Equal(SignatureIntegrityStatus.Valid, CodeSignProvider.FromData(signed, new MachObjectFormatHandler()).VerifySignature().IntegrityStatus);
    }

    [Fact]
    public void DataAfterLastFatSliceIsInvalid()
    {
        byte[] slice = File.ReadAllBytes(Path.Combine(Constants.FilesDir, "Signed/MachO/macho_signed.dat"));
        byte[] fat = new byte[4096 + slice.Length];
        BinaryPrimitives.WriteUInt32BigEndian(fat, 0xcafebabe);
        BinaryPrimitives.WriteUInt32BigEndian(fat.AsSpan(4), 1);
        BinaryPrimitives.WriteUInt32BigEndian(fat.AsSpan(8), (uint)CpuType.X86_64);
        BinaryPrimitives.WriteUInt32BigEndian(fat.AsSpan(12), 3);
        BinaryPrimitives.WriteUInt32BigEndian(fat.AsSpan(16), 4096);
        BinaryPrimitives.WriteUInt32BigEndian(fat.AsSpan(20), (uint)slice.Length);
        BinaryPrimitives.WriteUInt32BigEndian(fat.AsSpan(24), 12);
        slice.CopyTo(fat, 4096);
        Assert.Equal(SignatureIntegrityStatus.Valid, CodeSignProvider.FromData(fat, new FatMachObjectFormatHandler()).VerifySignature().IntegrityStatus);

        CodeSignProvider provider = CodeSignProvider.FromData([.. fat, 0x00], new FatMachObjectFormatHandler());

        Assert.Equal(SignatureIntegrityStatus.Invalid, provider.VerifySignature().IntegrityStatus);
        Assert.False(provider.HasValidSignature(provider.GetSignature()!));
    }

    [Fact]
    public void DataAfterSignatureIsInvalid()
    {
        // codesign rejects a file with data after its signature, which nothing signs
        byte[] signed = File.ReadAllBytes(Path.Combine(Constants.FilesDir, "Signed/MachO/macho_signed.dat"));
        Assert.Equal(SignatureIntegrityStatus.Valid, CodeSignProvider.FromData(signed, new MachObjectFormatHandler()).VerifySignature().IntegrityStatus);

        CodeSignProvider provider = CodeSignProvider.FromData([.. signed, 0x00], new MachObjectFormatHandler());

        Assert.Equal(SignatureIntegrityStatus.Invalid, provider.VerifySignature().IntegrityStatus);
        Assert.False(provider.HasValidSignature(provider.GetSignature()!));
    }

    /// <summary>
    /// Like codesign, the default for a file built for macOS before 10.11.4 is a SHA-1 CodeDirectory with an alternate SHA-256 one, and a SHA-256 one for a newer
    /// file. A hash set in the options always gives that one CodeDirectory.
    /// </summary>
    [Theory]
    [InlineData("Signed/MachO/macho_dual_signed.dat", false, new[] { 1, 2 })]
    [InlineData("Signed/MachO/macho_dual_signed.dat", true, new[] { 2 })]
    [InlineData("Unsigned/MachO/macho_unsigned.dat", false, new[] { 2 })]
    public void DefaultHashesFollowTheDeploymentTarget(string file, bool setSha256, int[] hashTypes)
    {
        MemoryAllocation allocation = new MemoryAllocation(File.ReadAllBytes(Path.Combine(Constants.FilesDir, file)));
        CodeSignProvider provider = CodeSignProvider.FromAllocation(allocation, new MachObjectFormatHandler());
        using X509Certificate2 certificate = Constants.GetCert();

        provider.TryRemoveSignature(true);

        SignOptions options = new SignOptions { Certificate = certificate };
        if (setSha256)
            options.HashAlgorithm = HashAlgorithmName.SHA256;

        provider.WriteSignature(provider.CreateSignature(options, new MachObjectFormatOptions { Identifier = "macho" }));
        byte[] signed = allocation.GetSpan().ToArray();

        // The hash type is at offset 37 of a CodeDirectory: the primary is in slot 0, the alternates from slot 0x1000
        List<int> written = [];

        foreach (uint slot in (uint[])[0, 0x1000, 0x1001])
        {
            if (TryFindBlob(signed, slot, out int directory))
                written.Add(signed[directory + 37]);
        }

        Assert.Equal(hashTypes, written);
        Assert.Equal(SignatureIntegrityStatus.Valid, CodeSignProvider.FromData(signed, new MachObjectFormatHandler()).VerifySignature().IntegrityStatus);
    }

    [Fact]
    public void DualCodeDirectoriesAreValid() => Assert.Equal(SignatureIntegrityStatus.Valid, CodeSignProvider.FromData(DualSigned(), new MachObjectFormatHandler()).VerifySignature().IntegrityStatus);

    [Fact]
    public void EmbeddedInfoPlistIsBound()
    {
        // __TEXT with an __info_plist section (section_64: sectname, segname, addr, size at 40, offset at 48), then __LINKEDIT
        byte[] plist = "<?xml version=\"1.0\" encoding=\"UTF-8\"?><plist version=\"1.0\"><dict/></plist>\n"u8.ToArray();
        byte[] data = new byte[4096];
        BinaryPrimitives.WriteUInt32BigEndian(data, 0xcffaedfe);
        BinaryPrimitives.WriteUInt32LittleEndian(data.AsSpan(4), (uint)CpuType.X86_64);
        BinaryPrimitives.WriteUInt32LittleEndian(data.AsSpan(8), 3);
        BinaryPrimitives.WriteUInt32LittleEndian(data.AsSpan(12), 2); // MH_EXECUTE
        BinaryPrimitives.WriteUInt32LittleEndian(data.AsSpan(16), 2);
        BinaryPrimitives.WriteUInt32LittleEndian(data.AsSpan(20), 152 + 72);
        WriteSegment(data, 32, "__TEXT", 0, 2048);
        BinaryPrimitives.WriteUInt32LittleEndian(data.AsSpan(36), 152);
        BinaryPrimitives.WriteUInt32LittleEndian(data.AsSpan(32 + 64), 1); // nsects
        "__info_plist"u8.ToArray().CopyTo(data.AsSpan(104));
        "__TEXT"u8.ToArray().CopyTo(data.AsSpan(120));
        BinaryPrimitives.WriteUInt64LittleEndian(data.AsSpan(104 + 40), (ulong)plist.Length);
        BinaryPrimitives.WriteUInt32LittleEndian(data.AsSpan(104 + 48), 1024);
        plist.CopyTo(data, 1024);
        WriteSegment(data, 184, "__LINKEDIT", 2048, 2048);

        using X509Certificate2 certificate = Constants.GetCert();
        byte[] codeDirectory = CodeSignProvider.FromData(data, new MachObjectFormatHandler()).CreateSignature(new SignOptions { Certificate = certificate }, new MachObjectFormatOptions { Identifier = "plist" }).SignedCms!.ContentInfo.Content;

        // Special slot 1 (Info) is the first hash before the code slots
        int hashOffset = (int)BinaryPrimitives.ReadUInt32BigEndian(codeDirectory.AsSpan(16));
        Assert.Equal(SHA256.HashData(plist), codeDirectory.AsSpan(hashOffset - 32, 32).ToArray());
    }

    [Fact]
    public void EmptyTeamIdIsOmitted()
    {
        byte[] data = File.ReadAllBytes(Path.Combine(Constants.FilesDir, "Unsigned/MachO/macho_unsigned.dat"));
        using X509Certificate2 certificate = Constants.GetCert();

        byte[] withEmpty = CodeSignProvider.FromData(data, new MachObjectFormatHandler()).CreateSignature(new SignOptions { Certificate = certificate }, new MachObjectFormatOptions { Identifier = "macho_unsigned", TeamId = "" }).SignedCms!.ContentInfo.Content;
        byte[] withNull = CodeSignProvider.FromData(data, new MachObjectFormatHandler()).CreateSignature(new SignOptions { Certificate = certificate }, new MachObjectFormatOptions { Identifier = "macho_unsigned", TeamId = null }).SignedCms!.ContentInfo.Content;

        Assert.Equal(0U, BinaryPrimitives.ReadUInt32BigEndian(withEmpty.AsSpan(48))); // teamOffset
        Assert.Equal(withNull, withEmpty);
    }

    [Theory]
    [InlineData(2U, 0x11UL)] // MH_EXECUTE: CS_EXECSEG_MAIN_BINARY | CS_EXECSEG_ALLOW_UNSIGNED
    [InlineData(6U, 0UL)] // MH_DYLIB
    [InlineData(8U, 0UL)] // MH_BUNDLE
    public void ExecSegFlagsDependOnFileType(uint fileType, ulong expectedFlags)
    {
        byte[] data = File.ReadAllBytes(Path.Combine(Constants.FilesDir, "Unsigned/MachO/macho_unsigned.dat"));
        BinaryPrimitives.WriteUInt32LittleEndian(data.AsSpan(12), fileType);

        CodeSignProvider provider = CodeSignProvider.FromData(data, new MachObjectFormatHandler());
        using X509Certificate2 certificate = Constants.GetCert();

        Entitlements entitlements = new Entitlements();
        entitlements.Add("get-task-allow", true);

        Signature signature = provider.CreateSignature(new SignOptions { Certificate = certificate }, new MachObjectFormatOptions { Identifier = "macho_unsigned", Entitlements = entitlements });
        byte[] codeDirectory = signature.SignedCms!.ContentInfo.Content;

        Assert.Equal(expectedFlags, BinaryPrimitives.ReadUInt64BigEndian(codeDirectory.AsSpan(80))); // execSegFlags

        // codesign leaves the entitlements (slots 5 and 7) out of everything but an executable, so a library has only the Requirements slot (2)
        Assert.Equal(fileType == 2 ? 7U : 2U, BinaryPrimitives.ReadUInt32BigEndian(codeDirectory.AsSpan(24))); // nSpecialSlots
    }

    [Fact]
    public void FatRebuildKeepsSubtypeOfUnmappedCpuType()
    {
        const uint ppc7400 = 10;

        byte[] data = new byte[560];
        BinaryPrimitives.WriteUInt32BigEndian(data, 0xcafebabe);
        BinaryPrimitives.WriteUInt32BigEndian(data.AsSpan(4), 2);
        WriteFatArch(data, 8, 48);
        WriteFatArch(data, 28, 304);
        BinaryPrimitives.WriteUInt32BigEndian(data.AsSpan(8), (uint)CpuType.PowerPC);
        BinaryPrimitives.WriteUInt32BigEndian(data.AsSpan(12), ppc7400);
        CreateThinMachO(false, 0, 0, 256).CopyTo(data.AsSpan(48));
        CreateThinMachO(false, 0, 0, 256).CopyTo(data.AsSpan(304));

        Assert.Equal(ppc7400, Convert.ToUInt32(MachObjectHelper.GetMachObjects(data)[0].CpuSubType, CultureInfo.InvariantCulture));

        MemoryAllocation allocation = new MemoryAllocation(data);
        FatMachObjectFormatHandler handler = new FatMachObjectFormatHandler();
        handler.RemoveSignature(handler.GetContext(data), allocation);

        Assert.Equal((uint)CpuType.PowerPC, BinaryPrimitives.ReadUInt32BigEndian(allocation.GetSpan()[8..]));
        Assert.Equal(ppc7400, BinaryPrimitives.ReadUInt32BigEndian(allocation.GetSpan()[12..]));
    }

    [Theory]
    [InlineData(MachObjectSigningFlags.None, 0x20400U)]
    [InlineData(MachObjectSigningFlags.HardenedRuntime, 0x20500U)] // With the runtime version, as codesign writes it
    public void HardenedRuntimeWritesSdkVersion(MachObjectSigningFlags flags, uint expectedVersion)
    {
        byte[] data = File.ReadAllBytes(Path.Combine(Constants.FilesDir, "Unsigned/MachO/macho_unsigned.dat"));
        MachOContext context = (MachOContext)((IFormatHandler)new MachObjectFormatHandler()).GetContext(data);
        Assert.NotEqual(0U, context.SdkVersion);

        using X509Certificate2 certificate = Constants.GetCert();
        byte[] codeDirectory = CodeSignProvider.FromData(data, new MachObjectFormatHandler()).CreateSignature(new SignOptions { Certificate = certificate }, new MachObjectFormatOptions { Identifier = "macho_unsigned", SigningFlags = flags }).SignedCms!.ContentInfo.Content;

        Assert.Equal(expectedVersion, BinaryPrimitives.ReadUInt32BigEndian(codeDirectory.AsSpan(8)));
        Assert.Equal(88U + (expectedVersion == 0x20500 ? 8U : 0U), BinaryPrimitives.ReadUInt32BigEndian(codeDirectory.AsSpan(20))); // identOffset, after the header fields

        if (expectedVersion == 0x20500)
        {
            Assert.Equal(context.SdkVersion, BinaryPrimitives.ReadUInt32BigEndian(codeDirectory.AsSpan(88))); // runtime
            Assert.Equal(0U, BinaryPrimitives.ReadUInt32BigEndian(codeDirectory.AsSpan(92))); // preEncryptOffset
        }
    }

    [Fact]
    public void HugeFatArchCountThrowsBeforeAllocation()
    {
        byte[] data = new byte[8];
        BinaryPrimitives.WriteUInt32BigEndian(data, 0xcafebabe);
        BinaryPrimitives.WriteUInt32BigEndian(data.AsSpan(4), uint.MaxValue);

        Assert.Throws<InvalidDataException>(() => MachObjectHelper.GetMachObjects(data));
    }

    [Fact]
    public void I386SubtypeUsesI386Enum()
    {
        byte[] data = new byte[28];
        BinaryPrimitives.WriteUInt32BigEndian(data, 0xcafebabe);
        BinaryPrimitives.WriteUInt32BigEndian(data.AsSpan(4), 1);
        BinaryPrimitives.WriteUInt32BigEndian(data.AsSpan(8), (uint)CpuType.X86);
        BinaryPrimitives.WriteUInt32BigEndian(data.AsSpan(12), (uint)I386CpuSubType.I386);
        BinaryPrimitives.WriteUInt32BigEndian(data.AsSpan(16), 28);

        Assert.Equal(I386CpuSubType.I386, Assert.Single(MachObjectHelper.GetMachObjects(data)).CpuSubType);
    }

    [Theory]
    [InlineData(null)] // Not a SEQUENCE { digestAlgorithm, digest }
    [InlineData("2.16.840.1.101.3.4.2.8")] // SHA3-256
    [InlineData("2.16.840.1.101.3.4.2.3")] // SHA512 is not a CodeDirectory hash type
    [InlineData("1.3.14.3.2.26")] // SHA1 does not match the SHA256 CodeDirectory
    public void MalformedHashAgilityAttributeIsInvalid(string? digestAlgorithm)
    {
        byte[] value;

        if (digestAlgorithm == null)
            value = [0x04, 0x00];
        else
        {
            AsnWriter writer = new AsnWriter(AsnEncodingRules.DER);

            using (writer.PushSequence())
            {
                writer.WriteObjectIdentifier(digestAlgorithm);
                writer.WriteOctetString(new byte[32]);
            }

            value = writer.Encode();
        }

        // The CMS signature is valid, only the CodeDirectory hash attribute is malformed
        byte[] data = File.ReadAllBytes(Path.Combine(Constants.FilesDir, "Unsigned/MachO/macho_unsigned.dat"));
        CodeSignProvider provider = CodeSignProvider.FromData(data, new MachObjectFormatHandler());
        using X509Certificate2 certificate = Constants.GetCert();
        provider.WriteSignature(provider.CreateSignature(new SignOptions { Certificate = certificate }, new MachObjectFormatOptions { Identifier = "macho_unsigned" }, signer =>
        {
            CryptographicAttributeObject attribute = signer.SignedAttributes.Cast<CryptographicAttributeObject>().Single(x => x.Oid.Value == "1.2.840.113635.100.9.2");
            signer.SignedAttributes.Remove(attribute);
            signer.SignedAttributes.Add(new AsnEncodedData("1.2.840.113635.100.9.2", value));
        }));

        Assert.Equal(SignatureIntegrityStatus.Invalid, provider.VerifySignature().IntegrityStatus);
        Assert.False(provider.HasValidSignature(provider.GetSignature()!));
    }

    [Fact]
    public void MissingCodeDirectoryIsInvalid()
    {
        byte[] data = File.ReadAllBytes(Path.Combine(Constants.FilesDir, "Signed/MachO/macho_signed.dat"));
        IFormatHandler handler = new MachObjectFormatHandler();
        MachOContext context = (MachOContext)handler.GetContext(data);

        // Retype the CodeDirectory entry in the superblob index to an unused slot
        Span<byte> superBlob = data.AsSpan((int)context.CodeSignature!.DataOffset);
        uint count = BinaryPrimitives.ReadUInt32BigEndian(superBlob[8..]);

        for (int i = 0; i < count; i++)
        {
            Span<byte> type = superBlob.Slice(12 + (i * 8), 4);
            if (BinaryPrimitives.ReadUInt32BigEndian(type) == 0)
                BinaryPrimitives.WriteUInt32BigEndian(type, 7);
        }

        CodeSignProvider provider = CodeSignProvider.FromData(data, handler);
        Assert.Equal(SignatureIntegrityStatus.Invalid, provider.VerifySignature().IntegrityStatus);

        // GetSignature rejects the CMS, so decode it directly
        SignedCms signedCms = new SignedCms();
        signedCms.Decode(handler.ExtractSignature(handler.GetContext(data), data));
        Assert.False(provider.HasValidSignature(signedCms));
    }

    [Fact]
    public void NonSequenceScriptSignatureIsInvalid()
    {
        // The signature block decodes to an empty OCTET STRING (04 00)
        // Note: we cannot use raw string here, as we must use windows line endings.
        byte[] data = "Write-Output 1\r\n# SIG # Begin signature block\r\n# BAA=\r\n# SIG # End signature block\r\n"u8.ToArray();
        CodeSignProvider provider = CodeSignProvider.FromData(data, new PowerShellScriptFormatHandler(Encoding.UTF8));

        Assert.True(provider.HasSignature());
        Assert.Equal(SignatureIntegrityStatus.Invalid, provider.VerifySignature().IntegrityStatus);
    }

    [Fact]
    public void PartialFatSignatureExtractionThrowsInvalidDataException()
    {
        byte[] data = new byte[560];
        BinaryPrimitives.WriteUInt32BigEndian(data, 0xcafebabe);
        BinaryPrimitives.WriteUInt32BigEndian(data.AsSpan(4), 2);
        WriteFatArch(data, 8, 48);
        WriteFatArch(data, 28, 304);
        CreateThinMachO(true, 240, 16, 256).CopyTo(data.AsSpan(48));
        CreateThinMachO(false, 0, 0, 256).CopyTo(data.AsSpan(304));
        FatMachObjectFormatHandler handler = new FatMachObjectFormatHandler();
        IContext context = handler.GetContext(data);

        Assert.Throws<InvalidDataException>(() => handler.ExtractSignature(context, data));
    }

    [Fact]
    public void RemovalRejectsNonTailSignatureWithoutMutatingData()
    {
        byte[] data = CreateThinMachO(true, 240, 8, 248);
        byte[] original = data.ToArray();
        IFormatHandler handler = new MachObjectFormatHandler();
        IContext context = handler.GetContext(data);

        Assert.Throws<InvalidDataException>(() => handler.RemoveSignature(context, data));
        Assert.Equal(original, data);
    }

    [Fact]
    public void SigningAlignsFatSlicesTo16K()
    {
        // lipo aligns x86_64 slices to 2^12; codesign_allocate realigns every slice to 2^14 when it signs
        byte[] slice = File.ReadAllBytes(Path.Combine(Constants.FilesDir, "Unsigned/MachO/macho_unsigned.dat"));
        byte[] fat = new byte[4096 + slice.Length];
        BinaryPrimitives.WriteUInt32BigEndian(fat, 0xcafebabe);
        BinaryPrimitives.WriteUInt32BigEndian(fat.AsSpan(4), 1);
        BinaryPrimitives.WriteUInt32BigEndian(fat.AsSpan(8), (uint)CpuType.X86_64);
        BinaryPrimitives.WriteUInt32BigEndian(fat.AsSpan(12), 3);
        BinaryPrimitives.WriteUInt32BigEndian(fat.AsSpan(16), 4096);
        BinaryPrimitives.WriteUInt32BigEndian(fat.AsSpan(20), (uint)slice.Length);
        BinaryPrimitives.WriteUInt32BigEndian(fat.AsSpan(24), 12);
        slice.CopyTo(fat, 4096);

        MemoryAllocation allocation = new MemoryAllocation(fat);
        CodeSignProvider provider = CodeSignProvider.FromAllocation(allocation, new FatMachObjectFormatHandler());
        using X509Certificate2 certificate = Constants.GetCert();
        provider.WriteSignature(provider.CreateSignature(new SignOptions { Certificate = certificate }, new MachObjectFormatOptions { Identifier = "macho_unsigned" }));

        MachObject signed = Assert.Single(MachObjectHelper.GetMachObjects(allocation.GetSpan()));
        Assert.Equal(14U, signed.Align);
        Assert.Equal(16384UL, signed.Offset);
        Assert.Equal(SignatureIntegrityStatus.Valid, provider.VerifySignature().IntegrityStatus);
    }

    [Fact]
    public void SigningRejectsDataAfterLinkEdit()
    {
        byte[] unsigned = File.ReadAllBytes(Path.Combine(Constants.FilesDir, "Unsigned/MachO/macho_unsigned.dat"));
        byte[] data = new byte[unsigned.Length + 100];
        unsigned.CopyTo(data, 0);
        data.AsSpan(unsigned.Length).Fill(0xAA);

        CodeSignProvider provider = CodeSignProvider.FromData(data, new MachObjectFormatHandler());
        using X509Certificate2 certificate = Constants.GetCert();

        Assert.Throws<InvalidDataException>(() => provider.CreateSignature(new SignOptions { Certificate = certificate }, new MachObjectFormatOptions { Identifier = "macho_unsigned" }));
    }

    [Theory]
    [InlineData(4096, 0, 2048)] // The code limit ends exactly at the end of the patched header page
    [InlineData(6000, 4000, 4608)] // The load commands make the patch two pages, and the code limit ends inside the second
    public void SigningSmallFileWithinHeaderPages(int size, int fillerSize, int textSize)
    {
        byte[] data = new byte[size];
        BinaryPrimitives.WriteUInt32BigEndian(data, 0xcffaedfe);
        BinaryPrimitives.WriteUInt32LittleEndian(data.AsSpan(4), (uint)CpuType.X86_64);
        BinaryPrimitives.WriteUInt32LittleEndian(data.AsSpan(8), 3);
        BinaryPrimitives.WriteUInt32LittleEndian(data.AsSpan(12), 2); // MH_EXECUTE
        BinaryPrimitives.WriteUInt32LittleEndian(data.AsSpan(16), fillerSize == 0 ? 2U : 3U);
        BinaryPrimitives.WriteUInt32LittleEndian(data.AsSpan(20), (uint)(144 + fillerSize));
        WriteSegment(data, 32, "__TEXT", 0, (ulong)textSize);
        WriteSegment(data, 104, "__LINKEDIT", (ulong)textSize, (ulong)(size - textSize));

        if (fillerSize != 0)
        {
            BinaryPrimitives.WriteUInt32LittleEndian(data.AsSpan(176), 0x31); // LC_NOTE
            BinaryPrimitives.WriteUInt32LittleEndian(data.AsSpan(180), (uint)fillerSize);
        }

        MemoryAllocation allocation = new MemoryAllocation(data);
        CodeSignProvider provider = CodeSignProvider.FromAllocation(allocation, new MachObjectFormatHandler());
        using X509Certificate2 certificate = Constants.GetCert();

        provider.WriteSignature(provider.CreateSignature(new SignOptions { Certificate = certificate }, new MachObjectFormatOptions { Identifier = "small" }));

        Assert.True(provider.HasValidSignature(provider.GetSignature()!));
    }

    /// <summary>The CMS signs the first CodeDirectory only, so a change to the alternate must be caught through the signed list of CodeDirectory hashes.</summary>
    [Theory]
    [InlineData("first code slot hash")]
    [InlineData("identifier")]
    [InlineData("removed")]
    public void TamperedAlternateCodeDirectoryIsInvalid(string change)
    {
        byte[] data = DualSigned();
        (int indexEntry, int directory) = FindBlob(data, 0x1000);

        switch (change)
        {
            case "first code slot hash":
                data[directory + (int)BinaryPrimitives.ReadUInt32BigEndian(data.AsSpan(directory + 16))] ^= 0x01;
                break;
            case "identifier":
                data[directory + (int)BinaryPrimitives.ReadUInt32BigEndian(data.AsSpan(directory + 20))] ^= 0x01;
                break;
            default:
                // Slot 0x1005 is past the five alternate slots, so the blob is no longer a CodeDirectory of the signature
                BinaryPrimitives.WriteUInt32BigEndian(data.AsSpan(indexEntry), 0x1005);
                break;
        }

        CodeSignProvider provider = CodeSignProvider.FromData(data, new MachObjectFormatHandler());
        Assert.Equal(SignatureIntegrityStatus.Invalid, provider.VerifySignature().IntegrityStatus);
    }

    [Fact]
    public void TimestampMatchRejectsStringValue() => Assert.Throws<ArgumentException>(() => Expr.CertGeneric(0, "1.2.840.113635.100.6.1.33", MatchOperation.Before, "20190408000000Z"));

    [Fact]
    public void TimestampMatchTreatsUnspecifiedKindAsUtc()
    {
        Expr expression = Expr.CertFieldDate(0, "1.2.840.113635.100.6.1.33", MatchOperation.Before, new DateTime(2019, 4, 8, 0, 0, 0, DateTimeKind.Unspecified));
        byte[] buffer = new byte[expression.Size];

        expression.Write(buffer);

        Assert.Equal(576374400L, BinaryPrimitives.ReadInt64BigEndian(buffer.AsSpan(28)));
        Assert.Equal("certificate leaf[timestamp.1.2.840.113635.100.6.1.33] < timestamp \"20190408000000Z\"", expression.ToString());
    }

    [Fact]
    public void TimestampMatchUsesRawInt64()
    {
        // certificate leaf[timestamp.1.2.840.113635.100.6.1.33] < timestamp "20190408000000Z"
        Expr expression = Expr.And(Expr.CertFieldDate(0, "1.2.840.113635.100.6.1.33", MatchOperation.Before, new DateTime(2019, 4, 8, 0, 0, 0, DateTimeKind.Utc)), Expr.Ident("a"));
        byte[] buffer = new byte[expression.Size];

        expression.Write(buffer);

        // opAnd, (opCertFieldDate, slot, OID length), OID padded to 12, (matchBefore, int64 seconds since 2001-01-01), then the identifier expression
        Assert.Equal(4 + 12 + 12 + 12 + 12, buffer.Length);
        Assert.Equal((uint)ExprOp.CertFieldDate, BinaryPrimitives.ReadUInt32BigEndian(buffer.AsSpan(4)));
        Assert.Equal((uint)MatchOperation.Before, BinaryPrimitives.ReadUInt32BigEndian(buffer.AsSpan(28)));
        Assert.Equal(576374400L, BinaryPrimitives.ReadInt64BigEndian(buffer.AsSpan(32)));

        Expr decoded = Expr.Decode(buffer, out int bytesConsumed);
        Assert.Equal(buffer.Length, bytesConsumed);
        Assert.Equal("certificate leaf[timestamp.1.2.840.113635.100.6.1.33] < timestamp \"20190408000000Z\" and identifier a", decoded.ToString());
    }

    /// <summary>A signed slot whose blob is hidden must not pass on the hash in the CodeDirectory, or a file with its entitlements removed would be valid.</summary>
    [Theory]
    [InlineData(false, 2u)]
    [InlineData(false, 5u)]
    [InlineData(false, 7u)]
    [InlineData(true, 5u)]
    [InlineData(true, 7u)]
    public void HiddenSpecialSlotIsInvalid(bool adHoc, uint slot)
    {
        using X509Certificate2 certificate = Constants.GetCert();
        MachObjectFormatOptions options = new MachObjectFormatOptions
        {
            Identifier = "macho_unsigned",
            Entitlements = new Entitlements()
        };

        options.Entitlements.Add("com.apple.security.app-sandbox", true);

        byte[] unsigned = File.ReadAllBytes(Path.Combine(Constants.FilesDir, "Unsigned/MachO/macho_unsigned.dat"));
        MemoryAllocation allocation = new MemoryAllocation(unsigned);
        CodeSignProvider provider = CodeSignProvider.FromAllocation(allocation, new MachObjectFormatHandler());
        provider.WriteSignature(provider.CreateSignature(new SignOptions { Certificate = adHoc ? null : certificate }, options));
        byte[] data = allocation.GetSpan().ToArray();
        Assert.Equal(SignatureIntegrityStatus.Valid, CodeSignProvider.FromData(data, new MachObjectFormatHandler()).VerifySignature().IntegrityStatus);

        BinaryPrimitives.WriteUInt32BigEndian(data.AsSpan(FindBlob(data, slot).IndexEntry), 0x2000);

        Assert.Equal(SignatureIntegrityStatus.Invalid, CodeSignProvider.FromData(data, new MachObjectFormatHandler()).VerifySignature().IntegrityStatus);
    }

    [Fact]
    public void SignatureBlobShorterThanItsHeaderIsInvalid()
    {
        byte[] data = File.ReadAllBytes(Path.Combine(Constants.FilesDir, "Signed/MachO/macho_signed.dat"));
        BinaryPrimitives.WriteUInt32BigEndian(data.AsSpan(FindBlob(data, 0x10000).Blob + 4), 4);

        CodeSignProvider provider = CodeSignProvider.FromData(data, new MachObjectFormatHandler());

        Assert.Equal(SignatureIntegrityStatus.Invalid, provider.VerifySignature().IntegrityStatus);
        Assert.Throws<InvalidDataException>(() => provider.GetSignature());
    }

    // Without a limit, the recursion ends the process
    [Fact]
    public void DeeplyNestedRequirementIsRejected()
    {
        byte[] data = new byte[4004];
        for (int i = 0; i < 1000; i++)
            BinaryPrimitives.WriteUInt32BigEndian(data.AsSpan(i * 4), 9); // opNot

        BinaryPrimitives.WriteUInt32BigEndian(data.AsSpan(4000), 1); // opTrue

        Assert.Throws<InvalidDataException>(() => Expr.Decode(data, out _));
        Expr.Decode(data.AsSpan(4000 - (100 * 4)), out int bytesConsumed);
        Assert.Equal(404, bytesConsumed);
    }
}