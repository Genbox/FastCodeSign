using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;
using Genbox.FastCodeSign.Abstracts;
using Genbox.FastCodeSign.Handlers;
using Genbox.FastCodeSign.Helpers;
using Genbox.FastCodeSign.Internal.WinPe.Spc;
using Genbox.FastCodeSign.Misc;
using Genbox.FastCodeSign.Models;
using Genbox.FastCodeSign.Tests.Code;

namespace Genbox.FastCodeSign.Tests;

public class EdgeCases
{
    private static int GetSecurityDirectoryOffset(ReadOnlySpan<byte> data)
    {
        int optional = BinaryPrimitives.ReadInt32LittleEndian(data[60..]) + 24;
        return optional + (BinaryPrimitives.ReadUInt16LittleEndian(data[optional..]) == 0x10b ? 96 : 112) + 32;
    }

    private static byte[] CreatePeHeader(int magic, int optionalSize, int directories)
    {
        const int pe = 64;
        const int optional = pe + 24;
        byte[] data = new byte[512];
        "MZ"u8.CopyTo(data);
        BinaryPrimitives.WriteInt32LittleEndian(data.AsSpan(60), pe);
        "PE"u8.CopyTo(data.AsSpan(pe));
        BinaryPrimitives.WriteUInt16LittleEndian(data.AsSpan(pe + 20), (ushort)optionalSize);
        BinaryPrimitives.WriteUInt16LittleEndian(data.AsSpan(optional), (ushort)magic);
        BinaryPrimitives.WriteInt32LittleEndian(data.AsSpan(optional + (magic == 0x10b ? 92 : 108)), directories);
        return data;
    }

    [Fact]
    public void DiscordFailedValidationTest()
    {
        // During development of app bundle handling I came across a signed assembly that failed validation.
        // This test replicates the issue. Note that codesign on Mac only checks the part of the FAT assembly that pertains to the platform you run on.

        string fullPath = Path.Combine(Constants.FilesDir, "Misc/Discord-failed-validation.dat");

        // It is ia FAT file, so we need to slice it.
        Span<byte> span = File.ReadAllBytes(fullPath);
        MachObject[] objs = MachObjectHelper.GetMachObjects(span);

        MachObject obj = objs.First();

        Span<byte> subSpan = obj.GetSpan(span);

        IFormatHandler handler = new MachObjectFormatHandler();
        IContext context = handler.GetContext(subSpan);

        ReadOnlySpan<byte> sig = handler.ExtractSignature(context, subSpan);

        SignedCms cms = new SignedCms();
        cms.Decode(sig);

        // CDHash obtained via `codesign -dvvvvv Discord.app`

        Assert.True(handler.ExtractHashFromSignedCms(cms, out byte[]? digest, out HashAlgorithmName hashAlgo));
        Assert.Equal("01f13e7c7d9f84b9a1bd4b26cae6be489b8d9867e7394f27a75ab2b05bc3377a", Convert.ToHexStringLower(digest));

        byte[] hash = handler.ComputeHash(context, subSpan, hashAlgo);
        Assert.Equal("01f13e7c7d9f84b9a1bd4b26cae6be489b8d9867e7394f27a75ab2b05bc3377a", Convert.ToHexStringLower(hash));
    }

    [Theory]
    [InlineData(0, 0x00, true, SignatureIntegrityStatus.Valid)]
    [InlineData(8, 0x00, false, SignatureIntegrityStatus.Valid)]
    [InlineData(8, 0xCC, false, SignatureIntegrityStatus.Invalid)]
    [InlineData(4096, 0xCC, true, SignatureIntegrityStatus.Invalid)]
    public void PeCertificateTable_WithDataAfterSignature_IsRejected(int appended, byte value, bool extendEntry, SignatureIntegrityStatus expected)
    {
        // CVE-2013-3900: the image hash excludes the certificate table, so bytes appended to it are not signed.
        // Only zero padding is allowed, both inside the WIN_CERTIFICATE and in the table after dwLength.
        byte[] source = File.ReadAllBytes(Path.Combine(Constants.FilesDir, "Signed/WinPe/exe_signed.dat"));
        byte[] data = new byte[source.Length + appended];
        source.CopyTo(data, 0);
        data.AsSpan(source.Length).Fill(value);

        int entry = GetSecurityDirectoryOffset(data);
        BinaryPrimitives.WriteInt32LittleEndian(data.AsSpan(entry + 4), BinaryPrimitives.ReadInt32LittleEndian(data.AsSpan(entry + 4)) + appended);

        if (extendEntry)
        {
            int table = BinaryPrimitives.ReadInt32LittleEndian(data.AsSpan(entry));
            BinaryPrimitives.WriteInt32LittleEndian(data.AsSpan(table), BinaryPrimitives.ReadInt32LittleEndian(data.AsSpan(table)) + appended);
        }

        CodeSignProvider provider = CodeSignProvider.FromData(data, new PeFormatHandler());
        Assert.Equal(expected, provider.VerifySignature().IntegrityStatus);
    }

    [Fact]
    public void PeCertificateTable_WithNonZeroPadding_IsRejected()
    {
        // The fixture has two bytes of padding after the PKCS#7 structure, and the table ends at the end of the file
        byte[] data = File.ReadAllBytes(Path.Combine(Constants.FilesDir, "Signed/WinPe/exe_signed.dat"));
        data[^1] = 0x01;

        CodeSignProvider provider = CodeSignProvider.FromData(data, new PeFormatHandler());
        Assert.Equal(SignatureIntegrityStatus.Invalid, provider.VerifySignature().IntegrityStatus);
    }

    [Fact]
    public void PeGapBetweenHeadersAndSectionsTest()
    {
        // Lower SizeOfHeaders from 0x400 to 0x300, so there is a gap before the first section (PointerToRawData 0x400).
        // Windows hashes the gap; the per-section algorithm in the Authenticode specification skips it.
        byte[] data = File.ReadAllBytes(Path.Combine(Constants.FilesDir, "Unsigned/WinPe/exe_unsigned.dat"));
        BinaryPrimitives.WriteUInt32LittleEndian(data.AsSpan(0x13C), 0x300);

        IFormatHandler handler = new PeFormatHandler();
        IContext context = handler.GetContext(data);

        // Digests obtained via CryptCATAdminCalcHashFromFileHandle (SHA1) and CryptCATAdminCalcHashFromFileHandle2 (SHA256) on Windows
        Assert.Equal("47d8858eb6fdc7cadbcef3046223ea508e605c2c", Convert.ToHexStringLower(handler.ComputeHash(context, data, HashAlgorithmName.SHA1)));
        Assert.Equal("0689404eada588ed6054dca1938d3a8ca44e438fd752db56949c8fbd64e389cd", Convert.ToHexStringLower(handler.ComputeHash(context, data, HashAlgorithmName.SHA256)));
    }

    [Fact]
    public void PeHash_WithAlignedGap_MatchesWindows()
    {
        byte[] source = File.ReadAllBytes(Path.Combine(Constants.FilesDir, "Unsigned/WinPe/exe_unsigned.dat"));
        int pe = BinaryPrimitives.ReadInt32LittleEndian(source.AsSpan(60));
        int optional = pe + 24;
        int alignment = BinaryPrimitives.ReadInt32LittleEndian(source.AsSpan(optional + 36));
        int headers = BinaryPrimitives.ReadInt32LittleEndian(source.AsSpan(optional + 60));
        int sections = BinaryPrimitives.ReadUInt16LittleEndian(source.AsSpan(pe + 6));
        int table = optional + BinaryPrimitives.ReadUInt16LittleEndian(source.AsSpan(pe + 20));

        // Insert one FileAlignment block without changing SizeOfHeaders or the section RVAs.
        byte[] data = new byte[source.Length + alignment];
        source.AsSpan(0, headers).CopyTo(data);
        source.AsSpan(headers).CopyTo(data.AsSpan(headers + alignment));

        for (int i = 0; i < sections; i++)
        {
            Span<byte> pointer = data.AsSpan(table + (i * 40) + 20, 4);
            int raw = BinaryPrimitives.ReadInt32LittleEndian(pointer);
            if (raw != 0)
                BinaryPrimitives.WriteInt32LittleEndian(pointer, raw + alignment);
        }

        IFormatHandler handler = new PeFormatHandler();
        IContext context = handler.GetContext(data);

        // Independent digests from the Windows CryptCATAdmin APIs.
        Assert.Equal("6d9e7776eea60269552e8f97ea9eaa5184527805", Convert.ToHexStringLower(handler.ComputeHash(context, data, HashAlgorithmName.SHA1)));
        Assert.Equal("de6f4264bfe994b9c22e4e5d50588cf3454498a88b446647c0f6eeda84afe805", Convert.ToHexStringLower(handler.ComputeHash(context, data, HashAlgorithmName.SHA256)));
    }

    [Theory]
    [InlineData(0x10b, 136, 5)]
    [InlineData(0x20b, 152, 5)]
    public void PeHeader_WithExactlyFiveDirectories_IsAccepted(int magic, int optionalSize, int directories)
    {
        byte[] data = CreatePeHeader(magic, optionalSize, directories);
        IFormatHandler handler = new PeFormatHandler();
        Assert.False(handler.GetContext(data).IsSigned);
    }

    [Theory]
    [InlineData(0, 16)]
    [InlineData(496, 0)]
    [InlineData(216, 296)]
    [InlineData(497, 15)]
    [InlineData(496, 24)]
    [InlineData(480, 16)]
    [InlineData(504, 8)]
    public void PeHeader_WithInvalidCertificateTable_IsRejected(int offset, int size)
    {
        byte[] data = CreatePeHeader(0x10b, 136, 5);
        const int entry = 64 + 24 + 128;
        BinaryPrimitives.WriteInt32LittleEndian(data.AsSpan(entry), offset);
        BinaryPrimitives.WriteInt32LittleEndian(data.AsSpan(entry + 4), size);
        IFormatHandler handler = new PeFormatHandler();
        Assert.Throws<InvalidFileException>(() => handler.GetContext(data));
    }

    [Theory]
    [InlineData(0x107, 152, 5)]
    [InlineData(0x10b, 1, 0)]
    [InlineData(0x10b, 135, 5)]
    [InlineData(0x20b, 151, 5)]
    [InlineData(0x10b, 136, 4)]
    [InlineData(0x20b, 152, 0)]
    [InlineData(0x20b, 152, 6)]
    public void PeHeader_WithInvalidOptionalHeader_IsRejected(int magic, int optionalSize, int directories)
    {
        byte[] data = CreatePeHeader(magic, optionalSize, directories);
        IFormatHandler handler = new PeFormatHandler();
        Assert.Throws<InvalidFileException>(() => handler.GetContext(data));
    }

    [Fact]
    public void PeHeader_WithTruncatedSectionTable_IsRejected()
    {
        byte[] data = CreatePeHeader(0x10b, 136, 5);
        BinaryPrimitives.WriteUInt16LittleEndian(data.AsSpan(64 + 6), 8);
        IFormatHandler handler = new PeFormatHandler();
        Assert.Throws<InvalidFileException>(() => handler.GetContext(data));
    }

    [Theory]
    [InlineData("1.2.840.113549.1.7.1", false)] // id-data instead of SPC_INDIRECT_DATA_OBJID
    [InlineData("1.3.6.1.4.1.311.2.1.4", false)] // SPC_INDIRECT_DATA_OBJID, but the content is not an SpcIndirectDataContent
    [InlineData("1.3.6.1.4.1.311.2.1.4", true)] // SpcIndirectDataContent with an unsupported digest algorithm (SHA3-256)
    public void PeSignature_WithMalformedIndirectData_IsInvalid(string contentType, bool unsupportedDigest)
    {
        byte[] content = unsupportedDigest
            ? new SpcIndirectDataContent(null, SpcPeImageData.ObjectIdentifier, new Oid("2.16.840.1.101.3.4.2.8"), new byte[32], null).Encode()
            : "hello"u8.ToArray();

        // The CMS signature itself is valid, so only the content is malformed
        using X509Certificate2 certificate = Constants.GetCert();
        SignedCms signedCms = new SignedCms(new ContentInfo(new Oid(contentType), content), false);
        signedCms.ComputeSignature(new CmsSigner(certificate));

        byte[] data = File.ReadAllBytes(Path.Combine(Constants.FilesDir, "Unsigned/WinPe/exe_unsigned.dat"));
        CodeSignProvider provider = CodeSignProvider.FromData(data, new PeFormatHandler());
        provider.WriteSignature(new Signature(signedCms, null));

        Assert.Equal(SignatureIntegrityStatus.Invalid, provider.VerifySignature().IntegrityStatus);
        Assert.False(provider.HasValidSignature(provider.GetSignature()!));
    }
}