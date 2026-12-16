using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using Genbox.FastCodeSign.Abstracts;
using Genbox.FastCodeSign.Handlers;
using Genbox.FastCodeSign.Helpers;
using Genbox.FastCodeSign.Models;
using Genbox.FastCodeSign.Tests.Code;

namespace Genbox.FastCodeSign.Tests;

public class EdgeCases
{
    [Fact]
    private void DiscordFailedValidationTest()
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

    [Fact]
    private void PeGapBetweenHeadersAndSectionsTest()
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
}