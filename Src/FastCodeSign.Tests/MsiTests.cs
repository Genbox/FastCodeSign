using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;
using Genbox.FastCodeSign.Abstracts;
using Genbox.FastCodeSign.Allocations;
using Genbox.FastCodeSign.Enums;
using Genbox.FastCodeSign.Handlers;
using Genbox.FastCodeSign.Internal.Msi;
using Genbox.FastCodeSign.Misc;
using Genbox.FastCodeSign.Models;
using static System.Buffers.Binary.BinaryPrimitives;

namespace Genbox.FastCodeSign.Tests;

/// <summary>Windows Installer files, signed as the Windows Installer SIP signs them: the signature and a hash of the entries' metadata are streams of the root storage.</summary>
public sealed class MsiTests : IDisposable
{
    private readonly HttpClient _client;

    private readonly X509Certificate2 _first = CreateCertificate("CN=First");
    private readonly X509Certificate2 _second = CreateCertificate("CN=Second");
    private readonly X509Certificate2 _tsa = TimestampTransportTests.CreateTimestampCertificate();

    public MsiTests()
    {
        _client = new HttpClient(new TimestampTransportTests.TimestampAuthorityHandler(_tsa));
    }

    public void Dispose()
    {
        _client.Dispose();
        _tsa.Dispose();
        _first.Dispose();
        _second.Dispose();
    }

    private const string DigitalSignature = "\u0005DigitalSignature";
    private const string DigitalSignatureEx = "\u0005MsiDigitalSignatureEx";
    private const string MsCounterSignOid = "1.3.6.1.4.1.311.3.3.1";
    private static readonly byte[] InstallerClass = new Guid("000C1084-0000-0000-C000-000000000046").ToByteArray();

    private byte[] Sign(byte[] data, X509Certificate2 certificate, ExistingSignatureBehavior behavior = ExistingSignatureBehavior.Replace) => CodeSign.SignData(data, new SignOptions { Certificate = certificate, ExistingSignatureBehavior = behavior }, "file.msi").ToArray();

    private CodeSignVerificationResult Verify(byte[] data) => CodeSignProvider.FromData(data, fileName: "file.msi").VerifySignature(new CodeSignVerificationOptions
    {
        TrustMode = X509ChainTrustMode.CustomRootTrust,
        CustomTrustRoots = [_first, _second, _tsa],
        RevocationMode = X509RevocationMode.NoCheck
    });

    private static void AssertSameEntries(CfbEntry expected, CfbEntry actual)
    {
        Assert.Equal(expected.Clsid, actual.Clsid);
        Assert.Equal(expected.StateBits, actual.StateBits);
        Assert.Equal(expected.Data, actual.Data);

        CfbEntry[] expectedChildren = [.. expected.Children.Where(x => x.Name is not (DigitalSignature or DigitalSignatureEx)).OrderBy(x => x.Name, StringComparer.Ordinal)];
        CfbEntry[] actualChildren = [.. actual.Children.Where(x => x.Name is not (DigitalSignature or DigitalSignatureEx)).OrderBy(x => x.Name, StringComparer.Ordinal)];
        Assert.Equal(expectedChildren.Select(x => x.Name), actualChildren.Select(x => x.Name));

        for (int i = 0; i < expectedChildren.Length; i++)
        {
            Assert.Equal(expectedChildren[i].Type, actualChildren[i].Type);
            Assert.Equal(expectedChildren[i].CreationTime, actualChildren[i].CreationTime);
            Assert.Equal(expectedChildren[i].ModifiedTime, actualChildren[i].ModifiedTime);
            AssertSameEntries(expectedChildren[i], actualChildren[i]);
        }
    }

    private static HashSet<uint> ReadFat(byte[] file, int sectorSize)
    {
        int headerSpace = Math.Max(512, sectorSize);
        HashSet<uint> next = [];

        for (int i = 0; i < ReadUInt32LittleEndian(file.AsSpan(0x2C)); i++)
        {
            int offset = headerSpace + ((int)ReadUInt32LittleEndian(file.AsSpan(0x4C + (i * 4))) * sectorSize);
            for (int j = 0; j < sectorSize; j += 4)
                next.Add(ReadUInt32LittleEndian(file.AsSpan(offset + j)));
        }

        return next;
    }

    // Signs the digest without the metadata hash: the handler computes that for a signed file without MsiDigitalSignatureEx
    private byte[] CreateLegacySigned(byte[] input)
    {
        CfbEntry root = CompoundFile.Read(Sign(input, _first));
        root.Children.RemoveAll(x => x.Name == DigitalSignatureEx);
        byte[] withoutEx = CompoundFile.Write(root, 3);

        IFormatHandler handler = new MsiFormatHandler();
        Signature signature = handler.CreateSignature(handler.GetContext(withoutEx), withoutEx, new SignOptions { Certificate = _first });

        root.Children.RemoveAll(x => x.Name == DigitalSignature);
        byte[] unsigned = CompoundFile.Write(root, 3);
        MemoryAllocation allocation = new MemoryAllocation(unsigned);
        handler.WriteSignature(handler.GetContext(unsigned), allocation, signature);
        return allocation.Data.ToArray();
    }

    private static CfbEntry CreateRoot() => new CfbEntry { Name = "Root Entry", Type = CfbEntry.RootType, Clsid = InstallerClass };

    /// <summary>An installer database as msi.dll lays it out: summary information, tables, a binary stream and an embedded sub-storage with times.</summary>
    internal static byte[] CreateInstaller(ushort version)
    {
        CfbEntry root = CreateRoot();
        root.Children.Add(new CfbEntry { Name = "\u0005SummaryInformation", Type = CfbEntry.StreamType, Data = [.. Enumerable.Range(0, 216).Select(i => (byte)i)] });
        root.Children.Add(new CfbEntry { Name = "䡀㼿䕷䑬㭪䗤䠤", Type = CfbEntry.StreamType, Data = [1, 2, 3, 4] });
        root.Children.Add(new CfbEntry { Name = "䡀㽿䅤䈯䠶", Type = CfbEntry.StreamType });
        root.Children.Add(new CfbEntry { Name = "Binary.Data", Type = CfbEntry.StreamType, Data = [.. Enumerable.Range(0, 6000).Select(i => unchecked((byte)(i * 7)))] });

        CfbEntry sub = new CfbEntry { Name = "Sub", Type = CfbEntry.StorageType, Clsid = InstallerClass, StateBits = 1, CreationTime = 0x01DC_0000_1234_5678, ModifiedTime = 0x01DC_0000_8765_4321 };
        sub.Children.Add(new CfbEntry { Name = "\u0005SummaryInformation", Type = CfbEntry.StreamType, Data = [9, 8, 7] });
        root.Children.Add(sub);

        return CompoundFile.Write(root, version);
    }

    private static X509Certificate2 CreateCertificate(string subject)
    {
        using RSA key = RSA.Create(2048);
        CertificateRequest request = new CertificateRequest(subject, key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid("1.3.6.1.5.5.7.3.3")], false));
        using X509Certificate2 certificate = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30));
        return X509CertificateLoader.LoadPkcs12(certificate.Export(X509ContentType.Pfx), null);
    }

    // The metadata hash covers the entries' state bits and times, which the stream digest does not
    [Fact]
    public void ChangedMetadataIsInvalid()
    {
        CfbEntry root = CompoundFile.Read(Sign(CreateInstaller(3), _first));
        CfbEntry storage = root.Children.Single(x => x.Name == "Sub");
        root.Children.Remove(storage);
        root.Children.Add(new CfbEntry { Name = storage.Name, Type = storage.Type, Clsid = storage.Clsid, StateBits = storage.StateBits, CreationTime = storage.CreationTime, ModifiedTime = storage.ModifiedTime + 1 });
        root.Children[^1].Children.AddRange(storage.Children);

        Assert.Equal(SignatureIntegrityStatus.Invalid, Verify(CompoundFile.Write(root, 3)).IntegrityStatus);
    }

    // The digest covers the metadata hash as computed, so only a check of the stream itself finds a changed one
    [Fact]
    public void ChangedMetadataStreamIsInvalid()
    {
        CfbEntry root = CompoundFile.Read(Sign(CreateInstaller(3), _first));
        root.Children.Single(x => x.Name == DigitalSignatureEx).Data[0] ^= 1;

        Assert.Equal(SignatureIntegrityStatus.Invalid, Verify(CompoundFile.Write(root, 3)).IntegrityStatus);
    }

    [Fact]
    public void ChangedStorageClassIsInvalid()
    {
        CfbEntry root = CompoundFile.Read(Sign(CreateInstaller(3), _first));
        root.Children.Single(x => x.Name == "Sub").Clsid[0] ^= 1;

        Assert.Equal(SignatureIntegrityStatus.Invalid, Verify(CompoundFile.Write(root, 3)).IntegrityStatus);
    }

    [Fact]
    public void ChangedStreamIsInvalid()
    {
        CfbEntry root = CompoundFile.Read(Sign(CreateInstaller(3), _first));
        root.Children.Single(x => x.Name == "Binary.Data").Data[0] ^= 1;

        Assert.Equal(SignatureIntegrityStatus.Invalid, Verify(CompoundFile.Write(root, 3)).IntegrityStatus);
    }

    [Fact]
    public void DetectsInstallerByContent()
    {
        byte[] signed = CodeSign.SignData(CreateInstaller(3), new SignOptions { Certificate = _first }).ToArray();
        Assert.True(CodeSignProvider.FromData(signed).HasSignature());
    }

    // When Windows checks an installer file for data after its end, it does not count the first sector of each chain, so the file must end with a later one
    [Theory]
    [InlineData(3, 0)]
    [InlineData(4, 0)]
    [InlineData(4, 4096)]
    [InlineData(4, 4097)]
    [InlineData(3, 4096)]
    public void EndsWithLaterSectorOfChain(ushort version, int streamSize)
    {
        CfbEntry root = CreateRoot();
        if (streamSize > 0)
            root.Children.Add(new CfbEntry { Name = "Big", Type = CfbEntry.StreamType, Data = new byte[streamSize] });

        foreach (byte[] file in (byte[][])[CompoundFile.Write(root, version), Sign(CompoundFile.Write(root, version), _first)])
        {
            int sectorSize = version == 4 ? 4096 : 512;
            uint last = (uint)(((file.Length - sectorSize) / sectorSize) - 1);

            Assert.Contains(last, ReadFat(file, sectorSize));
        }
    }

    // Other compound files, such as Office documents, have other root classes
    [Fact]
    public void IgnoresOtherCompoundFiles()
    {
        byte[] document = CompoundFile.Write(new CfbEntry { Name = "Root Entry", Type = CfbEntry.RootType, Clsid = new Guid("00020906-0000-0000-C000-000000000046").ToByteArray() }, 3);

        Assert.True(new MsiFormatHandler().IsValidHeader(CreateInstaller(3)));
        Assert.False(new MsiFormatHandler().IsValidHeader(document));
    }

    // Large files list FAT sectors in DIFAT sectors after the 109 in the header
    [Fact]
    public void ReadsAndWritesDifat()
    {
        CfbEntry root = CreateRoot();
        byte[] large = new byte[8 * 1024 * 1024];
        RandomNumberGenerator.Fill(large);
        root.Children.Add(new CfbEntry { Name = "Large", Type = CfbEntry.StreamType, Data = large });

        byte[] file = CompoundFile.Write(root, 3);
        Assert.NotEqual(0u, ReadUInt32LittleEndian(file.AsSpan(0x48))); // DIFAT sectors

        Assert.Equal(large, CompoundFile.Read(file).Children.Single(x => x.Name == "Large").Data);
        Assert.True(Verify(Sign(file, _first)).Success);
    }

    // A mini stream whose chain points past the end of the mini stream
    [Fact]
    public void RefusesMiniSectorOutsideMiniStream()
    {
        byte[] file = CreateInstaller(3);
        int directory = 512 + ((int)ReadUInt32LittleEndian(file.AsSpan(0x30)) * 512);
        int miniFat = 512 + ((int)ReadUInt32LittleEndian(file.AsSpan(0x3C)) * 512);

        // The mini FAT holds 128 entries, but the mini stream only 16 sectors
        const uint outside = 100;
        WriteUInt32LittleEndian(file.AsSpan(miniFat + ((int)outside * 4)), 0xFFFF_FFFE);

        for (int i = 0;; i++)
        {
            Span<byte> entry = file.AsSpan(directory + (i * 128), 128);

            if (entry[66] == CfbEntry.StreamType && ReadUInt32LittleEndian(entry[120..]) is > 0 and < 4096)
            {
                WriteUInt32LittleEndian(entry[116..], outside);
                break;
            }
        }

        Assert.Throws<InvalidFileException>(() => CodeSignProvider.FromData(file, fileName: "file.msi").HasSignature());
    }

    [Fact]
    public void RefusesSectorChainLoop()
    {
        byte[] file = CreateInstaller(3);

        // Point the directory's FAT entry at itself
        uint directory = ReadUInt32LittleEndian(file.AsSpan(0x30));
        int fat = 512 + ((int)ReadUInt32LittleEndian(file.AsSpan(0x4C)) * 512);
        WriteUInt32LittleEndian(file.AsSpan(fat + ((int)directory * 4)), directory);

        Assert.Throws<InvalidFileException>(() => CodeSignProvider.FromData(file, fileName: "file.msi").HasSignature());
    }

    // The Windows Installer SIP cannot nest signatures
    [Fact]
    public void RefusesToAppend()
    {
        byte[] signed = Sign(CreateInstaller(3), _first);
        Assert.Throws<NotSupportedException>(() => Sign(signed, _second, ExistingSignatureBehavior.Append));
    }

    [Fact]
    public void RefusesTruncatedFile()
    {
        byte[] file = CreateInstaller(3);
        Assert.Throws<InvalidFileException>(() => CodeSignProvider.FromData(file[..(file.Length - 1024)], fileName: "file.msi").HasSignature());
    }

    [Fact]
    public void RemovingSignatureRemovesBothStreams()
    {
        byte[] input = CreateInstaller(4);
        CodeSignProvider provider = CodeSignProvider.FromData(Sign(input, _first), fileName: "file.msi");

        Assert.True(provider.TryRemoveSignature(true));
        CfbEntry root = CompoundFile.Read(provider.Allocation.GetSpan());
        Assert.DoesNotContain(root.Children, x => x.Name is DigitalSignature or DigitalSignatureEx);
        AssertSameEntries(CompoundFile.Read(input), root);
        Assert.False(provider.HasSignature());
    }

    [Fact]
    public void ReplacesSignature()
    {
        byte[] input = CreateInstaller(4);
        byte[] signed = Sign(Sign(input, _first), _second);

        Assert.Equal(Sign(input, _second), signed);
        CodeSignVerificationResult result = Verify(signed);
        Assert.True(result.Success, result.Diagnostic);
        Assert.Equal(_second.RawData, Assert.Single(result.Signers).Certificate!.RawData);
    }

    [Theory]
    [InlineData(3)]
    [InlineData(4)]
    public void SignsWithSignatureAndMetadataStreams(ushort version)
    {
        byte[] input = CreateInstaller(version);
        byte[] signed = Sign(input, _first);

        CfbEntry root = CompoundFile.Read(signed);
        CfbEntry signature = Assert.Single(root.Children, x => x.Name == DigitalSignature);
        Assert.Equal(32, Assert.Single(root.Children, x => x.Name == DigitalSignatureEx).Data.Length);
        Assert.Equal(version, CompoundFile.GetMajorVersion(signed));

        SignedCms cms = new SignedCms();
        cms.Decode(signature.Data);
        Assert.Equal(_first.RawData, cms.SignerInfos[0].Certificate!.RawData);

        // Every other entry stays as it was
        AssertSameEntries(CompoundFile.Read(input), root);

        CodeSignVerificationResult result = Verify(signed);
        Assert.True(result.Success, result.Diagnostic);
        Assert.Equal(CertificateTrustStatus.Trusted, Assert.Single(result.Signers).TrustStatus);
    }

    // Older Windows versions signed without MsiDigitalSignatureEx; writing such a signature again must not add the stream, which would change the digest
    [Fact]
    public void TimestampKeepsLegacySignatureWithoutMetadataStream()
    {
        byte[] legacy = CreateLegacySigned(CreateInstaller(3));
        Assert.DoesNotContain(CompoundFile.Read(legacy).Children, x => x.Name == DigitalSignatureEx);
        Assert.True(Verify(legacy).Success, Verify(legacy).Diagnostic);

        byte[] timestamped = CodeSign.TimestampData(legacy, new TimestampOptions { TimestampAuthorityUri = new Uri("https://timestamp.example.test"), HttpClient = _client }, 0, "file.msi").ToArray();

        Assert.DoesNotContain(CompoundFile.Read(timestamped).Children, x => x.Name == DigitalSignatureEx);
        CodeSignVerificationResult result = Verify(timestamped);
        Assert.True(result.Success, result.Diagnostic);
    }

    [Fact]
    public void TimestampsSignature()
    {
        byte[] signed = Sign(CreateInstaller(3), _first);

        byte[] timestamped = CodeSign.TimestampData(signed, new TimestampOptions { TimestampAuthorityUri = new Uri("https://timestamp.example.test"), HttpClient = _client }, 0, "file.msi").ToArray();

        SignedCms cms = CodeSignProvider.FromData(timestamped, fileName: "file.msi").GetSignature()!;
        Assert.Contains(cms.SignerInfos[0].UnsignedAttributes.Cast<CryptographicAttributeObject>(), x => x.Oid.Value == MsCounterSignOid);

        CodeSignVerificationResult result = Verify(timestamped);
        Assert.True(result.Success, result.Diagnostic);
        Assert.Equal(TimestampVerificationStatus.Trusted, Assert.Single(result.Signers).TimestampStatus);
    }

    // Only a stream holds a signature, so a storage with its name is content that the digest must cover
    [Fact]
    public void AddedStorageWithSignatureNameIsInvalid()
    {
        CfbEntry root = CompoundFile.Read(CreateLegacySigned(CreateInstaller(3)));
        Assert.Equal(SignatureIntegrityStatus.Valid, Verify(CompoundFile.Write(root, 3)).IntegrityStatus);

        CfbEntry storage = new CfbEntry { Name = DigitalSignatureEx, Type = CfbEntry.StorageType };
        storage.Children.Add(new CfbEntry { Name = "Payload", Type = CfbEntry.StreamType, Data = [1, 2, 3] });
        root.Children.Add(storage);

        Assert.Equal(SignatureIntegrityStatus.Invalid, Verify(CompoundFile.Write(root, 3)).IntegrityStatus);
    }

    [Fact]
    public void DuplicateNamesAreRejected()
    {
        CfbEntry root = CompoundFile.Read(Sign(CreateInstaller(3), _first));
        root.Children.Add(new CfbEntry { Name = DigitalSignature, Type = CfbEntry.StorageType });
        byte[] data = CompoundFile.Write(root, 3);

        Assert.Throws<InvalidFileException>(() => CompoundFile.Read(data));
    }

    // Without a limit, the recursion ends the process
    [Fact]
    public void DeeplyNestedStoragesAreRejected()
    {
        CfbEntry root = CreateRoot();
        CfbEntry current = root;

        for (int i = 0; i < 200; i++)
        {
            CfbEntry child = new CfbEntry { Name = "S", Type = CfbEntry.StorageType };
            current.Children.Add(child);
            current = child;
        }

        byte[] data = CompoundFile.Write(root, 3);
        Assert.Throws<InvalidFileException>(() => CompoundFile.Read(data));
    }

    [Theory]
    [InlineData(int.MaxValue)]
    [InlineData(2_000_000_000)]
    public void StreamLargerThanTheFileIsRejectedBeforeAllocation(int size)
    {
        byte[] data = CreateInstaller(3);
        int entry = data.AsSpan().IndexOf(System.Text.Encoding.Unicode.GetBytes("Binary.Data"));
        WriteUInt32LittleEndian(data.AsSpan(entry + 120), (uint)size);

        long before = GC.GetAllocatedBytesForCurrentThread();
        Assert.Throws<InvalidFileException>(() => CompoundFile.Read(data));
        Assert.True(GC.GetAllocatedBytesForCurrentThread() - before < 10_000_000);
    }

    // Many streams on the same sectors would make a small file take gigabytes of memory
    [Fact]
    public void StreamsSharingSectorsAreRejected()
    {
        CfbEntry root = CreateRoot();
        root.Children.Add(new CfbEntry { Name = "Shared", Type = CfbEntry.StreamType, Data = new byte[100_000] });

        for (int i = 0; i < 4; i++)
            root.Children.Add(new CfbEntry { Name = $"Alias{i}", Type = CfbEntry.StreamType, Data = new byte[4096] });

        byte[] data = CompoundFile.Write(root, 3);
        int shared = data.AsSpan().IndexOf(System.Text.Encoding.Unicode.GetBytes("Shared"));

        for (int i = 0; i < 4; i++)
        {
            int alias = data.AsSpan().IndexOf(System.Text.Encoding.Unicode.GetBytes($"Alias{i}"));
            data.AsSpan(shared + 116, 8).CopyTo(data.AsSpan(alias + 116));
        }

        Assert.Throws<InvalidFileException>(() => CompoundFile.Read(data));
    }
}