using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Genbox.FastCodeSign.Enums;
using Genbox.FastCodeSign.Misc;
using Genbox.FastCodeSign.Models;
using static System.Buffers.Binary.BinaryPrimitives;

namespace Genbox.FastCodeSign.Tests;

/// <summary>Cabinet files, signed as the Windows cabinet SIP signs them: a record in the per-cabinet reserved area points to the signature after the cabinet data.</summary>
public sealed class CabTests : IDisposable
{
    private const string NestedSignatureOid = "1.3.6.1.4.1.311.2.4.1";

    private readonly X509Certificate2 _first = CreateCertificate("CN=First");
    private readonly X509Certificate2 _second = CreateCertificate("CN=Second");

    public void Dispose()
    {
        _first.Dispose();
        _second.Dispose();
    }

    [Theory]
    [InlineData(0, 1)]
    [InlineData(0, 3)]
    [InlineData(6144, 1)]
    [InlineData(4, 2)]
    public void SignsWithAuthenticodeRecord(int headerReserve, int folders)
    {
        byte[] cab = CreateCab(folders, headerReserve);
        byte[] signed = Sign(cab, _first);

        // The reserved area becomes the 20-byte record, and cbCabinet ends where the signature starts
        uint cabinetSize = ReadUInt32LittleEndian(signed.AsSpan(8));
        Assert.Equal(cab.Length - (headerReserve == 0 ? 0 : 4 + headerReserve) + 24, (int)cabinetSize);
        Assert.Equal(4, ReadUInt16LittleEndian(signed.AsSpan(30)) & 4);
        Assert.Equal(20, ReadUInt16LittleEndian(signed.AsSpan(36)));
        Assert.Equal(0x0010_0000u, ReadUInt32LittleEndian(signed.AsSpan(40)));
        Assert.Equal(cabinetSize, ReadUInt32LittleEndian(signed.AsSpan(44)));
        Assert.Equal(signed.Length - (int)cabinetSize, (int)ReadUInt32LittleEndian(signed.AsSpan(48)));
        Assert.Equal(0, (signed.Length - (int)cabinetSize) % 8);

        // The folder offsets move with the data
        for (int i = 0; i < folders; i++)
        {
            int start = (int)ReadUInt32LittleEndian(signed.AsSpan(60 + (i * 8)));
            Assert.Equal("Content"u8.ToArray(), signed.AsSpan(start + 8, 7).ToArray());
        }

        CodeSignVerificationResult result = Verify(signed);
        Assert.True(result.Success, result.Diagnostic);
        Assert.Equal(CertificateTrustStatus.Trusted, Assert.Single(result.Signers).TrustStatus);
    }

    [Fact]
    public void DetectsCabinetByContent()
    {
        byte[] signed = CodeSign.SignData(CreateCab(1), new SignOptions { Certificate = _first }).ToArray();
        Assert.True(CodeSignProvider.FromData(signed).HasSignature());
    }

    [Fact]
    public void ReplacesSignature()
    {
        byte[] cab = CreateCab(2);
        byte[] signed = Sign(Sign(cab, _first), _second);

        Assert.Equal(Sign(cab, _second), signed);
        CodeSignVerificationResult result = Verify(signed);
        Assert.True(result.Success, result.Diagnostic);
        Assert.Equal(_second.RawData, Assert.Single(result.Signers).Certificate!.RawData);
    }

    [Fact]
    public void NestsSignature()
    {
        byte[] signed = Sign(Sign(CreateCab(2), _first), _second, ExistingSignatureBehavior.Append);

        SignedCms cms = CodeSignProvider.FromData(signed, fileName: "file.cab").GetSignature()!;
        Assert.Contains(cms.SignerInfos[0].UnsignedAttributes.Cast<CryptographicAttributeObject>(), x => x.Oid.Value == NestedSignatureOid);

        Assert.True(Verify(signed, 1).Success);
        Assert.Equal(2, Verify(signed).Signers.Count);
    }

    [Fact]
    public void ChangedDataIsInvalid()
    {
        byte[] signed = Sign(CreateCab(1), _first);
        int start = (int)ReadUInt32LittleEndian(signed.AsSpan(60));
        signed[start + 8] ^= 1;

        Assert.Equal(SignatureIntegrityStatus.Invalid, Verify(signed).IntegrityStatus);
    }

    // The signature also signs a hash of cbCabinet, so it does not fit another cabinet of the same content
    [Fact]
    public void SignatureOfOtherCabinetIsInvalid()
    {
        byte[] signed = Sign(CreateCab(1), _first);
        byte[] other = Sign(CreateCab(1, content: "Other content of the cabinet member"), _first);

        int size = (int)ReadUInt32LittleEndian(signed.AsSpan(8));
        int otherSize = (int)ReadUInt32LittleEndian(other.AsSpan(8));
        byte[] mixed = [.. signed.AsSpan(0, size), .. other.AsSpan(otherSize)];
        WriteUInt32LittleEndian(mixed.AsSpan(48), (uint)(other.Length - otherSize));

        Assert.Equal(SignatureIntegrityStatus.Invalid, Verify(mixed).IntegrityStatus);
    }

    [Theory]
    [InlineData(0, 0)]
    [InlineData(0, 8)]
    public void RemovingSignatureRestoresUnsignedCabinet(int headerReserve, int folderReserve)
    {
        byte[] unsigned = CreateCab(2, headerReserve, folderReserve);
        CodeSignProvider provider = CodeSignProvider.FromData(Sign(unsigned, _first), fileName: "file.cab");

        Assert.True(provider.TryRemoveSignature(true));
        Assert.Equal(unsigned, provider.Allocation.GetSpan().ToArray());
        Assert.False(provider.HasSignature());
    }

    [Fact]
    public void RemovesUnsignedAttributes()
    {
        byte[] cab = CreateCab(1);
        byte[] nested = Sign(Sign(cab, _first), _second, ExistingSignatureBehavior.Append);

        byte[] removed = CodeSign.RemoveSignatureParts(nested, SignatureParts.UnsignedAttributes, "file.cab").ToArray();

        Assert.Equal(Sign(cab, _first), removed);
    }

    // Windows refuses reserved areas in data blocks, and a 20-byte per-cabinet one that is not a signature record
    [Theory]
    [InlineData(0, 4)]
    [InlineData(20, 0)]
    public void RefusesWhatWindowsRefuses(int headerReserve, int dataReserve)
    {
        byte[] cab = CreateCab(1, headerReserve, dataReserve: dataReserve);
        Assert.Throws<InvalidDataException>(() => Sign(cab, _first));
    }

    [Fact]
    public void RefusesDataAfterCabinet()
    {
        byte[] cab = [.. CreateCab(1), 0, 0, 0, 0];
        Assert.ThrowsAny<Exception>(() => Sign(cab, _first));
    }

    // A cbCabinet smaller than the header must not send the set name scan out of range
    [Fact]
    public void RefusesCabinetSizeInsideHeader()
    {
        byte[] cab = CreateCab(1);
        WriteUInt32LittleEndian(cab.AsSpan(8), 10);
        WriteUInt16LittleEndian(cab.AsSpan(30), 1); // previous cabinet

        Assert.Throws<InvalidFileException>(() => CodeSignProvider.FromData(cab, fileName: "file.cab").HasSignature());
    }

    private byte[] Sign(byte[] data, X509Certificate2 certificate, ExistingSignatureBehavior behavior = ExistingSignatureBehavior.Replace)
        => CodeSign.SignData(data, new SignOptions { Certificate = certificate, ExistingSignatureBehavior = behavior }, "file.cab").ToArray();

    private CodeSignVerificationResult Verify(byte[] data, int? index = null) => CodeSignProvider.FromData(data, fileName: "file.cab").VerifySignature(new CodeSignVerificationOptions
    {
        TrustMode = X509ChainTrustMode.CustomRootTrust,
        CustomTrustRoots = [_first, _second],
        RevocationMode = X509RevocationMode.NoCheck,
        SignatureIndex = index
    });

    /// <summary>An uncompressed cabinet with one file in each folder, and reserved areas of the given sizes, as makecab writes it.</summary>
    internal static byte[] CreateCab(int folders, int headerReserve = 0, int folderReserve = 0, int dataReserve = 0, string content = "Content of the cabinet member")
    {
        bool reserve = headerReserve != 0 || folderReserve != 0 || dataReserve != 0;
        byte[] payload = Encoding.ASCII.GetBytes(content);

        int foldersOffset = 36 + (reserve ? 4 + headerReserve : 0);
        int filesOffset = foldersOffset + (folders * (8 + folderReserve));
        int fileEntry = 16 + "f0.txt".Length + 1;
        int dataOffset = filesOffset + (folders * fileEntry);
        int dataBlock = 8 + dataReserve + payload.Length;

        byte[] cab = new byte[dataOffset + (folders * dataBlock)];
        Span<byte> span = cab;
        "MSCF"u8.CopyTo(span);
        WriteUInt32LittleEndian(span[8..], (uint)cab.Length);
        WriteUInt32LittleEndian(span[16..], (uint)filesOffset);
        span[24] = 3; // version 1.3
        span[25] = 1;
        WriteUInt16LittleEndian(span[26..], (ushort)folders);
        WriteUInt16LittleEndian(span[28..], (ushort)folders);
        WriteUInt16LittleEndian(span[30..], (ushort)(reserve ? 4 : 0));
        WriteUInt16LittleEndian(span[32..], 0x1234);

        if (reserve)
        {
            WriteUInt16LittleEndian(span[36..], (ushort)headerReserve);
            span[38] = (byte)folderReserve;
            span[39] = (byte)dataReserve;
        }

        for (int i = 0; i < folders; i++)
        {
            Span<byte> folder = span[(foldersOffset + (i * (8 + folderReserve)))..];
            WriteUInt32LittleEndian(folder, (uint)(dataOffset + (i * dataBlock)));
            WriteUInt16LittleEndian(folder[4..], 1); // one data block, stored

            Span<byte> file = span[(filesOffset + (i * fileEntry))..];
            WriteUInt32LittleEndian(file, (uint)payload.Length);
            WriteUInt16LittleEndian(file[8..], (ushort)i);
            Encoding.ASCII.GetBytes($"f{i}.txt").CopyTo(file[16..]);

            Span<byte> data = span[(dataOffset + (i * dataBlock))..];
            WriteUInt16LittleEndian(data[4..], (ushort)payload.Length);
            WriteUInt16LittleEndian(data[6..], (ushort)payload.Length);
            payload.CopyTo(data[(8 + dataReserve)..]);
        }

        return cab;
    }

    private static X509Certificate2 CreateCertificate(string subject)
    {
        using RSA key = RSA.Create(2048);
        CertificateRequest request = new CertificateRequest(subject, key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid("1.3.6.1.5.5.7.3.3")], false));
        using X509Certificate2 certificate = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30));
        return X509CertificateLoader.LoadPkcs12(certificate.Export(X509ContentType.Pfx), null);
    }
}
