using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;
using Genbox.FastCodeSign.Abstracts;
using Genbox.FastCodeSign.Allocations;
using Genbox.FastCodeSign.Enums;
using Genbox.FastCodeSign.Handlers;
using Genbox.FastCodeSign.Internal.Extensions;
using Genbox.FastCodeSign.Internal.WinPe;
using Genbox.FastCodeSign.Internal.WinPe.Enums;
using Genbox.FastCodeSign.Internal.WinPe.Spc;
using Genbox.FastCodeSign.Models;
using Genbox.FastCodeSign.Tests.Code;
using static System.Buffers.Binary.BinaryPrimitives;

namespace Genbox.FastCodeSign.Tests;

/// <summary>
/// <see cref="PeFormatOptions.PageHashes" /> writes page hashes as signtool /ph does: a table of 4 KiB page offsets and hashes, with the file digest algorithm, in
/// an SpcSerializedObject moniker of SpcPeImageData. Verification checks them when they are present.
/// </summary>
public sealed class PageHashTests : IDisposable
{
    private readonly X509Certificate2 _certificate = CreateCertificate();

    public void Dispose() => _certificate.Dispose();

    private byte[] Sign(byte[] data, HashAlgorithmName hash, bool pageHashes) => CodeSign.SignData(data, new SignOptions { Certificate = _certificate, HashAlgorithm = hash }, new PeFormatOptions { PageHashes = pageHashes }, "file.exe").ToArray();

    private CodeSignVerificationResult Verify(byte[] data) => CodeSignProvider.FromData(data, fileName: "file.exe").VerifySignature(Options());

    private CodeSignVerificationOptions Options() => new CodeSignVerificationOptions
    {
        TrustMode = X509ChainTrustMode.CustomRootTrust,
        CustomTrustRoots = [_certificate],
        RevocationMode = X509RevocationMode.NoCheck
    };

    private static SpcLink ReadLink(byte[] data)
    {
        SpcIndirectDataContent content = SpcIndirectDataContent.Decode(CodeSignProvider.FromData(data, fileName: "file.exe").GetSignature()!.ContentInfo.Content);
        return SpcPeImageData.DecodeFile(content.Data);
    }

    private static byte[] Fixture(string kind) => File.ReadAllBytes(Path.Combine(Constants.FilesDir, $"Unsigned/WinPe/{kind}_unsigned.dat"));

    private static X509Certificate2 CreateCertificate()
    {
        using RSA key = RSA.Create(2048);
        CertificateRequest request = new CertificateRequest("CN=Page Hashes", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid("1.3.6.1.5.5.7.3.3")], false));
        return request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(10));
    }

    [Fact]
    public void NestedSignatureWithPageHashesVerifies()
    {
        byte[] data = Sign(Fixture("dll"), HashAlgorithmName.SHA256, false);
        data = CodeSign.SignData(data, new SignOptions { Certificate = _certificate, ExistingSignatureBehavior = ExistingSignatureBehavior.Append }, new PeFormatOptions { PageHashes = true }, "file.dll").ToArray();

        CodeSignVerificationResult result = Verify(data);
        Assert.True(result.Success, result.Diagnostic);
        Assert.Equal(2, result.Signers.Count);
    }

    // The section table does not have to follow the file order, but the page table does
    [Fact]
    public void OrdersPagesByFileOffset()
    {
        byte[] original = Fixture("exe");
        WinPeContext context = WinPeContext.Create(original);
        Assert.True(context.NumberOfSections >= 2);

        byte[] swapped = original.ToArray();
        Span<byte> first = swapped.AsSpan((int)context.SectionTableOffset, 40);
        Span<byte> last = swapped.AsSpan((int)context.SectionTableOffset + ((context.NumberOfSections - 1) * 40), 40);
        byte[] temp = first.ToArray();
        last.CopyTo(first);
        temp.CopyTo(last);

        byte[] expected = PageHashes.Compute(context, original, HashAlgorithmName.SHA256);
        byte[] actual = PageHashes.Compute(WinPeContext.Create(swapped), swapped, HashAlgorithmName.SHA256);

        // Only the header page differs, as the section table is part of it
        Assert.Equal(expected.Length, actual.Length);
        Assert.Equal(expected.AsSpan(36).ToArray(), actual.AsSpan(36).ToArray());
    }

    [Fact]
    public void RejectsPageHashesThatDoNotMatch()
    {
        // A signer that hashes the image correctly, but takes the page hashes from another image: the digest matches, the page hashes do not
        byte[] original = Fixture("exe");
        WinPeContext originalContext = WinPeContext.Create(original);
        int sectionStart = (int)ReadUInt32LittleEndian(PageHashes.Compute(originalContext, original, HashAlgorithmName.SHA256).AsSpan(36));

        byte[] changed = original.ToArray();
        changed[sectionStart] ^= 0xFF;
        WinPeContext changedContext = WinPeContext.Create(changed);

        IFormatHandler handler = new PeFormatHandler();
        CmsSigner signer = new CmsSigner(SubjectIdentifierType.IssuerAndSerialNumber, _certificate) { DigestAlgorithm = HashAlgorithmName.SHA256.ToOid() };
        SpcPeImageData imageData = new SpcPeImageData(SpcPeImageFlags.None, PageHashes.CreateLink(originalContext, original, HashAlgorithmName.SHA256));
        SpcIndirectDataContent content = new SpcIndirectDataContent(imageData.Encode(), SpcPeImageData.ObjectIdentifier, signer.DigestAlgorithm, handler.ComputeHash(changedContext, changed, HashAlgorithmName.SHA256), null);

        MemoryAllocation allocation = new MemoryAllocation(changed);
        handler.WriteSignature(changedContext, allocation, new Signature(AuthenticodeCms.Sign(content, signer, true), null));
        byte[] signed = allocation.Data.ToArray();

        CodeSignProvider provider = CodeSignProvider.FromData(signed, fileName: "file.exe");
        CodeSignVerificationResult result = provider.VerifySignature(Options());

        // WinVerifyTrust accepts such a file, as its default policy does not check page hashes; Windows code integrity rejects the pages when it loads them
        Assert.Equal(SignatureIntegrityStatus.Invalid, result.IntegrityStatus);
        Assert.Contains("page hashes", result.Diagnostic, StringComparison.Ordinal);
        Assert.False(provider.HasValidSignature(provider.GetSignature()!));
    }

    [Fact]
    public void WithoutOptionWritesEmptyFileName()
    {
        SpcLink link = ReadLink(Sign(Fixture("dll"), HashAlgorithmName.SHA256, false));
        Assert.Null(link.Moniker);
        Assert.Equal("", link.File?.Unicode);
    }

    [Theory]
    [InlineData("SHA1", PageHashes.V1Oid, 20)]
    [InlineData("SHA256", PageHashes.V2Oid, 32)]
    [InlineData("SHA384", PageHashes.V2Oid, 48)]
    [InlineData("SHA512", PageHashes.V2Oid, 64)]
    public void WritesPageHashesWithFileDigest(string hashName, string expectedOid, int hashSize)
    {
        HashAlgorithmName hash = new HashAlgorithmName(hashName);
        byte[] data = Sign(Fixture("exe"), hash, true);

        SpcLink link = ReadLink(data);
        SpcSerializedObject moniker = Assert.IsType<SpcSerializedObject>(link.Moniker);
        Assert.Equal(PageHashes.ClassId, moniker.ClassId);

        AsnReader attribute = new AsnReader(moniker.SerializedData, AsnEncodingRules.DER).ReadSetOf().ReadSequence();
        Assert.Equal(expectedOid, attribute.ReadObjectIdentifier());
        byte[] table = attribute.ReadSetOf().ReadOctetString();

        // The first page is the headers at offset 0, and the last entry is the end of the last section with an empty hash
        int entrySize = 4 + hashSize;
        Assert.Equal(0, table.Length % entrySize);
        Assert.Equal(0u, ReadUInt32LittleEndian(table));
        Assert.True(table.AsSpan(table.Length - hashSize).IndexOfAnyExcept((byte)0) < 0);
        uint previous = 0;

        for (int i = entrySize; i < table.Length; i += entrySize)
        {
            uint offset = ReadUInt32LittleEndian(table.AsSpan(i));
            Assert.True(offset > previous);
            previous = offset;
        }

        Assert.True(Verify(data).Success);
    }
}