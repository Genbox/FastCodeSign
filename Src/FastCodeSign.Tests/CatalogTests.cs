using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;
using Genbox.FastCodeSign.Enums;
using Genbox.FastCodeSign.Models;

namespace Genbox.FastCodeSign.Tests;

/// <summary>Catalog files, signed as the Windows catalog SIP signs them: the signature signs the certificate trust list itself, and the whole file is the signature.</summary>
public sealed class CatalogTests : IDisposable
{
    private readonly HttpClient _client;

    private readonly X509Certificate2 _first = CreateCertificate("CN=First");
    private readonly X509Certificate2 _second = CreateCertificate("CN=Second");
    private readonly X509Certificate2 _tsa = TimestampTransportTests.CreateTimestampCertificate();

    public CatalogTests()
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

    private const string CtlOid = "1.3.6.1.4.1.311.10.1";
    private const string DataOid = "1.2.840.113549.1.7.1";
    private const string MsCounterSignOid = "1.3.6.1.4.1.311.3.3.1";
    private const string NestedSignatureOid = "1.3.6.1.4.1.311.2.4.1";

    private byte[] Sign(byte[] data, X509Certificate2 certificate, ExistingSignatureBehavior behavior = ExistingSignatureBehavior.Replace) => CodeSign.SignData(data, new SignOptions { Certificate = certificate, ExistingSignatureBehavior = behavior }, "file.cat").ToArray();

    private static SignerInfo Primary(byte[] data) => CodeSignProvider.FromData(data, fileName: "file.cat").GetSignature()!.SignerInfos[0];

    private CodeSignVerificationResult Verify(byte[] data, int? index = null) => CodeSignProvider.FromData(data, fileName: "file.cat").VerifySignature(new CodeSignVerificationOptions
    {
        TrustMode = X509ChainTrustMode.CustomRootTrust,
        CustomTrustRoots = [_first, _second, _tsa],
        RevocationMode = X509RevocationMode.NoCheck,
        SignatureIndex = index
    });

    /// <summary>A certificate trust list as makecat writes it: the catalog list usage, an identifier, a time, the member algorithm and SHA-1 member hashes.</summary>
    internal static byte[] CreateCtl(int members)
    {
        AsnWriter writer = new AsnWriter(AsnEncodingRules.DER);

        using (writer.PushSequence())
        {
            using (writer.PushSequence())
                writer.WriteObjectIdentifier("1.3.6.1.4.1.311.12.1.1"); // szOID_CATALOG_LIST

            writer.WriteOctetString(new byte[16]);
            writer.WriteUtcTime(new DateTimeOffset(2026, 1, 1, 0, 0, 0, TimeSpan.Zero));

            using (writer.PushSequence())
            {
                writer.WriteObjectIdentifier("1.3.6.1.4.1.311.12.1.2"); // szOID_CATALOG_LIST_MEMBER
                writer.WriteNull();
            }

            if (members > 0)
            {
                using (writer.PushSequence())
                {
                    for (int i = 0; i < members; i++)
                    {
                        using (writer.PushSequence())
                            writer.WriteOctetString(Enumerable.Repeat((byte)i, 20).ToArray()); // A SHA-1 member hash
                    }
                }
            }
        }

        return writer.Encode();
    }

    /// <summary>The unsigned catalog makecat writes: SignedData without digest algorithms, certificates or signers.</summary>
    internal static byte[] CreateCatalog(byte[] ctl)
    {
        AsnWriter writer = new AsnWriter(AsnEncodingRules.DER);

        using (writer.PushSequence())
        {
            writer.WriteObjectIdentifier("1.2.840.113549.1.7.2");

            using (writer.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 0, true)))
            using (writer.PushSequence())
            {
                writer.WriteInteger(1);
                writer.PushSetOf().Dispose();

                using (writer.PushSequence())
                {
                    writer.WriteObjectIdentifier(CtlOid);

                    using (writer.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 0, true)))
                        writer.WriteEncodedValue(ctl);
                }

                writer.PushSetOf().Dispose();
            }
        }

        return writer.Encode();
    }

    private static X509Certificate2 CreateCertificate(string subject)
    {
        using RSA key = RSA.Create(2048);
        CertificateRequest request = new CertificateRequest(subject, key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid("1.3.6.1.5.5.7.3.3")], false));
        return request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(10));
    }

    [Fact]
    public void ChangedListIsInvalid()
    {
        byte[] ctl = CreateCtl(2);
        byte[] signed = Sign(Sign(CreateCatalog(ctl), _first), _second, ExistingSignatureBehavior.Append);

        // The last byte of the list is part of the last member hash
        signed[(signed.AsSpan().IndexOf(ctl) + ctl.Length) - 1] ^= 1;

        Assert.Equal(SignatureIntegrityStatus.Invalid, Verify(signed).IntegrityStatus);
    }

    [Fact]
    public void DetectsCatalogByContent()
    {
        byte[] signed = CodeSign.SignData(CreateCatalog(CreateCtl(2)), new SignOptions { Certificate = _first }).ToArray();
        Assert.True(CodeSignProvider.FromData(signed).HasSignature());
    }

    [Fact]
    public void NestedSignatureOverAnotherListIsInvalid()
    {
        byte[] signed = Sign(CreateCatalog(CreateCtl(2)), _first);
        byte[] other = Sign(Sign(CreateCatalog(CreateCtl(3)), _first), _second, ExistingSignatureBehavior.Append);

        SignedCms cms = new SignedCms();
        cms.Decode(signed);
        cms.SignerInfos[0].AddUnsignedAttribute(Primary(other).UnsignedAttributes.Cast<CryptographicAttributeObject>().Single().Values[0]);

        Assert.Equal(SignatureIntegrityStatus.Invalid, Verify(cms.Encode()).IntegrityStatus);
    }

    // Windows signs a nested signature as detached id-data over the whole encoded list, with its tag and length, unlike the primary signature
    [Fact]
    public void NestsDetachedSignatureOverWholeList()
    {
        byte[] ctl = CreateCtl(2);
        byte[] signed = Sign(Sign(CreateCatalog(ctl), _first), _second, ExistingSignatureBehavior.Append);

        SignerInfo primary = Primary(signed);
        CryptographicAttributeObject attribute = Assert.Single(primary.UnsignedAttributes.Cast<CryptographicAttributeObject>());
        Assert.Equal(NestedSignatureOid, attribute.Oid.Value);

        SignedCms nested = new SignedCms();
        nested.Decode(Assert.Single(attribute.Values.Cast<AsnEncodedData>()).RawData);
        Assert.Equal(DataOid, nested.ContentInfo.ContentType.Value);
        Assert.Empty(nested.ContentInfo.Content);
        Pkcs9MessageDigest digest = nested.SignerInfos[0].SignedAttributes.Cast<CryptographicAttributeObject>().SelectMany(x => x.Values.Cast<AsnEncodedData>()).OfType<Pkcs9MessageDigest>().Single();
        Assert.Equal(SHA256.HashData(ctl), digest.MessageDigest);

        CodeSignVerificationResult result = Verify(signed);
        Assert.True(result.Success, result.Diagnostic);
        Assert.Equal(2, result.Signers.Count);

        CodeSignVerificationResult chosen = Verify(signed, 1);
        Assert.True(chosen.Success, chosen.Diagnostic);
        Assert.Equal(_second.RawData, Assert.Single(chosen.Signers).Certificate!.RawData);
    }

    [Fact]
    public void RemovesUnsignedAttributes()
    {
        byte[] nested = Sign(Sign(CreateCatalog(CreateCtl(2)), _first), _second, ExistingSignatureBehavior.Append);

        byte[] removed = CodeSign.RemoveSignatureParts(nested, SignatureParts.UnsignedAttributes, "file.cat").ToArray();

        Assert.Equal(Sign(CreateCatalog(CreateCtl(2)), _first), removed);
    }

    [Fact]
    public void RemovingSignatureRestoresUnsignedCatalog()
    {
        byte[] unsigned = CreateCatalog(CreateCtl(2));
        CodeSignProvider provider = CodeSignProvider.FromData(Sign(unsigned, _first), fileName: "file.cat");

        Assert.True(provider.TryRemoveSignature(true));
        Assert.Equal(unsigned, provider.Allocation.GetSpan().ToArray());
        Assert.False(provider.HasSignature());
    }

    [Fact]
    public void ReplacesSignature()
    {
        byte[] signed = Sign(Sign(CreateCatalog(CreateCtl(2)), _first), _second);

        CodeSignVerificationResult result = Verify(signed);
        Assert.True(result.Success, result.Diagnostic);
        Assert.Equal(_second.RawData, Assert.Single(result.Signers).Certificate!.RawData);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(3)]
    public void SignsTheListItself(int members)
    {
        byte[] ctl = CreateCtl(members);
        byte[] signed = Sign(CreateCatalog(ctl), _first);

        // The file is the CMS, with the list as its content, as PKCS #7 puts it: directly in the content field
        SignedCms cms = new SignedCms();
        cms.Decode(signed);
        Assert.Equal(CtlOid, cms.ContentInfo.ContentType.Value);
        Assert.Equal(ctl, cms.ContentInfo.Content);

        CodeSignVerificationResult result = Verify(signed);
        Assert.True(result.Success, result.Diagnostic);
        Assert.Equal(CertificateTrustStatus.Trusted, Assert.Single(result.Signers).TrustStatus);
    }

    // Timestamps go in szOID_RFC3161_counterSign, as in other Authenticode signatures, also in a nested signature
    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    public void TimestampsSignature(int index)
    {
        byte[] signed = Sign(Sign(CreateCatalog(CreateCtl(2)), _first), _second, ExistingSignatureBehavior.Append);

        byte[] timestamped = CodeSign.TimestampData(signed, new TimestampOptions { TimestampAuthorityUri = new Uri("https://timestamp.example.test"), HttpClient = _client }, index, "file.cat").ToArray();

        SignedCms target = new SignedCms();
        target.Decode(index == 0 ? timestamped : Primary(timestamped).UnsignedAttributes.Cast<CryptographicAttributeObject>().Single(x => x.Oid.Value == NestedSignatureOid).Values[0].RawData);
        Assert.Contains(target.SignerInfos[0].UnsignedAttributes.Cast<CryptographicAttributeObject>(), x => x.Oid.Value == MsCounterSignOid);

        CodeSignVerificationResult result = Verify(timestamped);
        Assert.True(result.Success, result.Diagnostic);
        Assert.Equal(TimestampVerificationStatus.Trusted, result.Signers[index].TimestampStatus);
    }
}