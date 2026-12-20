using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;
using Genbox.FastCodeSign.Tests.Code;

namespace Genbox.FastCodeSign.Tests;

/// <summary>
/// <see cref="SignOptions.Description" /> and <see cref="SignOptions.DescriptionUrl" /> are written in SpcSpOpusInfo as signtool /d and /du write them:
/// the description as a BMPString (SpcString unicode), the URL as an IA5String (SpcLink url), padded with a space to an even length as SignerSignEx3 pads it.
/// </summary>
public class DescriptionTests
{
    private const string SpcSpOpusInfoOid = "1.3.6.1.4.1.311.2.1.12";

    [Theory]
    [InlineData("Unsigned/WinPe/exe_unsigned.dat", "file.exe")]
    [InlineData("Unsigned/PowerShell/ps1_unsigned.dat", "file.ps1")]
    public void WritesDescriptionAndUrl(string file, string fileName)
    {
        (string? description, string? url) = ReadOpusInfo(Sign(file, fileName, "Grüße ✓", new Uri("https://example.com/info")));

        Assert.Equal("Grüße ✓", description);
        Assert.Equal("https://example.com/info", url);
    }

    [Fact]
    public void WritesEmptySequenceWithoutEither()
    {
        byte[] data = Sign("Unsigned/WinPe/exe_unsigned.dat", "file.exe", null, null);
        Assert.Equal("0\0"u8.ToArray(), GetOpusInfo(data));
    }

    [Theory]
    [InlineData("http://example.com/", "http://example.com/ ")]
    [InlineData("http://example.com/x", "http://example.com/x")]
    [InlineData("x", "x ")]
    public void PadsOddLengthUrlWithSpace(string link, string expected)
    {
        (string? description, string? written) = ReadOpusInfo(Sign("Unsigned/WinPe/exe_unsigned.dat", "file.exe", null, new Uri(link, UriKind.RelativeOrAbsolute)));

        Assert.Null(description);
        Assert.Equal(expected, written);
    }

    [Fact]
    public void RefusesNonAsciiUrl()
        => Assert.Throws<ArgumentException>(() => Sign("Unsigned/WinPe/exe_unsigned.dat", "file.exe", "Program", new Uri("https://example.com/grüße")));

    private static byte[] Sign(string file, string fileName, string? description, Uri? url)
    {
        using RSA key = RSA.Create(2048);
        CertificateRequest request = new CertificateRequest("CN=Description", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        using X509Certificate2 certificate = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));

        byte[] data = File.ReadAllBytes(Path.Combine(Constants.FilesDir, file));
        return CodeSign.SignData(data, new SignOptions { Certificate = certificate, Description = description, DescriptionUrl = url }, fileName).ToArray();
    }

    private static byte[] GetOpusInfo(byte[] data)
    {
        SignerInfo signer = CodeSignProvider.FromData(data).GetSignature()!.SignerInfos[0];
        return Assert.Single(signer.SignedAttributes.Cast<CryptographicAttributeObject>(), x => x.Oid.Value == SpcSpOpusInfoOid).Values[0].RawData;
    }

    // SpcSpOpusInfo ::= SEQUENCE { programName [0] EXPLICIT SpcString OPTIONAL, moreInfo [1] EXPLICIT SpcLink OPTIONAL }
    private static (string? Description, string? Url) ReadOpusInfo(byte[] data)
    {
        AsnReader reader = new AsnReader(GetOpusInfo(data), AsnEncodingRules.DER).ReadSequence();
        string? description = null;
        string? url = null;

        if (reader.HasData && reader.PeekTag().HasSameClassAndValue(new Asn1Tag(TagClass.ContextSpecific, 0, true)))
            description = reader.ReadSequence(new Asn1Tag(TagClass.ContextSpecific, 0, true)).ReadCharacterString(UniversalTagNumber.BMPString, new Asn1Tag(TagClass.ContextSpecific, 0));

        if (reader.HasData)
            url = reader.ReadSequence(new Asn1Tag(TagClass.ContextSpecific, 1, true)).ReadCharacterString(UniversalTagNumber.IA5String, new Asn1Tag(TagClass.ContextSpecific, 0));

        reader.ThrowIfNotEmpty();
        return (description, url);
    }
}
