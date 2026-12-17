using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Genbox.FastCodeSign.Models;

namespace Genbox.FastCodeSign.Tests;

/// <summary>VBScript and JScript files, signed as the Windows Script Host SIP (wshext.dll) signs them.</summary>
public sealed class WshScriptTests : IDisposable
{
    private const string VbsText = "WScript.Echo \"hi\"\r\n";

    private readonly X509Certificate2 _certificate = CreateCertificate();

    public void Dispose() => _certificate.Dispose();

    // The digest Windows signs for VbsText: SHA-256 of the UTF-16 text and its length in characters, whatever the file's encoding
    [Theory]
    [InlineData("ascii")]
    [InlineData("utf8-bom")]
    [InlineData("utf16le-bom")]
    [InlineData("utf16be-bom")]
    public void HashesDecodedTextAndLength(string encoding)
    {
        byte[] data = Encode(VbsText, encoding);

        byte[] hash = CodeSignProvider.FromData(data, fileName: "file.vbs").ComputeHash(HashAlgorithmName.SHA256);

        Assert.Equal("A3768A3DEC4CEAAA2408337BCA77EC22E68A3C733EEA60B3243CE72319543406", Convert.ToHexString(hash));
    }

    [Theory]
    [InlineData("file.vbs", "'' SIG '' ", "ascii")]
    [InlineData("file.vbs", "'' SIG '' ", "utf16le-bom")]
    [InlineData("file.js", "// SIG // ", "utf8-bom")]
    [InlineData("file.js", "// SIG // ", "utf16be-bom")]
    public void SignsAndVerifies(string fileName, string prefix, string encoding)
    {
        byte[] input = Encode(fileName.EndsWith(".vbs", StringComparison.Ordinal) ? VbsText : "WScript.Echo('hi');\r\n", encoding);

        byte[] signed = CodeSign.SignData(input, new SignOptions { Certificate = _certificate }, fileName).ToArray();

        string text = Decode(signed, encoding);
        Assert.Contains($"\r\n{prefix}Begin signature block\r\n{prefix}MII", text, StringComparison.Ordinal);
        Assert.EndsWith($"{prefix}End signature block\r\n", text, StringComparison.Ordinal);
        Assert.True(Verify(signed, fileName).Success);

        signed[signed.AsSpan().IndexOf((byte)'h')] = (byte)'H';
        Assert.Equal(SignatureIntegrityStatus.Invalid, Verify(signed, fileName).IntegrityStatus);
    }

    // Windows writes 44 Base64 characters a line, and appends a last line of 4 characters to the line before it
    [Fact]
    public void WritesLinesAsWindowsDoes()
    {
        for (int length = 1; length <= 24; length++)
        {
            byte[] signed = CodeSign.SignData(Encoding.ASCII.GetBytes(VbsText), new SignOptions { Certificate = _certificate, Description = new string('d', length) }, "file.vbs").ToArray();
            string[] lines = Encoding.ASCII.GetString(signed).Split("\r\n").Where(x => x.StartsWith("'' SIG '' ", StringComparison.Ordinal) && !x.EndsWith("signature block", StringComparison.Ordinal)).Select(x => x[10..]).ToArray();

            Assert.All(lines[..^1], x => Assert.Equal(44, x.Length));
            Assert.InRange(lines[^1].Length, 5, 48);
            Assert.True(Verify(signed, "file.vbs").Success);
        }
    }

    [Fact]
    public void RefusesNonAsciiWithoutBom()
        => Assert.Throws<InvalidDataException>(() => CodeSign.SignData(Encoding.UTF8.GetBytes("' Grüße\r\n" + VbsText), new SignOptions { Certificate = _certificate }, "file.vbs"));

    [Fact]
    public void RefusesEmptyFile() => Assert.Throws<InvalidOperationException>(() => CodeSign.SignData([], new SignOptions { Certificate = _certificate }, "file.vbs"));

    private CodeSignVerificationResult Verify(byte[] data, string fileName) => CodeSignProvider.FromData(data, fileName: fileName).VerifySignature(new CodeSignVerificationOptions
    {
        TrustMode = X509ChainTrustMode.CustomRootTrust,
        CustomTrustRoots = [_certificate],
        RevocationMode = X509RevocationMode.NoCheck
    });

    private static Encoding GetEncoding(string encoding) => encoding switch
    {
        "ascii" => Encoding.ASCII,
        "utf8-bom" => Encoding.UTF8,
        "utf16le-bom" => Encoding.Unicode,
        "utf16be-bom" => Encoding.BigEndianUnicode,
        _ => throw new ArgumentOutOfRangeException(nameof(encoding))
    };

    private static byte[] Encode(string text, string encoding) => [.. GetEncoding(encoding).GetPreamble(), .. GetEncoding(encoding).GetBytes(text)];

    private static string Decode(byte[] data, string encoding) => GetEncoding(encoding).GetString(data.AsSpan(GetEncoding(encoding).GetPreamble().Length));

    private static X509Certificate2 CreateCertificate()
    {
        using RSA key = RSA.Create(2048);
        CertificateRequest request = new CertificateRequest("CN=Wsh", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid("1.3.6.1.5.5.7.3.3")], false));
        return request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(10));
    }
}
