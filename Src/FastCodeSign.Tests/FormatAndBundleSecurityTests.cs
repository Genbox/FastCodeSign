using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Genbox.FastCodeSign.Allocations;
using Genbox.FastCodeSign.BundleHandlers;
using Genbox.FastCodeSign.Handlers;
using Genbox.FastCodeSign.Models;
using Genbox.FastCodeSign.Tests.Code;

namespace Genbox.FastCodeSign.Tests;

public class FormatAndBundleSecurityTests
{
    [Fact]
    public void PowerShellModuleWithoutFunctionIsDetected()
    {
        byte[] data = Encoding.UTF8.GetBytes(new string('#', 9000) + "\r\n$Value = 42\r\n");

        CodeSignProvider provider = CodeSignProvider.FromData(data, fileName: "module.psm1");

        Assert.NotEmpty(provider.ComputeHash());
    }

    [Fact]
    public void EmptyPowerShellModuleIsDetected()
    {
        CodeSignProvider provider = CodeSignProvider.FromData([], fileName: "module.psm1");

        Assert.NotEmpty(provider.ComputeHash());
    }

    [Fact]
    public void BomlessUtf16PowerShellIsDetected()
    {
        byte[] data = Encoding.Unicode.GetBytes("Write-Output 'UTF-16'\r\n");

        CodeSignProvider provider = CodeSignProvider.FromData(data, fileName: "script.ps1");

        Assert.NotEmpty(provider.ComputeHash());
    }

    [Fact]
    public void PowerShellSignatureBlockRejectsExtraLinesInsideBase64()
    {
        const string begin = "\r\n# SIG # Begin signature block\r\n";
        const string end = "\r\n# SIG # End signature block\r\n";

        string script = File.ReadAllText(Path.Combine(Constants.FilesDir, "TestVectors/PowerShell/normal_utf8_crlf_RSA_SHA256.dat"));
        int beginIdx = script.IndexOf(begin, StringComparison.Ordinal);
        int endIdx = script.IndexOf(end, StringComparison.Ordinal);
        string base64 = script[(beginIdx + begin.Length)..endIdx].Replace("# ", "", StringComparison.Ordinal).Replace("\r\n", "", StringComparison.Ordinal);

        //Each 64 byte window holds 60 Base64 chars followed by a CRLF and a line that is not part of the signature
        StringBuilder sb = new StringBuilder(script[..beginIdx]).Append(begin);

        for (int i = 0; i < base64.Length; i += 60)
        {
            if (i > 0)
                sb.Append("\r\n");

            sb.Append("# ").Append(base64.AsSpan(i, Math.Min(60, base64.Length - i)));

            if (i + 60 < base64.Length)
                sb.Append("\r\n  ");
        }

        sb.Append(end);

        CodeSignProvider provider = CodeSignProvider.FromData(Encoding.UTF8.GetBytes(sb.ToString()), fileName: "script.ps1");

        Assert.Throws<InvalidDataException>(() => provider.GetSignature());
    }

    [Theory]
    [InlineData(new byte[] { 0x23, 0x20, 0xE9, 0x0D, 0x0A })] //Windows-1252 'é' in the first 32 bytes
    [InlineData(new byte[] { 0x23, 0x20, 0xC3, 0xA9, 0x20, 0xE9, 0x0D, 0x0A })] //Invalid UTF-8 in the first 32 bytes
    [InlineData(new byte[] { 0x23, 0x23, 0x23, 0x23, 0x23, 0x23, 0x23, 0x23, 0x23, 0x23, 0x23, 0x23, 0x23, 0x23, 0x23, 0x23, 0x23, 0x23, 0x23, 0x23, 0x23, 0x23, 0x23, 0x23, 0x23, 0x23, 0x23, 0x23, 0x23, 0x23, 0x23, 0x23, 0x0D, 0x0A, 0xC3, 0xA9 })] //UTF-8 after the first 32 bytes
    public void BomlessPowerShellDecodedWithAnsiCodePageIsRejected(byte[] data)
    {
        //Without a BOM, Windows only uses UTF-8 when the first 32 bytes are valid UTF-8 with non-ASCII characters. Otherwise, it uses the system ANSI code page.
        CodeSignProvider provider = CodeSignProvider.FromData(data, fileName: "script.ps1");

        Assert.Throws<InvalidDataException>(() => provider.ComputeHash());
    }

    [Fact]
    public void BomlessUtf8PowerShellWithInvalidDataIsRejected()
    {
        byte[] data = [0x23, 0x20, 0xC3, 0xA9, 0x0D, 0x0A, .. Encoding.ASCII.GetBytes(new string('#', 32)), 0xE9, 0x0D, 0x0A];
        CodeSignProvider provider = CodeSignProvider.FromData(data, fileName: "script.ps1");

        Assert.Throws<InvalidDataException>(() => provider.ComputeHash());
    }

    [Fact]
    public void BomlessUtf8PowerShellIsHashedAsUtf16()
    {
        const string script = "Write-Host 'héllo'\r\n";
        CodeSignProvider provider = CodeSignProvider.FromData(Encoding.UTF8.GetBytes(script), fileName: "script.ps1");

        Assert.Equal(SHA256.HashData(Encoding.Unicode.GetBytes(script)), provider.ComputeHash());
    }

    [Fact]
    public void AnsiPowerShellWithExplicitEncodingCanBeSigned()
    {
        const string script = "Write-Host 'héllo'\r\n";
        Encoding encoding = Encoding.Latin1;
        byte[] data = encoding.GetBytes(script);
        CodeSignProvider provider = CodeSignProvider.FromData(data, new PowerShellScriptFormatHandler(encoding));

        //Windows hashes the UTF-16 text decoded with the code page
        Assert.Equal(SHA256.HashData(Encoding.Unicode.GetBytes(script)), provider.ComputeHash());

        using X509Certificate2 certificate = Constants.GetCert();
        provider.WriteSignature(provider.CreateSignature(new SignOptions { Certificate = certificate }));

        SignedCms? signedCms = provider.GetSignature();
        Assert.NotNull(signedCms);
        Assert.True(provider.HasValidSignature(signedCms));
    }

    [Fact]
    public void EmptyFileAllocationCanBeResized()
    {
        string path = Path.GetTempFileName();

        try
        {
            using FileAllocation allocation = new FileAllocation(path);
            Assert.True(allocation.GetSpan().IsEmpty);

            allocation.SetLength(4);

            Assert.Equal(4, allocation.GetSpan().Length);
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Fact]
    public void AppBundleRejectsExecutablePathTraversal()
    {
        string bundle = CreateBundle("../Outside");

        try
        {
            AppBundleHandler handler = new AppBundleHandler();
            Assert.Throws<InvalidDataException>(() => handler.GetContext(bundle));
        }
        finally
        {
            Directory.Delete(bundle, true);
        }
    }

    [Fact]
    public void AppBundleRejectsExternalExecutableSymlink()
    {
        string bundle = CreateBundle("App");
        string external = Path.GetTempFileName();

        try
        {
            string executable = Path.Combine(bundle, "Contents", "MacOS", "App");

            try
            {
                File.CreateSymbolicLink(executable, external);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or PlatformNotSupportedException)
            {
                Assert.Skip("Symbolic links are not available in this environment.");
            }

            AppBundleHandler handler = new AppBundleHandler();
            Assert.Throws<InvalidDataException>(() => handler.GetContext(bundle));
        }
        finally
        {
            Directory.Delete(bundle, true);
            File.Delete(external);
        }
    }

    private static string CreateBundle(string executable)
    {
        string bundle = Path.Combine(Path.GetTempPath(), $"FastCodeSign-{Guid.NewGuid():N}.app");
        string contents = Path.Combine(bundle, "Contents");
        Directory.CreateDirectory(Path.Combine(contents, "MacOS"));
        File.WriteAllText(Path.Combine(contents, "Info.plist"), $"""
                                                                 <?xml version="1.0" encoding="UTF-8"?>
                                                                 <!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
                                                                 <plist version="1.0"><dict>
                                                                 <key>CFBundleExecutable</key><string>{executable}</string>
                                                                 <key>CFBundleIdentifier</key><string>com.fastcodesign.security-test</string>
                                                                 </dict></plist>
                                                                 """);
        return bundle;
    }
}