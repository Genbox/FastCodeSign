using System.Text;
using Genbox.FastCodeSign.Allocations;
using Genbox.FastCodeSign.BundleHandlers;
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