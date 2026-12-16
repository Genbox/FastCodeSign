using System.Security.Cryptography.X509Certificates;
using Genbox.FastCodeSign.Models;
using Genbox.FastCodeSign.Tests.Code;

namespace Genbox.FastCodeSign.Tests;

public class AppBundleSealTests
{
    [Fact]
    public void SealedFileReplacedBySymlinkIsRejected()
    {
        string bundle = CreateBundle();
        string external = Path.GetTempFileName();

        try
        {
            string resource = Path.Combine(bundle, "Contents", "Resources", "config.json");
            File.WriteAllText(resource, "{}");
            File.WriteAllText(external, "{}");

            SignBundle(bundle);
            Assert.True(CodeSignProvider.FromBundle(bundle).HasValidSignature());

            File.Delete(resource);

            try
            {
                File.CreateSymbolicLink(resource, external);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or PlatformNotSupportedException)
            {
                Assert.Skip("Symbolic links are not available in this environment.");
            }

            Assert.False(CodeSignProvider.FromBundle(bundle).HasValidSignature());
        }
        finally
        {
            Directory.Delete(bundle, true);
            File.Delete(external);
        }
    }

    private static string CreateBundle()
    {
        string bundle = Path.Combine(Path.GetTempPath(), $"FastCodeSign-{Guid.NewGuid():N}.app");
        string contents = Path.Combine(bundle, "Contents");
        Directory.CreateDirectory(Path.Combine(contents, "MacOS"));
        Directory.CreateDirectory(Path.Combine(contents, "Resources"));
        File.Copy(Path.Combine(Constants.FilesDir, "Unsigned/MachO/macho_unsigned.dat"), Path.Combine(contents, "MacOS", "App"));
        File.WriteAllText(Path.Combine(contents, "Info.plist"), """
                                                                <?xml version="1.0" encoding="UTF-8"?>
                                                                <!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
                                                                <plist version="1.0"><dict>
                                                                <key>CFBundleExecutable</key><string>App</string>
                                                                <key>CFBundleIdentifier</key><string>com.fastcodesign.seal-test</string>
                                                                </dict></plist>
                                                                """);
        return bundle;
    }

    private static void SignBundle(string bundle)
    {
        using X509Certificate2 certificate = Constants.GetCert();
        CodeSignBundleProvider provider = CodeSignProvider.FromBundle(bundle);
        provider.WriteSignature(provider.CreateSignature(new SignOptions { Certificate = certificate }));
    }
}