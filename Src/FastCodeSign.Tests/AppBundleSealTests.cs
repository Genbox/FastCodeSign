using System.IO.Compression;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Genbox.FastCodeSign.BundleHandlers;
using Genbox.FastCodeSign.Handlers;
using Genbox.FastCodeSign.Internal.MachObject;
using Genbox.FastCodeSign.Models;
using Genbox.FastCodeSign.Tests.Code;
using static System.Buffers.Binary.BinaryPrimitives;

namespace Genbox.FastCodeSign.Tests;

public class AppBundleSealTests
{
    private static string CreateBundle()
    {
        string bundle = Path.Combine(Path.GetTempPath(), $"FastCodeSign-{Guid.NewGuid():N}.app");
        string contents = Path.Combine(bundle, "Contents");
        Directory.CreateDirectory(Path.Combine(contents, "MacOS"));
        Directory.CreateDirectory(Path.Combine(contents, "Resources"));
        File.Copy(Path.Combine(Constants.FilesDir, "Unsigned/MachO/macho_unsigned.dat"), Path.Combine(contents, "MacOS", "App"));
        File.WriteAllText(Path.Combine(contents, "Info.plist"), CreateInfoPlist("App", "com.fastcodesign.seal-test"));
        return bundle;
    }

    private static string CreateInfoPlist(string executable, string identifier) => $"""
                                                                                    <?xml version="1.0" encoding="UTF-8"?>
                                                                                    <!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
                                                                                    <plist version="1.0"><dict>
                                                                                    <key>CFBundleExecutable</key><string>{executable}</string>
                                                                                    <key>CFBundleIdentifier</key><string>{identifier}</string>
                                                                                    </dict></plist>
                                                                                    """;

    private static void SignBundle(string bundle)
    {
        using X509Certificate2 certificate = Constants.GetCert();
        CodeSignBundleProvider provider = CodeSignProvider.FromBundle(bundle);
        provider.WriteSignature(provider.CreateSignature(new SignOptions { Certificate = certificate }));
    }

    private static void SignBundle(string bundle, Dictionary<string, object> rules2, Dictionary<string, object> files2)
    {
        Dictionary<string, object> resourcesPropertyList = new Dictionary<string, object>(StringComparer.Ordinal)
        {
            { "files", new Dictionary<string, object>(StringComparer.Ordinal) },
            { "files2", files2 },
            { "rules", new Dictionary<string, object>(StringComparer.Ordinal) },
            { "rules2", rules2 }
        };

        using X509Certificate2 certificate = Constants.GetCert();
        CodeSignBundleProvider provider = CodeSignProvider.FromBundle(bundle);
        provider.WriteSignature(provider.CreateSignature(new SignOptions { Certificate = certificate }, new AppBundleOptions { ResourcesPropertyList = resourcesPropertyList }));
    }

    [Fact]
    public void AppleSignedFrameworkResourcesAreVerified()
    {
        string bundle = Path.Combine(Path.GetTempPath(), $"FastCodeSign-{Guid.NewGuid():N}.app");

        try
        {
            ZipFile.ExtractToDirectory(Path.Combine(Constants.FilesDir, "Signed/AppBundle/Discord.dat"), bundle);
            Assert.True(CodeSignProvider.FromBundle(bundle).HasValidSignature());

            File.WriteAllText(Path.Combine(bundle, "Contents", "Frameworks", "Mantle.framework", "Versions", "A", "Resources", "added.json"), "{}");

            Assert.False(CodeSignProvider.FromBundle(bundle).HasValidSignature());
        }
        finally
        {
            Directory.Delete(bundle, true);
        }
    }

    [Fact]
    public void AppleSignedFrameworkRootIsValidated()
    {
        string bundle = Path.Combine(Path.GetTempPath(), $"FastCodeSign-{Guid.NewGuid():N}.app");

        try
        {
            ZipFile.ExtractToDirectory(Path.Combine(Constants.FilesDir, "Signed/AppBundle/Discord.dat"), bundle);
            string framework = Path.Combine(bundle, "Contents", "Frameworks", "Mantle.framework");

            // The top-level entries of a framework are symlinks into Versions/Current and are not covered by its seal
            File.Copy(Path.Combine(bundle, "Contents", "MacOS", "Discord"), Path.Combine(framework, "Mantle"), true);
            Assert.False(CodeSignProvider.FromBundle(bundle).HasValidSignature());

            File.WriteAllText(Path.Combine(framework, "Mantle"), string.Empty);
            Assert.True(CodeSignProvider.FromBundle(bundle).HasValidSignature());

            File.WriteAllText(Path.Combine(framework, "evil.dylib"), "code");
            Assert.False(CodeSignProvider.FromBundle(bundle).HasValidSignature());

            File.Delete(Path.Combine(framework, "evil.dylib"));
            Directory.CreateDirectory(Path.Combine(framework, "extra"));
            Assert.False(CodeSignProvider.FromBundle(bundle).HasValidSignature());
        }
        finally
        {
            Directory.Delete(bundle, true);
        }
    }

    [Fact]
    public void AppleSignedOptionalResourceMayBeRemoved()
    {
        string bundle = Path.Combine(Path.GetTempPath(), $"FastCodeSign-{Guid.NewGuid():N}.app");

        try
        {
            ZipFile.ExtractToDirectory(Path.Combine(Constants.FilesDir, "Signed/AppBundle/Discord.dat"), bundle);
            string resources = Path.Combine(bundle, "Contents", "Frameworks", "Electron Framework.framework", "Versions", "A", "Resources");

            // Electron's CodeResources marks *.lproj files as optional, like codesign does by default
            Directory.Delete(Path.Combine(resources, "de.lproj"), true);
            Assert.True(CodeSignProvider.FromBundle(bundle).HasValidSignature());

            // An optional resource that is present must still match its seal
            File.AppendAllText(Path.Combine(resources, "fr.lproj", "locale.pak"), "x");
            Assert.False(CodeSignProvider.FromBundle(bundle).HasValidSignature());
        }
        finally
        {
            Directory.Delete(bundle, true);
        }
    }

    [Fact]
    public void FrameworkIsSealedAsNestedBundle()
    {
        string bundle = CreateBundle();

        try
        {
            string version = Path.Combine(bundle, "Contents", "Frameworks", "Foo.framework", "Versions", "A");
            Directory.CreateDirectory(Path.Combine(version, "Resources"));
            File.Copy(Path.Combine(Constants.FilesDir, "Unsigned/MachO/macho_unsigned.dat"), Path.Combine(version, "Foo"));
            File.WriteAllText(Path.Combine(version, "Resources", "Info.plist"), CreateInfoPlist("Foo", "com.fastcodesign.framework-test"));
            File.WriteAllText(Path.Combine(version, "Resources", "data.json"), "{}");

            // An empty file stands in for the Versions/Current symlink, like a framework extracted on Windows
            File.WriteAllText(Path.Combine(version, "..", "Current"), string.Empty);

            using X509Certificate2 certificate = Constants.GetCert();
            CodeSignBundleProvider provider = CodeSignProvider.FromBundle(bundle);
            string executable = Path.Combine(version, "Foo");
            byte[] original = File.ReadAllBytes(executable);
            BundleSignature signature = provider.CreateSignature(new SignOptions { Certificate = certificate });
            Assert.Equal(original, File.ReadAllBytes(executable));
            Assert.False(Directory.Exists(Path.Combine(version, "_CodeSignature")));

            provider.WriteSignature(signature);
            Assert.True(File.Exists(Path.Combine(version, "_CodeSignature", "CodeResources")));
            Assert.True(CodeSignProvider.FromBundle(bundle).HasValidSignature());

            File.WriteAllText(Path.Combine(version, "Resources", "data.json"), "[]");

            Assert.False(CodeSignProvider.FromBundle(bundle).HasValidSignature());
        }
        finally
        {
            Directory.Delete(bundle, true);
        }
    }

    [Fact]
    public void FrameworkWithUnsealedRootIsNotSigned()
    {
        string bundle = CreateBundle();

        try
        {
            string framework = Path.Combine(bundle, "Contents", "Frameworks", "Foo.framework");
            string version = Path.Combine(framework, "Versions", "A");
            Directory.CreateDirectory(Path.Combine(version, "Resources"));
            File.Copy(Path.Combine(Constants.FilesDir, "Unsigned/MachO/macho_unsigned.dat"), Path.Combine(version, "Foo"));
            File.WriteAllText(Path.Combine(version, "Resources", "Info.plist"), CreateInfoPlist("Foo", "com.fastcodesign.framework-test"));
            File.WriteAllText(Path.Combine(framework, "Versions", "Current"), string.Empty);
            File.WriteAllText(Path.Combine(framework, "data.json"), "{}");

            Assert.Throws<InvalidDataException>(() => SignBundle(bundle));
        }
        finally
        {
            Directory.Delete(bundle, true);
        }
    }

    /// <summary>Nested code that is not a bundle is identified by its file name, as codesign does it (DiskRep::canonicalIdentifier).</summary>
    [Theory]
    [InlineData("libextra.dylib", "libextra")]
    [InlineData("libx.1.2.dylib", "libx.1")]
    [InlineData("foo.bar.baz", "foo.bar")]
    [InlineData("foo-1.2", "foo-1")]
    [InlineData("libz.so.1", "libz.so.1")]
    [InlineData("Name.A", "Name")]
    [InlineData("helper", "helper")]
    public void NestedCodeIsIdentifiedLikeCodesign(string fileName, string identifier)
    {
        string bundle = CreateBundle();

        try
        {
            string frameworks = Path.Combine(bundle, "Contents", "Frameworks");
            Directory.CreateDirectory(frameworks);
            File.Copy(Path.Combine(Constants.FilesDir, "Unsigned/MachO/macho_unsigned.dat"), Path.Combine(frameworks, fileName));

            SignBundle(bundle);

            string seal = File.ReadAllText(Path.Combine(bundle, "Contents", "_CodeSignature", "CodeResources"));
            string quoted = identifier.All(char.IsAsciiLetterOrDigit) ? identifier : $"\"{identifier}\"";
            Assert.Contains($"<string>identifier {quoted} and ", seal.Replace("&quot;", "\"", StringComparison.Ordinal), StringComparison.Ordinal);
        }
        finally
        {
            Directory.Delete(bundle, true);
        }
    }

    [Fact]
    public void OptionalResourceIsSealedAsOptional()
    {
        string bundle = CreateBundle();

        try
        {
            string lproj = Path.Combine(bundle, "Contents", "Resources", "de.lproj");
            Directory.CreateDirectory(lproj);
            File.WriteAllText(Path.Combine(lproj, "Localizable.strings"), "\"a\" = \"b\";");

            SignBundle(bundle);

            Dictionary<string, object> codeResources = PListSerializer.Deserialize(File.ReadAllBytes(Path.Combine(bundle, "Contents", "_CodeSignature", "CodeResources")));
            Dictionary<string, object> entry = (Dictionary<string, object>)((Dictionary<string, object>)codeResources["files2"])["Resources/de.lproj/Localizable.strings"];
            Assert.True(entry["optional"] is true);

            Directory.Delete(lproj, true);
            Assert.True(CodeSignProvider.FromBundle(bundle).HasValidSignature());
        }
        finally
        {
            Directory.Delete(bundle, true);
        }
    }

    [Fact]
    public void PreparingReplacementLeavesSignedHelperUnchanged()
    {
        string bundle = CreateBundle();

        try
        {
            string helpers = Directory.CreateDirectory(Path.Combine(bundle, "Contents", "Helpers")).FullName;
            string helper = Path.Combine(helpers, "Helper");
            File.Copy(Path.Combine(Constants.FilesDir, "Unsigned/MachO/macho_unsigned.dat"), helper);
            using X509Certificate2 certificate = Constants.GetCert();
            CodeSign.SignFile(helper, certificate);
            byte[] original = File.ReadAllBytes(helper);
            CodeSignBundleProvider provider = CodeSignProvider.FromBundle(bundle);
            SignOptions options = new SignOptions { Certificate = certificate };
            AppBundleOptions invalid = new AppBundleOptions { InfoPropertyList = new Dictionary<string, object>(StringComparer.Ordinal) };
            Assert.Throws<InvalidOperationException>(() => provider.CreateSignature(options, invalid));
            Assert.Equal(original, File.ReadAllBytes(helper));

            BundleSignature signature = provider.CreateSignature(options);
            Assert.Equal(original, File.ReadAllBytes(helper));
            provider.WriteSignature(signature);
            Assert.True(provider.HasValidSignature());
        }
        finally
        {
            Directory.Delete(bundle, true);
        }
    }

    [Fact]
    public void ResourceRulesFollowAppleSemantics()
    {
        string bundle = CreateBundle();

        try
        {
            string resources = Path.Combine(bundle, "Contents", "Resources");
            string config = Path.Combine(resources, "config.json");
            string log = Path.Combine(resources, "debug", "log.txt");
            File.WriteAllText(config, "{}");
            Directory.CreateDirectory(Path.GetDirectoryName(log)!);
            File.WriteAllText(log, "log");

            // A false rule omits and has the default weight 1, so it beats the weight 0 include. Info.plist matches no rule, so it is not sealed.
            Dictionary<string, object> rules2 = new Dictionary<string, object>(StringComparer.Ordinal)
            {
                { "^Resources/", new Dictionary<string, object>(StringComparer.Ordinal) { { "weight", 0.0 } } },
                { "^Resources/debug/", false }
            };

            Dictionary<string, object> files2 = new Dictionary<string, object>(StringComparer.Ordinal)
            {
                { "Resources/config.json", new Dictionary<string, object>(StringComparer.Ordinal) { { "hash2", SHA256.HashData(File.ReadAllBytes(config)) } } }
            };

            Dictionary<string, object> resourcesPropertyList = new Dictionary<string, object>(StringComparer.Ordinal)
            {
                { "files", new Dictionary<string, object>(StringComparer.Ordinal) },
                { "files2", files2 },
                { "rules", new Dictionary<string, object>(StringComparer.Ordinal) },
                { "rules2", rules2 }
            };

            using (X509Certificate2 certificate = Constants.GetCert())
            {
                CodeSignBundleProvider provider = CodeSignProvider.FromBundle(bundle);
                provider.WriteSignature(provider.CreateSignature(new SignOptions { Certificate = certificate }, new AppBundleOptions { ResourcesPropertyList = resourcesPropertyList }));
            }

            Assert.True(CodeSignProvider.FromBundle(bundle).HasValidSignature());

            File.WriteAllText(log, "changed");
            Assert.True(CodeSignProvider.FromBundle(bundle).HasValidSignature());

            File.WriteAllText(config, "[]");
            Assert.False(CodeSignProvider.FromBundle(bundle).HasValidSignature());
        }
        finally
        {
            Directory.Delete(bundle, true);
        }
    }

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

    [Fact]
    public void SealedResourceOutsideTheRulesIsMissing()
    {
        string bundle = CreateBundle();

        try
        {
            string log = Path.Combine(bundle, "Contents", "Resources", "debug", "log.txt");
            Directory.CreateDirectory(Path.GetDirectoryName(log)!);
            File.WriteAllText(log, "log");

            Dictionary<string, object> rules2 = new Dictionary<string, object>(StringComparer.Ordinal)
            {
                { "^Resources/", true },
                { "^Resources/debug/", new Dictionary<string, object>(StringComparer.Ordinal) { { "omit", true }, { "weight", 10.0 } } }
            };

            // The scan omits the file, so its seal is left over. Like Apple's validator, that is a missing resource unless the seal is optional.
            Dictionary<string, object> seal = new Dictionary<string, object>(StringComparer.Ordinal) { { "hash2", SHA256.HashData(File.ReadAllBytes(log)) } };
            SignBundle(bundle, rules2, new Dictionary<string, object>(StringComparer.Ordinal) { { "Resources/debug/log.txt", seal } });
            Assert.False(CodeSignProvider.FromBundle(bundle).HasValidSignature());

            CodeSignProvider.FromBundle(bundle).RemoveSignature();
            seal.Add("optional", true);
            SignBundle(bundle, rules2, new Dictionary<string, object>(StringComparer.Ordinal) { { "Resources/debug/log.txt", seal } });
            Assert.True(CodeSignProvider.FromBundle(bundle).HasValidSignature());
        }
        finally
        {
            Directory.Delete(bundle, true);
        }
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task SignBundleWithOptionalTrailingSeparator(bool trailingSeparator)
    {
        string bundle = CreateBundle();

        try
        {
            using X509Certificate2 certificate = Constants.GetCert();
            string path = trailingSeparator ? bundle + Path.DirectorySeparatorChar : bundle;
            await CodeSign.SignBundleAsync(path, certificate, TestContext.Current.CancellationToken);
            Assert.True(CodeSignProvider.FromBundle(bundle).HasValidSignature());
        }
        finally
        {
            Directory.Delete(bundle, true);
        }
    }

    /// <summary>codesign without --deep seals signed nested code as it is: by its CDHash, and its designated requirement, which is its CDHash for ad hoc code.</summary>
    [Theory]
    [InlineData(true, "<string>cdhash H\"")]
    [InlineData(false, "<string>identifier \"com.fastcodesign.helper\" and ")]
    public void SignedNestedCodeIsKept(bool adHoc, string requirement)
    {
        string bundle = CreateBundle();

        try
        {
            using X509Certificate2 certificate = Constants.GetCert();
            string helper = Path.Combine(bundle, "Contents", "MacOS", "helper");
            File.Copy(Path.Combine(Constants.FilesDir, "Unsigned/MachO/macho_unsigned.dat"), helper);
            CodeSign.SignFile(helper, new SignOptions { Certificate = adHoc ? null : certificate }, new MachObjectFormatOptions { Identifier = "com.fastcodesign.helper" });
            byte[] signedHelper = File.ReadAllBytes(helper);

            CodeSignBundleProvider provider = CodeSignProvider.FromBundle(bundle);
            provider.WriteSignature(provider.CreateSignature(new SignOptions { Certificate = certificate }, new AppBundleOptions { SignNestedCode = false }));

            Assert.Equal(signedHelper, File.ReadAllBytes(helper));
            Assert.Contains(requirement, File.ReadAllText(Path.Combine(bundle, "Contents", "_CodeSignature", "CodeResources")).Replace("&quot;", "\"", StringComparison.Ordinal), StringComparison.Ordinal);
            Assert.True(CodeSignProvider.FromBundle(bundle).HasValidSignature());
        }
        finally
        {
            Directory.Delete(bundle, true);
        }
    }

    /// <summary>Like codesign (errSecCSUnsealedAppRoot), nothing but Contents, .DS_Store and Icon\r may be beside Contents, since no seal covers it.</summary>
    [Theory]
    [InlineData("extra.txt", false)]
    [InlineData(".hidden", false)]
    [InlineData("extra", true)]
    public void UnsealedAppRootIsRejected(string name, bool directory)
    {
        string bundle = CreateBundle();

        try
        {
            SignBundle(bundle);
            File.WriteAllText(Path.Combine(bundle, ".DS_Store"), "finder");

            // Windows does not allow a carriage return in a file name
            if (!OperatingSystem.IsWindows())
                File.WriteAllText(Path.Combine(bundle, "Icon\r"), string.Empty);

            Assert.True(CodeSignProvider.FromBundle(bundle).HasValidSignature());

            string path = Path.Combine(bundle, name);
            if (directory)
                Directory.CreateDirectory(path);
            else
                File.WriteAllText(path, "unsealed");

            Assert.False(CodeSignProvider.FromBundle(bundle).HasValidSignature());

            CodeSignProvider.FromBundle(bundle).RemoveSignature();
            Assert.Throws<InvalidDataException>(() => SignBundle(bundle));
        }
        finally
        {
            Directory.Delete(bundle, true);
        }
    }

    [Fact]
    public void UnsignedNestedCodeIsRefusedWhenNotSignedWithTheBundle()
    {
        string bundle = CreateBundle();

        try
        {
            File.Copy(Path.Combine(Constants.FilesDir, "Unsigned/MachO/macho_unsigned.dat"), Path.Combine(bundle, "Contents", "MacOS", "helper"));
            using X509Certificate2 certificate = Constants.GetCert();
            Assert.Throws<InvalidOperationException>(() => CodeSignProvider.FromBundle(bundle).CreateSignature(new SignOptions { Certificate = certificate }, new AppBundleOptions { SignNestedCode = false }));
        }
        finally
        {
            Directory.Delete(bundle, true);
        }
    }

    private static void WrapInFat(string path)
    {
        byte[] slice = File.ReadAllBytes(path);
        byte[] fat = new byte[16384 + slice.Length];
        WriteUInt32BigEndian(fat, 0xcafebabe);
        WriteUInt32BigEndian(fat.AsSpan(4), 1);
        WriteUInt32BigEndian(fat.AsSpan(8), 0x01000007); // x86_64
        WriteUInt32BigEndian(fat.AsSpan(12), 3);
        WriteUInt32BigEndian(fat.AsSpan(16), 16384);
        WriteUInt32BigEndian(fat.AsSpan(20), (uint)slice.Length);
        WriteUInt32BigEndian(fat.AsSpan(24), 14);
        slice.CopyTo(fat, 16384);
        File.WriteAllBytes(path, fat);
    }

    /// <summary>No slice's signature covers data after the last one, in the main executable or in nested code.</summary>
    [Theory]
    [InlineData("App")]
    [InlineData("helper")]
    public void DataAfterLastFatSliceIsInvalid(string name)
    {
        string bundle = CreateBundle();

        try
        {
            string directory = Path.Combine(bundle, "Contents", "MacOS");
            File.Copy(Path.Combine(directory, "App"), Path.Combine(directory, "helper"));
            WrapInFat(Path.Combine(directory, name));
            SignBundle(bundle);
            Assert.True(CodeSignProvider.FromBundle(bundle).HasValidSignature());

            File.AppendAllText(Path.Combine(directory, name), "extra");

            Assert.False(CodeSignProvider.FromBundle(bundle).HasValidSignature());
        }
        finally
        {
            Directory.Delete(bundle, true);
        }
    }

    [Theory]
    [InlineData("App")]
    [InlineData("helper")]
    public void CorruptedCmsIsInvalid(string name)
    {
        string bundle = CreateBundle();

        try
        {
            string directory = Path.Combine(bundle, "Contents", "MacOS");
            File.Copy(Path.Combine(directory, "App"), Path.Combine(directory, "helper"));
            SignBundle(bundle);

            string path = Path.Combine(directory, name);
            byte[] data = File.ReadAllBytes(path);
            int wrapper = data.AsSpan().LastIndexOf((ReadOnlySpan<byte>)[0xFA, 0xDE, 0x0B, 0x01]);
            data.AsSpan(wrapper + 8, 16).Fill(0xFF);
            File.WriteAllBytes(path, data);

            Assert.False(CodeSignProvider.FromBundle(bundle).HasValidSignature());
        }
        finally
        {
            Directory.Delete(bundle, true);
        }
    }

    [Fact]
    public void BundleInUseCanBeVerified()
    {
        string bundle = CreateBundle();

        try
        {
            SignBundle(bundle);
            using FileStream reader = new FileStream(Path.Combine(bundle, "Contents", "MacOS", "App"), FileMode.Open, FileAccess.Read, FileShare.Read);

            Assert.True(CodeSignProvider.FromBundle(bundle).HasValidSignature());
        }
        finally
        {
            Directory.Delete(bundle, true);
        }
    }

    [Fact]
    public void NonStringBundleIdentifierIsRejected()
    {
        string bundle = CreateBundle();

        try
        {
            string plist = Path.Combine(bundle, "Contents", "Info.plist");
            File.WriteAllText(plist, File.ReadAllText(plist).Replace("<string>com.fastcodesign.seal-test</string>", "<integer>1</integer>", StringComparison.Ordinal));

            Assert.Throws<InvalidDataException>(() => CodeSignProvider.FromBundle(bundle).HasValidSignature());
        }
        finally
        {
            Directory.Delete(bundle, true);
        }
    }
}