using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Xml.Linq;
using Genbox.FastCodeSign.BundleHandlers;
using Genbox.FastCodeSign.MachObjects;

namespace Genbox.FastCodeSign.Differential.Tests.Code.Mac;

/// <summary>
/// Builds application bundles with resources, symlinks, helper tools, frameworks, dylibs and plug-ins, signs copies with codesign --deep and with FastCodeSign,
/// and compares them: the same files, the same resource seals (_CodeSignature/CodeResources) and the same signatures on every Mach-O file, which
/// <see cref="MachComparer" /> compares as it does single files. Each side must also verify the other's bundle.
/// </summary>
[SupportedOSPlatform("macos")]
internal static class MacBundles
{
    private const string AppName = "App";
    private const string BundleId = "com.fastcodesign.bundle";
    private const KeyKind Key = KeyKind.Rsa2048;

    private static readonly Lazy<Dictionary<string, BundleCase>> All = new Lazy<Dictionary<string, BundleCase>>(() => Build().ToDictionary(x => x.Id, StringComparer.Ordinal));

    internal static IEnumerable<string> Ids => All.Value.Keys;
    internal static BundleCase Get(string id) => All.Value[id];

    internal static readonly BundleMutation[] Mutations =
    [
        new BundleMutation("resource byte changed", app => File.WriteAllText(Path.Combine(app, "Contents", "Resources", "a.txt"), "changed\n"), Expectation.BothReject),
        new BundleMutation("resource added", app => File.WriteAllText(Path.Combine(app, "Contents", "Resources", "added.txt"), "added\n"), Expectation.BothReject),
        new BundleMutation("resource removed", app => File.Delete(Path.Combine(app, "Contents", "Resources", "a.txt")), Expectation.BothReject),
        new BundleMutation("resource symlink retargeted", app =>
        {
            string link = Path.Combine(app, "Contents", "Resources", "link.txt");
            File.Delete(link);
            File.CreateSymbolicLink(link, "sub/b.bin");
        }, Expectation.BothReject),
        new BundleMutation("Info.plist changed", app => File.AppendAllText(Path.Combine(app, "Contents", "Info.plist"), "\n"), Expectation.BothReject),
        new BundleMutation("CodeResources byte changed", app => FlipLast(Path.Combine(app, "Contents", "_CodeSignature", "CodeResources")), Expectation.BothReject),
        new BundleMutation("framework binary byte flipped", app => FlipCode(Path.Combine(app, "Contents", "Frameworks", "Lib.framework", "Versions", "A", "Lib")), Expectation.BothReject),
        new BundleMutation("framework resource changed", app => File.AppendAllText(Path.Combine(app, "Contents", "Frameworks", "Lib.framework", "Versions", "A", "Resources", "Info.plist"), "\n"), Expectation.BothReject),
        new BundleMutation("file added to the framework root", app => File.WriteAllText(Path.Combine(app, "Contents", "Frameworks", "Lib.framework", "extra.txt"), "extra\n"), Expectation.Agree),
        new BundleMutation("helper tool byte flipped", app => FlipCode(Path.Combine(app, "Contents", "MacOS", "helper")), Expectation.BothReject),
        new BundleMutation("file added beside Contents", app => File.WriteAllText(Path.Combine(app, "extra.txt"), "extra\n"), Expectation.Agree, MacKnownDifference.UnsealedBundleRootAccepted)
    ];

    /// <summary>The bundle the tamper tests change: resources, a symlink, a helper tool and a framework.</summary>
    internal const string TamperCase = "app/everything";

    private static IEnumerable<BundleCase> Build()
    {
        yield return new BundleCase("app/minimal", app => App(app));
        yield return new BundleCase("app/resources", app =>
        {
            App(app);
            Resources(app);
        });
        yield return new BundleCase("app/helper-tool", app =>
        {
            App(app);
            WriteExecutable(Path.Combine(app, "Contents", "MacOS", "helper"), MachCases.Compile(MachCases.SmallSource, "exe", "arm64", "11.0"));
        });
        yield return new BundleCase("app/framework", app =>
        {
            App(app);
            Framework(app);
        });
        yield return new BundleCase("app/dylib", app =>
        {
            App(app);
            WriteExecutable(Path.Combine(app, "Contents", "Frameworks", "libextra.dylib"), MachCases.Compile(MachCases.SmallSource, "dylib", "arm64", "11.0"));
        });
        yield return new BundleCase("app/plugin", app =>
        {
            App(app);
            string plugin = Path.Combine(app, "Contents", "PlugIns", "Plug.bundle");
            WriteInfoPlist(Path.Combine(plugin, "Contents", "Info.plist"), "com.fastcodesign.plugin", "Plug", "BNDL");
            WriteExecutable(Path.Combine(plugin, "Contents", "MacOS", "Plug"), MachCases.Compile(MachCases.SmallSource, "bundle", "arm64", "11.0"));
        });
        yield return new BundleCase("app/fat", app => App(app, MachCases.Lipo(MachCases.Compile(MachCases.SmallSource, "exe", "x86_64", "11.0"), MachCases.Compile(MachCases.SmallSource, "exe", "arm64", "11.0"))));
        yield return new BundleCase("app/runtime-and-entitlements", app => App(app), true, ["com.apple.security.cs.allow-jit"]);
        yield return new BundleCase("app/framework-with-runtime", app =>
        {
            App(app);
            Framework(app);
        }, true);
        yield return new BundleCase(TamperCase, app =>
        {
            App(app);
            Resources(app);
            Framework(app);
            WriteExecutable(Path.Combine(app, "Contents", "MacOS", "helper"), MachCases.Compile(MachCases.SmallSource, "exe", "arm64", "11.0"));
        });
    }

    private static void App(string app, byte[]? executable = null)
    {
        WriteInfoPlist(Path.Combine(app, "Contents", "Info.plist"), BundleId, AppName, "APPL");
        WriteExecutable(Path.Combine(app, "Contents", "MacOS", AppName), executable ?? MachCases.Compile(MachCases.SmallSource, "exe", "arm64", "11.0"));
    }

    /// <summary>Resources in subfolders and a localization, names with a space and non-ASCII letters, and a symlink to another resource.</summary>
    private static void Resources(string app)
    {
        string resources = Path.Combine(app, "Contents", "Resources");
        Write(Path.Combine(resources, "a.txt"), "a\n"u8.ToArray());
        Write(Path.Combine(resources, "sub", "b.bin"), [0, 1, 2, 3, 255]);
        Write(Path.Combine(resources, "en.lproj", "Localizable.strings"), "\"key\" = \"value\";\n"u8.ToArray());
        Write(Path.Combine(resources, "with space.txt"), "space\n"u8.ToArray());
        Write(Path.Combine(resources, "æøå.txt"), "unicode\n"u8.ToArray());
        File.CreateSymbolicLink(Path.Combine(resources, "link.txt"), "a.txt");
    }

    /// <summary>A versioned framework: Versions/A holds the dylib and its resources, and the root holds only the symlinks to Versions/Current.</summary>
    private static void Framework(string app)
    {
        string framework = Path.Combine(app, "Contents", "Frameworks", "Lib.framework");
        string version = Path.Combine(framework, "Versions", "A");
        WriteExecutable(Path.Combine(version, "Lib"), MachCases.Compile(MachCases.SmallSource, "dylib", "arm64", "11.0"));
        WriteInfoPlist(Path.Combine(version, "Resources", "Info.plist"), "com.fastcodesign.lib", "Lib", "FMWK");
        File.CreateSymbolicLink(Path.Combine(framework, "Versions", "Current"), "A");
        File.CreateSymbolicLink(Path.Combine(framework, "Lib"), "Versions/Current/Lib");
        File.CreateSymbolicLink(Path.Combine(framework, "Resources"), "Versions/Current/Resources");
    }

    private static void WriteInfoPlist(string path, string identifier, string executable, string packageType)
        => Write(path, System.Text.Encoding.UTF8.GetBytes($"""
                                                           <?xml version="1.0" encoding="UTF-8"?>
                                                           <!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
                                                           <plist version="1.0">
                                                           <dict>
                                                           	<key>CFBundleExecutable</key>
                                                           	<string>{executable}</string>
                                                           	<key>CFBundleIdentifier</key>
                                                           	<string>{identifier}</string>
                                                           	<key>CFBundlePackageType</key>
                                                           	<string>{packageType}</string>
                                                           	<key>CFBundleVersion</key>
                                                           	<string>1.0</string>
                                                           </dict>
                                                           </plist>

                                                           """));

    private static void WriteExecutable(string path, byte[] data)
    {
        Write(path, data);
        File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute | UnixFileMode.GroupRead | UnixFileMode.GroupExecute | UnixFileMode.OtherRead | UnixFileMode.OtherExecute);
    }

    private static void Write(string path, byte[] data)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        File.WriteAllBytes(path, data);
    }

    /// <summary>Flips a byte in the padding after the load commands, inside the first page that the CodeDirectory hashes.</summary>
    private static void FlipCode(string path)
    {
        byte[] data = File.ReadAllBytes(path);
        data[0x1000] ^= 0x01;
        File.WriteAllBytes(path, data);
    }

    private static void FlipLast(string path)
    {
        byte[] data = File.ReadAllBytes(path);
        data[^1] ^= 0x01;
        File.WriteAllBytes(path, data);
    }

    /// <summary>Builds the bundle in a new folder of the workspace and returns the folder and the bundle's path.</summary>
    internal static (string Root, string App) BuildNew(BundleCase tc)
    {
        string root = Path.GetDirectoryName(Workspace.NewFile(""))!;
        string app = Path.Combine(root, "source", AppName + ".app");
        tc.Build(app);

        // The linker ad hoc signs arm64 output, and FastCodeSign refuses a bundle that is already signed
        foreach (string file in Directory.EnumerateFiles(app, "*", SearchOption.AllDirectories))
        {
            if (new FileInfo(file).LinkTarget == null && IsMachO(File.ReadAllBytes(file)))
                MacTools.RunChecked(MacTools.Codesign, "--remove-signature", file);
        }

        return (root, app);
    }

    /// <summary>Copies a bundle with its symlinks and file modes.</summary>
    internal static string Copy(string app, string destinationFolder)
    {
        Directory.CreateDirectory(destinationFolder);
        MacTools.RunChecked("/bin/cp", "-Rp", app, destinationFolder);
        return Path.Combine(destinationFolder, Path.GetFileName(app));
    }

    internal static void SignWithCodesign(string app, BundleCase tc)
    {
        List<string> args = ["--sign", MacKeychain.GetIdentity(Key), "--keychain", MacKeychain.KeychainPath, "--timestamp=none", "--force", "--deep", "--digest-algorithm=sha256"];

        if (tc.Runtime)
            args.Add("--options=runtime");

        if (tc.Entitlements != null)
        {
            string entitlements = Path.Combine(Path.GetDirectoryName(Path.GetDirectoryName(app))!, "entitlements.plist");
            File.WriteAllText(entitlements, MacSigners.EntitlementsPlist(tc.Entitlements));
            args.AddRange(["--entitlements", entitlements]);
        }

        args.Add(app);
        MacTools.RunChecked(MacTools.Codesign, [.. args]);
    }

    internal static void SignWithFastCodeSign(string app, BundleCase tc)
    {
        Entitlements? entitlements = null;
        if (tc.Entitlements != null)
        {
            entitlements = new Entitlements();
            foreach (Entitlement entitlement in tc.Entitlements)
                entitlements.Add(entitlement.Key, entitlement.Value);
        }

        CodeSign.SignBundle(app, new SignOptions { Certificate = SigningKeys.Get(Key), HashAlgorithm = HashAlgorithmName.SHA256 }, new AppBundleOptions
        {
            SigningFlags = tc.Runtime ? MachObjectSigningFlags.HardenedRuntime : MachObjectSigningFlags.None,
            Entitlements = entitlements
        });
    }

    /// <summary>codesign --verify --deep --strict, which also checks the designated requirement of the bundle and of its nested code.</summary>
    internal static bool CodesignAccepts(string app, out string output)
    {
        (int exitCode, output) = MacTools.Run(MacTools.Codesign, "--verify", "--deep", "--strict", "-vvvv", app);
        output = output.Replace(Path.GetDirectoryName(app)!, "", StringComparison.Ordinal);
        return exitCode == 0;
    }

    internal static bool FastCodeSignAccepts(string app, out string detail)
    {
        try
        {
            bool valid = CodeSignProvider.FromBundle(app).HasValidSignature();
            detail = valid ? "valid" : "invalid";
            return valid;
        }
        catch (Exception ex) when (ex is InvalidDataException or CryptographicException or ArgumentException or NotSupportedException or InvalidOperationException or IOException or UnauthorizedAccessException)
        {
            detail = $"threw {ex.GetType().Name}: {ex.Message}";
            return false;
        }
    }

    /// <summary>Signs the case with both signers and returns the known differences. Fails the test on any other difference.</summary>
    internal static MacKnownDifference Run(BundleCase tc)
    {
        (string root, string source) = BuildNew(tc);
        string codesign = Copy(source, Path.Combine(root, "codesign"));
        string ours = Copy(source, Path.Combine(root, "fastcodesign"));

        List<string> failures = [];
        MacKnownDifference observed = MacKnownDifference.None;

        try
        {
            SignWithCodesign(codesign, tc);
        }
        catch (InvalidOperationException ex)
        {
            failures.Add($"codesign refused the bundle: {ex.Message}");
        }

        try
        {
            SignWithFastCodeSign(ours, tc);
        }
        catch (Exception ex) when (ex is InvalidDataException or CryptographicException or ArgumentException or NotSupportedException or InvalidOperationException or IOException)
        {
            failures.Add($"FastCodeSign refused the bundle: {ex.GetType().Name}: {ex.Message}");
        }

        if (failures.Count == 0)
        {
            Compare(failures, tc, codesign, ours, ref observed);

            if (!CodesignAccepts(ours, out string oursResult))
                failures.Add($"codesign --verify --deep --strict rejects the FastCodeSign bundle: {oursResult}");

            if (!CodesignAccepts(codesign, out string codesignResult))
                failures.Add($"codesign --verify --deep --strict rejects its own bundle ({codesignResult}); the harness or the input is broken.");

            if (!FastCodeSignAccepts(codesign, out string detail))
                failures.Add($"FastCodeSign does not accept the codesign bundle: {detail}");

            if (!FastCodeSignAccepts(ours, out detail))
                failures.Add($"FastCodeSign does not accept its own bundle: {detail}");
        }

        if (failures.Count > 0)
        {
            string artifacts = Path.Combine(Workspace.ArtifactsDir, "mac-bundle", tc.Id.Replace('/', '_'));
            if (Directory.Exists(artifacts))
                Directory.Delete(artifacts, true);

            Directory.CreateDirectory(artifacts);
            Copy(codesign, Path.Combine(artifacts, "codesign"));
            Copy(ours, Path.Combine(artifacts, "fastcodesign"));
            Workspace.Delete(Path.Combine(root, "x"));
            Assert.Fail($"{tc.Id}:\n  - {string.Join("\n  - ", failures)}\nFiles: {artifacts}");
        }

        Workspace.Delete(Path.Combine(root, "x"));
        return observed;
    }

    private static void Compare(List<string> failures, BundleCase tc, string codesign, string ours, ref MacKnownDifference observed)
    {
        Dictionary<string, FileSystemInfo> c = Entries(codesign);
        Dictionary<string, FileSystemInfo> o = Entries(ours);

        foreach (string path in c.Keys.Except(o.Keys, StringComparer.Ordinal).Order(StringComparer.Ordinal))
            failures.Add($"{path}: only codesign's bundle has it");

        foreach (string path in o.Keys.Except(c.Keys, StringComparer.Ordinal).Order(StringComparer.Ordinal))
            failures.Add($"{path}: only FastCodeSign's bundle has it");

        foreach (string path in c.Keys.Intersect(o.Keys, StringComparer.Ordinal).Order(StringComparer.Ordinal))
        {
            FileSystemInfo ce = c[path];
            FileSystemInfo oe = o[path];

            if (ce.LinkTarget != null || oe.LinkTarget != null)
            {
                if (ce.LinkTarget != oe.LinkTarget)
                    failures.Add($"{path}: symlink to {ce.LinkTarget ?? "(not a symlink)"} in codesign's bundle, {oe.LinkTarget ?? "(not a symlink)"} in FastCodeSign's");

                continue;
            }

            if (ce is DirectoryInfo || oe is DirectoryInfo)
                continue;

            byte[] cData = File.ReadAllBytes(ce.FullName);
            byte[] oData = File.ReadAllBytes(oe.FullName);

            if (IsMachO(cData))
            {
                // Mach-O files compare as single files do; codesign --deep gives nested code the same options as the main executable
                MachCase fileCase = new MachCase(path, null!, Key, HashAlgorithmName.SHA256, Runtime: tc.Runtime, Entitlements: tc.Entitlements);
                List<string> diffs = MachComparer.Compare(cData, oData, fileCase, ref observed);
                bool identifier = diffs.Exists(x => IsFileNameIdentifier(x, path));
                if (identifier)
                    Tolerate(MacKnownDifference.NestedCodeIdentifierExtension, ref observed);

                failures.AddRange(diffs.Select(x => Explain(x, identifier)).OfType<string>().Select(x => $"{path}: {x}"));
            }
            else if (Path.GetFileName(path) == "CodeResources")
                ComparePlist(failures, path, cData, oData, ref observed);
            else if (!cData.AsSpan().SequenceEqual(oData))
                failures.Add($"{path}: the file differs, although neither signer should change it");
        }
    }

    private static void Tolerate(MacKnownDifference difference, ref MacKnownDifference observed)
    {
        Assert.True(MacKnownDifferences.IsTolerated(difference), $"{difference} is not tolerated");
        observed |= difference;
    }

    /// <summary>
    /// Whether a difference says that FastCodeSign named nested code by its file name and codesign by the file name without its extension (Apple's
    /// DiskRep::canonicalIdentifier), as in "identifier codesign "libextra", FastCodeSign "libextra.dylib"".
    /// </summary>
    private static bool IsFileNameIdentifier(string diff, string path)
    {
        string name = Path.GetFileName(path);
        string stem = Path.GetFileNameWithoutExtension(path);
        return stem != name && diff.Contains($"identifier codesign \"{stem}\", FastCodeSign \"{name}\"", StringComparison.Ordinal);
    }

    /// <summary>
    /// Removes what a bundle explains from a Mach-O difference, or returns null when nothing is left. The hash of CodeResources (special slot 3) differs whenever
    /// the seals are formatted differently; the seals themselves are compared on their own. A different identifier changes the CodeDirectory's identifier,
    /// length and hash offset, and the requirements that name it.
    /// </summary>
    private static string? Explain(string diff, bool identifier)
    {
        const string marker = " CodeDirectory: ";
        int at = diff.IndexOf(marker, StringComparison.Ordinal);

        if (at < 0)
            return identifier && diff.Contains(" Requirements: codesign ", StringComparison.Ordinal) ? null : diff;

        string[] explained = identifier ? ["special slot 3 (CodeResources) ", "identifier ", "length ", "hashOffset ", "special slot 2 (Requirements) "] : ["special slot 3 (CodeResources) "];
        string[] left = [.. diff[(at + marker.Length)..].Split("; ").Where(x => !explained.Any(e => x.StartsWith(e, StringComparison.Ordinal)))];
        return left.Length == 0 ? null : diff[..(at + marker.Length)] + string.Join("; ", left);
    }

    /// <summary>
    /// The resource seals must say the same. Their formatting differs (<see cref="MacKnownDifference.SealFormatting" />), so they are compared as plists.
    /// A nested code's cdhash is not compared, since the nested code is compared itself, and each verifier checks that its own seal names it.
    /// </summary>
    private static void ComparePlist(List<string> failures, string path, byte[] c, byte[] o, ref MacKnownDifference observed)
    {
        if (c.AsSpan().SequenceEqual(o))
            return;

        try
        {
            XElement cRoot = Normalize(XDocument.Parse(System.Text.Encoding.UTF8.GetString(c)).Root!);
            XElement oRoot = Normalize(XDocument.Parse(System.Text.Encoding.UTF8.GetString(o)).Root!);

            bool identifier = false;
            string difference = FirstDifference(cRoot, oRoot, ref identifier);

            if (difference.Length > 0)
                failures.Add($"{path}: the seals differ: {difference}");
            else
                Tolerate(MacKnownDifference.SealFormatting, ref observed);

            if (identifier)
                Tolerate(MacKnownDifference.NestedCodeIdentifierExtension, ref observed);
        }
        catch (System.Xml.XmlException ex)
        {
            failures.Add($"{path}: the seals differ, and one does not parse: {ex.Message}");
        }

        // <data> holds base64, which codesign wraps over lines
        static XElement Normalize(XElement e)
        {
            if (e.HasElements)
                return new XElement(e.Name, e.Elements().Select(Normalize));

            return new XElement(e.Name, e.Name == "data" ? string.Concat(e.Value.Where(x => !char.IsWhiteSpace(x))) : e.Value);
        }
    }

    /// <summary>Walks two plists in step and describes the first place they differ, by its key path. Dictionaries compare without regard to key order.</summary>
    private static string FirstDifference(XElement c, XElement o, ref bool identifier, string at = "")
    {
        if (c.Name != o.Name)
            return $"{at}: <{c.Name}> in codesign's, <{o.Name}> in FastCodeSign's";

        if (!c.HasElements && !o.HasElements)
        {
            if (c.Value == o.Value)
                return "";

            if (at.EndsWith("/requirement", StringComparison.Ordinal) && IsFileNameRequirement(c.Value, o.Value))
            {
                identifier = true;
                return "";
            }

            return $"{at}: \"{c.Value}\" in codesign's, \"{o.Value}\" in FastCodeSign's";
        }

        if (c.Name == "dict")
        {
            Dictionary<string, XElement> cd = Pairs(c);
            Dictionary<string, XElement> od = Pairs(o);

            foreach (string key in cd.Keys.Union(od.Keys, StringComparer.Ordinal).Order(StringComparer.Ordinal))
            {
                if (!cd.TryGetValue(key, out XElement? cv))
                    return $"{at}/{key}: only in FastCodeSign's";

                if (!od.TryGetValue(key, out XElement? ov))
                    return $"{at}/{key}: only in codesign's";

                if (key == "cdhash")
                    continue;

                string difference = FirstDifference(cv, ov, ref identifier, $"{at}/{key}");
                if (difference.Length > 0)
                    return difference;
            }

            return "";
        }

        XElement[] ce = [.. c.Elements()];
        XElement[] oe = [.. o.Elements()];
        for (int i = 0; i < Math.Min(ce.Length, oe.Length); i++)
        {
            string difference = FirstDifference(ce[i], oe[i], ref identifier, $"{at}[{i}]");
            if (difference.Length > 0)
                return difference;
        }

        return ce.Length == oe.Length ? "" : $"{at}: {ce.Length} items in codesign's, {oe.Length} in FastCodeSign's";

        static Dictionary<string, XElement> Pairs(XElement dict)
        {
            XElement[] items = [.. dict.Elements()];
            return Enumerable.Range(0, items.Length / 2).ToDictionary(i => items[2 * i].Value, i => items[(2 * i) + 1], StringComparer.Ordinal);
        }
    }

    /// <summary>Whether two designated requirements differ only in that codesign names the code "stem" and FastCodeSign "stem.extension".</summary>
    private static bool IsFileNameRequirement(string codesign, string ours)
    {
        const string prefix = "identifier ";
        int cEnd = codesign.IndexOf(" and ", StringComparison.Ordinal);
        int oEnd = ours.IndexOf(" and ", StringComparison.Ordinal);

        if (!codesign.StartsWith(prefix, StringComparison.Ordinal) || !ours.StartsWith(prefix, StringComparison.Ordinal) || cEnd < 0 || oEnd < 0 || codesign[cEnd..] != ours[oEnd..])
            return false;

        string stem = codesign[prefix.Length..cEnd].Trim('"');
        string name = ours[prefix.Length..oEnd].Trim('"');
        return name.StartsWith(stem + ".", StringComparison.Ordinal) && Path.GetFileNameWithoutExtension(name) == stem;
    }

    private static Dictionary<string, FileSystemInfo> Entries(string app)
        => new DirectoryInfo(app).EnumerateFileSystemInfos("*", new EnumerationOptions { RecurseSubdirectories = true, AttributesToSkip = FileAttributes.None })
                                 .ToDictionary(x => Path.GetRelativePath(app, x.FullName), StringComparer.Ordinal);

    private static bool IsMachO(byte[] data) => data is [0xCF, 0xFA, 0xED, 0xFE, ..] or [0xCE, 0xFA, 0xED, 0xFE, ..] || MachLayout.IsFat(data);
}
