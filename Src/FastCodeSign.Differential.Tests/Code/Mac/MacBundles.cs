using System.Globalization;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Text;
using System.Xml;
using System.Xml.Linq;
using Genbox.FastCodeSign.BundleHandlers;
using Genbox.FastCodeSign.Enums;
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

    /// <summary>The bundle the tamper tests change: resources, a symlink, a helper tool and a framework.</summary>
    internal const string TamperCase = "app/everything";

    private static readonly Lazy<Dictionary<string, BundleCase>> All = new Lazy<Dictionary<string, BundleCase>>(() => Build().ToDictionary(x => x.Id, StringComparer.Ordinal));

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
        new BundleMutation("file added beside Contents", app => File.WriteAllText(Path.Combine(app, "extra.txt"), "extra\n"), Expectation.BothReject)
    ];

    internal static IEnumerable<string> Ids => All.Value.Keys;
    internal static BundleCase Get(string id) => All.Value[id];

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

        // For macOS 10.9, codesign signs each Mach-O file with a SHA-1 and a SHA-256 CodeDirectory, and seals each file with both hashes
        yield return new BundleCase("app/macos10.9-default-digest", app =>
        {
            static byte[] old(string type) => MachCases.Compile(MachCases.SmallSource, type, "x86_64", "10.9");
            App(app, old("exe"));
            Resources(app);
            WriteExecutable(Path.Combine(app, "Contents", "MacOS", "helper"), old("exe"));
            WriteExecutable(Path.Combine(app, "Contents", "Frameworks", "libold.dylib"), old("dylib"));
        }, DefaultDigest: true);

        // Ad hoc, as codesign -s - --deep signs it: the seal names nested code by its CDHash, which is also its requirement
        yield return new BundleCase("adhoc/everything", app =>
        {
            App(app);
            Resources(app);
            Framework(app);
            WriteExecutable(Path.Combine(app, "Contents", "MacOS", "helper"), MachCases.Compile(MachCases.SmallSource, "exe", "arm64", "11.0"));
        }, AdHoc: true);

        // codesign --deep -i gives every piece of code the identifier; --prefix goes before the implicit identifiers without a dot (the helper tool's)
        yield return new BundleCase("identifier/explicit", app =>
        {
            App(app);
            Framework(app);
            WriteExecutable(Path.Combine(app, "Contents", "MacOS", "helper"), MachCases.Compile(MachCases.SmallSource, "exe", "arm64", "11.0"));
        }, Identifier: "com.fastcodesign.explicit");

        yield return new BundleCase("identifier/prefix", app =>
        {
            App(app);
            Framework(app);
            WriteExecutable(Path.Combine(app, "Contents", "MacOS", "helper"), MachCases.Compile(MachCases.SmallSource, "exe", "arm64", "11.0"));
            WriteExecutable(Path.Combine(app, "Contents", "Frameworks", "libextra.1.dylib"), MachCases.Compile(MachCases.SmallSource, "dylib", "arm64", "11.0"));
        }, Prefix: "com.fastcodesign.");

        yield return new BundleCase("identifier/adhoc-prefix", app =>
        {
            App(app);
            WriteExecutable(Path.Combine(app, "Contents", "MacOS", "helper"), MachCases.Compile(MachCases.SmallSource, "exe", "arm64", "11.0"));
        }, AdHoc: true, Prefix: "com.fastcodesign.");

        // Without --deep, codesign seals nested code that is signed already as it is: by its cdhash and its own designated requirement, which for ad hoc code is any
        // of the CDHashes of all its slices, the host's first. arm64e sorts before arm64, as its subtype has the high bit set
        Action<string> universal = app =>
        {
            App(app);
            Framework(app);
            WriteExecutable(Helper(app), MachCases.Lipo(MachCases.Compile(MachCases.SmallSource, "exe", "arm64", "11.0"), MachCases.Compile(MachCases.SmallSource, "exe", "x86_64", "11.0"), MachCases.Compile(MachCases.SmallSource, "exe", "arm64e", "11.0")));
        };

        yield return new BundleCase("keep-nested/signed", universal, Presign: app => PresignNested(app, false), KeepNested: true);
        yield return new BundleCase("keep-nested/adhoc", universal, Presign: app => PresignNested(app, true), KeepNested: true);
        yield return new BundleCase("keep-nested/adhoc-in-adhoc", universal, AdHoc: true, Presign: app => PresignNested(app, true), KeepNested: true);
        yield return new BundleCase("keep-nested/unsigned", universal, KeepNested: true, BothRefuse: true);
        yield return new BundleCase("adhoc/universal-helper", universal, AdHoc: true);

        // Re-signing keeps the identifiers, entitlements, flags and runtime version of the bundle and its nested code
        yield return new BundleCase("preserve/everything", universal, Presign: app =>
        {
            string entitlements = Path.Combine(Path.GetDirectoryName(app)!, "old.entitlements");
            File.WriteAllText(entitlements, MacSigners.EntitlementsPlist(["com.apple.security.cs.allow-jit", "get-task-allow"]));
            MacTools.RunChecked(MacTools.Codesign, "--sign", "-", "--force", "--deep", "--prefix=com.old.", "--options=runtime,kill", "--runtime-version=12.1", "--entitlements", entitlements, app);
        }, Preserve: MachObjectPreserveMetadata.Identifier | MachObjectPreserveMetadata.Entitlements | MachObjectPreserveMetadata.Flags | MachObjectPreserveMetadata.Runtime);

        // codesign --deep gives the page size to all nested code
        yield return new BundleCase("pagesize/16384", app =>
        {
            App(app);
            Framework(app);
            WriteExecutable(Path.Combine(app, "Contents", "MacOS", "helper"), MachCases.Compile(MachCases.SmallSource, "exe", "arm64", "11.0"));
        }, PageSize: 16384);

        // codesign --deep gives the constraints to all nested code too
        yield return new BundleCase("constraints/all", app =>
        {
            App(app);
            Framework(app);
            WriteExecutable(Path.Combine(app, "Contents", "MacOS", "helper"), MachCases.Compile(MachCases.SmallSource, "exe", "arm64", "11.0"));
        }, Constraints: [new Constraint(ConstraintKind.Self, Constraint.Plist("<key>team-identifier</key><string>ABCDE12345</string>")), new Constraint(ConstraintKind.Library, Constraint.Plist("<key>signing-identifier</key><string>com.foo</string>"))]);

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

    private static string Helper(string app) => Path.Combine(app, "Contents", "MacOS", "helper");

    /// <summary>Signs the helper and the framework with codesign, ad hoc or with the harness key.</summary>
    private static void PresignNested(string app, bool adHoc)
    {
        foreach (string path in (string[])[Helper(app), Path.Combine(app, "Contents", "Frameworks", "Lib.framework")])
            MacTools.RunChecked(MacTools.Codesign, [.. adHoc ? (string[])["--sign", "-"] : ["--sign", MacKeychain.GetIdentity(Key), "--keychain", MacKeychain.KeychainPath], "--timestamp=none", "--force", path]);
    }

    private static void WriteInfoPlist(string path, string identifier, string executable, string packageType) => Write(path, Encoding.UTF8.GetBytes($"""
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

        // Nested code that both signers find signed already, for signing without --deep
        tc.Presign?.Invoke(app);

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
        List<string> args = [.. tc.AdHoc ? (string[])["--sign", "-"] : ["--sign", MacKeychain.GetIdentity(Key), "--keychain", MacKeychain.KeychainPath], "--timestamp=none", "--force"];

        if (!tc.KeepNested)
            args.Add("--deep");

        if (tc.Preserve != MachObjectPreserveMetadata.None)
            args.Add("--preserve-metadata=" + MacSigners.PreserveNames(tc.Preserve));

        if (!tc.DefaultDigest)
            args.Add("--digest-algorithm=sha256");

        if (tc.Runtime)
            args.Add("--options=runtime");

        if (tc.Identifier != null)
            args.AddRange(["--identifier", tc.Identifier]);

        if (tc.Prefix != null)
            args.Add("--prefix=" + tc.Prefix);

        if (tc.Constraints != null)
            args.AddRange(Constraint.CodesignArguments(tc.Constraints, Path.GetDirectoryName(Path.GetDirectoryName(app))!));

        if (tc.PageSize != null)
            args.Add("--pagesize=" + tc.PageSize.Value.ToString(CultureInfo.InvariantCulture));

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

        SignOptions options = new SignOptions { Certificate = tc.AdHoc ? null : SigningKeys.Get(Key), ExistingSignatureBehavior = ExistingSignatureBehavior.Replace };
        if (!tc.DefaultDigest)
            options.HashAlgorithm = HashAlgorithmName.SHA256;

        CodeSign.SignBundle(app, options, new AppBundleOptions
        {
            SigningFlags = tc.Runtime ? MachObjectSigningFlags.HardenedRuntime : MachObjectSigningFlags.None,
            Entitlements = entitlements,
            Identifier = tc.Identifier,
            IdentifierPrefix = tc.Prefix,
            LaunchConstraintSelf = Constraint.Get(tc.Constraints, ConstraintKind.Self),
            LaunchConstraintParent = Constraint.Get(tc.Constraints, ConstraintKind.Parent),
            LaunchConstraintResponsible = Constraint.Get(tc.Constraints, ConstraintKind.Responsible),
            LibraryConstraint = Constraint.Get(tc.Constraints, ConstraintKind.Library),
            PageSize = tc.PageSize ?? 4096,
            SignNestedCode = !tc.KeepNested,
            PreserveMetadata = tc.Preserve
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

    /// <summary>Signs the case with both signers and fails the test on any difference.</summary>
    internal static void Run(BundleCase tc)
    {
        (string root, string source) = BuildNew(tc);
        string codesign = Copy(source, Path.Combine(root, "codesign"));
        string ours = Copy(source, Path.Combine(root, "fastcodesign"));

        List<string> failures = [];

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

        if (tc.BothRefuse)
        {
            if (failures.Count != 2)
                Assert.Fail($"{tc.Id}: both signers must refuse the bundle, but only {failures.Count} did: {string.Join("; ", failures)}");

            Workspace.Delete(Path.Combine(root, "x"));
            return;
        }

        if (failures.Count == 0)
        {
            Compare(failures, tc, codesign, ours);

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
    }

    private static void Compare(List<string> failures, BundleCase tc, string codesign, string ours)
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

            // Nested code signed before the bundle, which neither signer changes without --deep
            if (cData.AsSpan().SequenceEqual(oData))
                continue;

            if (IsMachO(cData))
            {
                // Mach-O files compare as single files do; codesign --deep gives nested code the same options as the main executable
                MachCase fileCase = new MachCase(path, null!, Key, HashAlgorithmName.SHA256, Runtime: tc.Runtime, Entitlements: tc.Entitlements, AdHoc: tc.AdHoc);
                List<string> diffs = MachComparer.Compare(cData, oData, fileCase);
                failures.AddRange(diffs.Select(Explain).OfType<string>().Select(x => $"{path}: {x}"));
            }
            else if (Path.GetFileName(path) == "CodeResources")
                ComparePlist(failures, path, cData, oData);
            else if (!cData.AsSpan().SequenceEqual(oData))
                failures.Add($"{path}: the file differs, although neither signer should change it");
        }
    }

    /// <summary>
    /// Removes what a bundle explains from a Mach-O difference, or returns null when nothing is left. The hash of CodeResources (special slot 3) differs whenever
    /// the seals differ, which the seal comparison reports.
    /// </summary>
    private static string? Explain(string diff)
    {
        const string marker = " CodeDirectory: ";
        int at = diff.IndexOf(marker, StringComparison.Ordinal);

        if (at < 0)
            return diff;

        string[] explained = ["special slot 3 (CodeResources) "];
        string[] left = [.. diff[(at + marker.Length)..].Split("; ").Where(x => !explained.Any(e => x.StartsWith(e, StringComparison.Ordinal)))];
        return left.Length == 0 ? null : diff[..(at + marker.Length)] + string.Join("; ", left);
    }

    /// <summary>
    /// The resource seals must be identical. Where they differ, they are compared as plists to say where: a nested code's cdhash may differ, since the nested
    /// code is compared itself (and each verifier checks that its own seal names it), but nothing else may, nor may the formatting.
    /// </summary>
    private static void ComparePlist(List<string> failures, string path, byte[] c, byte[] o)
    {
        if (c.AsSpan().SequenceEqual(o))
            return;

        try
        {
            XElement cRoot = Normalize(XDocument.Parse(Encoding.UTF8.GetString(c)).Root!);
            XElement oRoot = Normalize(XDocument.Parse(Encoding.UTF8.GetString(o)).Root!);

            string difference = FirstDifference(cRoot, oRoot, false);

            if (difference.Length > 0)
                failures.Add($"{path}: the seals differ: {difference}");
            else if (FirstDifference(cRoot, oRoot, true).Length == 0)
                failures.Add($"{path}: the seals say the same, but are formatted differently");
        }
        catch (XmlException ex)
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

    /// <summary>Walks two plists in step and describes the first place they differ, by its key path, skipping cdhash values unless asked. Dictionaries compare without regard to key order.</summary>
    private static string FirstDifference(XElement c, XElement o, bool cdHash, string at = "")
    {
        if (c.Name != o.Name)
            return $"{at}: <{c.Name}> in codesign's, <{o.Name}> in FastCodeSign's";

        if (!c.HasElements && !o.HasElements)
            return c.Value == o.Value ? "" : $"{at}: \"{c.Value}\" in codesign's, \"{o.Value}\" in FastCodeSign's";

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

                if (key == "cdhash" && !cdHash)
                    continue;

                string difference = FirstDifference(cv, ov, cdHash, $"{at}/{key}");
                if (difference.Length > 0)
                    return difference;
            }

            return "";
        }

        XElement[] ce = [.. c.Elements()];
        XElement[] oe = [.. o.Elements()];

        for (int i = 0; i < Math.Min(ce.Length, oe.Length); i++)
        {
            string difference = FirstDifference(ce[i], oe[i], cdHash, $"{at}[{i}]");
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

    private static Dictionary<string, FileSystemInfo> Entries(string app) => new DirectoryInfo(app).EnumerateFileSystemInfos("*", new EnumerationOptions { RecurseSubdirectories = true, AttributesToSkip = FileAttributes.None })
                                                                                                   .ToDictionary(x => Path.GetRelativePath(app, x.FullName), StringComparer.Ordinal);

    private static bool IsMachO(byte[] data) => data is [0xCF, 0xFA, 0xED, 0xFE, ..] or [0xCE, 0xFA, 0xED, 0xFE, ..] || MachLayout.IsFat(data);
}