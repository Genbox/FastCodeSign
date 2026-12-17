using System.Collections.Concurrent;
using System.Runtime.Versioning;
using System.Security.Cryptography;

namespace Genbox.FastCodeSign.Differential.Tests.Code.Mac;

/// <summary>
/// The Mach-O cases: binaries that clang builds on the test Mac (every architecture, file type and deployment target codesign treats differently),
/// a sample of the system's own binaries, and signing options on a few of them.
/// </summary>
[SupportedOSPlatform("macos")]
internal static class MachCases
{
    internal const string SmallSource = """
                                       #include <stdio.h>
                                       int value(void) { return 42; }
                                       int main(void) { printf("%d\n", value()); return 0; }
                                       """;

    // Constant data lands in __TEXT, so the CodeDirectory has hundreds of code slots
    private const string LargeSource = """
                                       #include <stdio.h>
                                       static const unsigned char blob[3 * 1024 * 1024 + 123] = { 1, 2, 3 };
                                       int main(int argc, char **argv) { printf("%d\n", blob[argc * 4096]); return 0; }
                                       """;

    private static readonly ConcurrentDictionary<string, Lazy<byte[]>> Built = new ConcurrentDictionary<string, Lazy<byte[]>>(StringComparer.Ordinal);
    private static readonly Lazy<Dictionary<string, MachCase>> All = new Lazy<Dictionary<string, MachCase>>(() => Build().ToDictionary(x => x.Id, StringComparer.Ordinal));

    internal static IEnumerable<string> Ids => All.Value.Keys;
    internal static MachCase Get(string id) => All.Value[id];

    /// <summary>The CodeDirectory digests both signers support.</summary>
    internal static readonly (KeyKind Key, HashAlgorithmName Hash)[] KeyMatrix =
    [
        (KeyKind.Rsa2048, HashAlgorithmName.SHA256),
        (KeyKind.Rsa2048, HashAlgorithmName.SHA1),
        (KeyKind.Rsa2048, HashAlgorithmName.SHA384),
        (KeyKind.Rsa3072, HashAlgorithmName.SHA256),
        (KeyKind.Rsa4096, HashAlgorithmName.SHA384),
        (KeyKind.EcdsaP256, HashAlgorithmName.SHA256),
        (KeyKind.EcdsaP384, HashAlgorithmName.SHA384)
    ];

    private static IEnumerable<MachCase> Build()
    {
        // 1) File types, architectures and deployment targets. arm64 starts at macOS 11, and its linker signs ad hoc unless told not to.
        foreach (string type in (string[])["exe", "dylib", "bundle"])
        {
            yield return Rsa($"built/x86_64/{type}/macos10.9", () => Compile(SmallSource, type, "x86_64", "10.9"));
            yield return Rsa($"built/x86_64/{type}/macos11", () => Compile(SmallSource, type, "x86_64", "11.0"));
            yield return Rsa($"built/arm64/{type}/macos11", () => Compile(SmallSource, type, "arm64", "11.0"));
            yield return Rsa($"built/fat/{type}/macos11", () => Lipo(Compile(SmallSource, type, "x86_64", "11.0"), Compile(SmallSource, type, "arm64", "11.0")));
        }

        yield return Rsa("built/x86_64/exe/macos15", () => Compile(SmallSource, "exe", "x86_64", "15.0"));
        yield return Rsa("built/arm64/exe/macos15", () => Compile(SmallSource, "exe", "arm64", "15.0"));
        yield return Rsa("built/arm64/exe/macos11-not-linker-signed", () => Compile(SmallSource, "exe", "arm64", "11.0", "-Wl,-no_adhoc_codesign"));
        yield return Rsa("built/fat/exe/macos10.9-and-11", () => Lipo(Compile(SmallSource, "exe", "x86_64", "10.9"), Compile(SmallSource, "exe", "arm64", "11.0")));

        // An Info.plist in __TEXT,__info_plist, as command line tools embed it
        yield return Rsa("built/x86_64/exe/embedded-info-plist", () => CompileWithInfoPlist("x86_64"));
        yield return Rsa("built/fat/exe/embedded-info-plist", () => Lipo(CompileWithInfoPlist("x86_64"), CompileWithInfoPlist("arm64")));

        // 2) Many code pages
        yield return Rsa("built/x86_64/exe/large", () => Compile(LargeSource, "exe", "x86_64", "11.0"));
        yield return Rsa("built/arm64/exe/large", () => Compile(LargeSource, "exe", "arm64", "11.0"));
        yield return Rsa("built/fat/exe/large", () => Lipo(Compile(LargeSource, "exe", "x86_64", "11.0"), Compile(LargeSource, "exe", "arm64", "11.0")));

        // 3) Signing options
        foreach (string arch in (string[])["x86_64", "arm64"])
        {
            string prefix = $"options/{arch}";
            Func<byte[]> input = () => Compile(SmallSource, "exe", arch, "11.0");

            foreach ((KeyKind key, HashAlgorithmName hash) in KeyMatrix)
                yield return new MachCase($"{prefix}/keys/{key}-{hash.Name}", input, key, hash);

            foreach (KeyKind key in SigningKeys.UnusualCertificates)
                yield return new MachCase($"{prefix}/certificates/{key}", input, key, HashAlgorithmName.SHA256) { BothRefuse = SigningKeys.IsExpired(key) }; // Neither signs with an expired certificate

            yield return Rsa($"{prefix}/runtime", input) with { Runtime = true };
            yield return Rsa($"{prefix}/entitlements", input) with { Entitlements = ["com.apple.security.cs.allow-jit"] };
            yield return Rsa($"{prefix}/entitlements-get-task-allow", input) with { Entitlements = ["com.apple.security.get-task-allow"] };
            yield return Rsa($"{prefix}/runtime-and-entitlements", input) with { Runtime = true, Entitlements = ["com.apple.security.cs.allow-jit", "com.apple.security.cs.disable-library-validation"] };
            yield return Rsa($"{prefix}/identifier-long", input) with { Identifier = "com.fastcodesign." + new string('x', 300) };
            yield return Rsa($"{prefix}/identifier-unicode", input) with { Identifier = "com.fastcodesign.æøå" };
        }

        yield return Rsa("options/dylib/runtime-and-entitlements", () => Compile(SmallSource, "dylib", "x86_64", "11.0")) with { Runtime = true, Entitlements = ["com.apple.security.cs.allow-jit"] };
        yield return Rsa("options/bundle/runtime-and-entitlements", () => Compile(SmallSource, "bundle", "x86_64", "11.0")) with { Runtime = true, Entitlements = ["com.apple.security.cs.allow-jit"] };
        yield return Rsa("options/fat-dylib/entitlements", () => Lipo(Compile(SmallSource, "dylib", "x86_64", "11.0"), Compile(SmallSource, "dylib", "arm64", "11.0"))) with { Entitlements = ["com.apple.security.get-task-allow"] };

        // 4) Re-signing over a codesign signature
        yield return Rsa("resign/x86_64/over-codesign", () => MacSigners.SignWithCodesign(Compile(SmallSource, "exe", "x86_64", "11.0"), new MachCase("", null!, KeyKind.Rsa3072, HashAlgorithmName.SHA1, "com.fastcodesign.previous")));
        yield return Rsa("resign/fat/over-codesign-with-runtime", () => MacSigners.SignWithCodesign(Lipo(Compile(SmallSource, "exe", "x86_64", "11.0"), Compile(SmallSource, "exe", "arm64", "11.0")), new MachCase("", null!, KeyKind.Rsa3072, HashAlgorithmName.SHA384, "com.fastcodesign.previous", Runtime: true)));

        // 5) The system's own binaries, which carry Apple's signature that both signers replace
        foreach (string path in SystemFiles())
            yield return Rsa($"system/{Path.GetFileName(path)}", () => File.ReadAllBytes(path));
    }

    private static MachCase Rsa(string id, Func<byte[]> input) => new MachCase(id, input, KeyKind.Rsa2048, HashAlgorithmName.SHA256);

    /// <summary>A stable sample of /usr/bin: about one in 25 files, chosen by a hash of the name.</summary>
    private static IEnumerable<string> SystemFiles()
    {
        if (!Directory.Exists("/usr/bin"))
            return [];

        return Directory.GetFiles("/usr/bin")
                        .Where(x => !new FileInfo(x).Attributes.HasFlag(FileAttributes.ReparsePoint))
                        .Where(x => SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(Path.GetFileName(x)))[0] < 256 / 25)
                        .Where(x => MachLayout.IsFat(ReadHeader(x)) || ReadHeader(x) is [0xCF, 0xFA, 0xED, 0xFE, ..])
                        .Order(StringComparer.Ordinal);
    }

    internal static byte[] ReadHeader(string path)
    {
        using FileStream stream = File.OpenRead(path);
        byte[] header = new byte[8];
        return stream.Read(header) == 8 ? header : [];
    }

    internal static byte[] Compile(string source, string type, string arch, string minimumOs, params string[] extra)
    {
        string key = string.Join('|', [source, type, arch, minimumOs, .. extra]);
        return Built.GetOrAdd(key, static (_, a) => new Lazy<byte[]>(() => CompileNow(a.source, a.type, a.arch, a.minimumOs, a.extra)), (source, type, arch, minimumOs, extra)).Value;
    }

    private static byte[] CompileNow(string source, string type, string arch, string minimumOs, string[] extra)
    {
        string output = Workspace.NewFile("");
        string sourceFile = Path.Combine(Path.GetDirectoryName(output)!, "input.c");
        File.WriteAllText(sourceFile, source);

        string[] typeArgs = type switch
        {
            "exe" => [],
            "dylib" => ["-dynamiclib", "-install_name", "@rpath/libdifferential.dylib"],
            "bundle" => ["-bundle"],
            _ => throw new ArgumentOutOfRangeException(nameof(type), type, null)
        };

        try
        {
            MacTools.RunChecked(MacTools.Clang, ["-O1", "-arch", arch, $"-mmacosx-version-min={minimumOs}", .. typeArgs, .. extra, "-o", output, sourceFile]);
            return File.ReadAllBytes(output);
        }
        finally
        {
            Workspace.Delete(output);
        }
    }

    private static byte[] CompileWithInfoPlist(string arch)
    {
        string plist = Path.Combine(Path.GetTempPath(), "FastCodeSign-Differential-Info.plist");
        File.WriteAllText(plist, """
                                 <?xml version="1.0" encoding="UTF-8"?>
                                 <!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
                                 <plist version="1.0">
                                 <dict>
                                 	<key>CFBundleIdentifier</key>
                                 	<string>com.fastcodesign.differential</string>
                                 	<key>CFBundleVersion</key>
                                 	<string>1.0</string>
                                 </dict>
                                 </plist>

                                 """);

        return Compile(SmallSource, "exe", arch, "11.0", "-Wl,-sectcreate,__TEXT,__info_plist," + plist);
    }

    internal static byte[] Lipo(params byte[][] slices)
    {
        string output = Workspace.NewFile("");
        string dir = Path.GetDirectoryName(output)!;
        List<string> args = ["-create", "-output", output];

        for (int i = 0; i < slices.Length; i++)
        {
            string path = Path.Combine(dir, $"slice{i}");
            File.WriteAllBytes(path, slices[i]);
            args.Add(path);
        }

        try
        {
            MacTools.RunChecked(MacTools.Lipo, [.. args]);
            return File.ReadAllBytes(output);
        }
        finally
        {
            Workspace.Delete(output);
        }
    }
}
