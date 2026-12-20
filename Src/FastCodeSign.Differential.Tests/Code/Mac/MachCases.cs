using System.Collections.Concurrent;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Text;
using Genbox.FastCodeSign.MachObjects;
using Genbox.FastCodeSign.MachObjects.Enums;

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
    internal const string LargeSource = """
                                        #include <stdio.h>
                                        static const unsigned char blob[3 * 1024 * 1024 + 123] = { 1, 2, 3 };
                                        int main(int argc, char **argv) { printf("%d\n", blob[argc * 4096]); return 0; }
                                        """;

    private static readonly ConcurrentDictionary<string, Lazy<byte[]>> Built = new ConcurrentDictionary<string, Lazy<byte[]>>(StringComparer.Ordinal);
    private static readonly Lazy<Dictionary<string, MachCase>> All = new Lazy<Dictionary<string, MachCase>>(() => Build().ToDictionary(x => x.Id, StringComparer.Ordinal));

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

    internal static IEnumerable<string> Ids => All.Value.Keys;
    internal static MachCase Get(string id) => All.Value[id];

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
                yield return new MachCase($"{prefix}/certificates/{key}", input, key, HashAlgorithmName.SHA256) { BothRefuse = SigningKeys.IsExpired(key) || key is KeyKind.RsaNoEku or KeyKind.RsaServerAuthEku }; // Neither signs with an expired certificate, or one without the code signing EKU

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

        // Entitlements of every value type FastCodeSign takes: codesign embeds the XML as given and derives the DER from it
        Func<byte[]> exe = () => Compile(SmallSource, "exe", "x86_64", "11.0");
        yield return Rsa("entitlements/string", exe) with { Runtime = true, Entitlements = [new Entitlement("com.apple.application-identifier", "ABCDE12345.com.fastcodesign.differential")] };
        yield return Rsa("entitlements/string-non-ascii", exe) with { Entitlements = [new Entitlement("com.fastcodesign.text", "Ünïcödé 署名 & <xml>")] };
        yield return Rsa("entitlements/string-empty", exe) with { Entitlements = [new Entitlement("com.fastcodesign.empty", "")] };
        yield return Rsa("entitlements/array", exe) with { Runtime = true, Entitlements = [new Entitlement("keychain-access-groups", (string[])["ABCDE12345.com.fastcodesign.shared", "ABCDE12345.*"])] };
        yield return Rsa("entitlements/array-empty", exe) with { Entitlements = [new Entitlement("com.apple.security.application-groups", (string[])[])] };
        yield return Rsa("entitlements/integer", exe) with { Entitlements = [new Entitlement("com.fastcodesign.integer", 42)] };
        yield return Rsa("entitlements/integer-negative", exe) with { Entitlements = [new Entitlement("com.fastcodesign.integer", -1)] };
        yield return Rsa("entitlements/integer-large", exe) with { Entitlements = [new Entitlement("com.fastcodesign.integer", int.MaxValue)] };
        yield return Rsa("entitlements/false", exe) with { Runtime = true, Entitlements = [new Entitlement("com.apple.security.cs.allow-jit", false)] };
        yield return Rsa("entitlements/mixed-unsorted", exe) with
        {
            Runtime = true,
            Entitlements =
            [
                "com.apple.security.get-task-allow",
                new Entitlement("com.apple.application-identifier", "ABCDE12345.com.fastcodesign.differential"),
                new Entitlement("com.apple.developer.team-identifier", "ABCDE12345"),
                new Entitlement("keychain-access-groups", (string[])["ABCDE12345.com.fastcodesign.differential"]),
                new Entitlement("com.apple.security.app-sandbox", false),
                new Entitlement("com.fastcodesign.integer", 7)
            ]
        };

        // Custom requirements, which codesign compiles from its requirement language. Each one holds for the test certificate, so codesign --verify --strict still passes.
        // "anchor trusted" compiles to opTrustedCerts, and a wildcard after a quoted string to a prefix match (in the quotes, * is a literal character).
        string id = MachCase.DefaultIdentifier;
        yield return Rsa("requirements/identifier-or", exe) with
        {
            Requirement = new CustomRequirement($"designated => identifier \"{id}\" or identifier \"com.fastcodesign.other\"", () => Designated(Expr.Or(Expr.Ident(id), Expr.Ident("com.fastcodesign.other"))))
        };

        yield return Rsa("requirements/leaf-subject-cn", exe) with
        {
            Requirement = new CustomRequirement($"designated => identifier \"{id}\" and certificate leaf[subject.CN] = \"FastCodeSign Differential Rsa2048\"",
                () => Designated(Expr.And(Expr.Ident(id), Expr.CertField(0, "subject.CN", MatchOperation.Equal, "FastCodeSign Differential Rsa2048"))))
        };

        yield return Rsa("requirements/leaf-subject-cn-prefix", exe) with
        {
            Requirement = new CustomRequirement("designated => certificate leaf[subject.CN] = \"FastCodeSign Differential\"*", () => Designated(Expr.CertField(0, "subject.CN", MatchOperation.BeginsWith, "FastCodeSign Differential")))
        };

        yield return Rsa("requirements/anchor-trusted", exe) with
        {
            Requirement = new CustomRequirement($"designated => identifier \"{id}\" and anchor trusted", () => Designated(Expr.And(Expr.Ident(id), Expr.TrustedCerts)))
        };

        yield return Rsa("requirements/leaf-extension-exists", exe) with
        {
            Requirement = new CustomRequirement("designated => certificate leaf[field.2.5.29.37] exists", () => Designated(Expr.CertGeneric(0, "2.5.29.37", MatchOperation.Exists)))
        };

        yield return Rsa("requirements/not", exe) with
        {
            Requirement = new CustomRequirement($"designated => identifier \"{id}\" and ! identifier \"com.fastcodesign.other\"", () => Designated(Expr.And(Expr.Ident(id), Expr.Not(Expr.Ident("com.fastcodesign.other")))))
        };

        yield return Rsa("requirements/designated-and-library", exe) with
        {
            Requirement = new CustomRequirement($"designated => identifier \"{id}\" library => anchor apple", () =>
            {
                Requirements requirements = Designated(Expr.Ident(id));
                requirements.Add(RequirementType.Library, Expr.AppleAnchor);
                return requirements;
            })
        };

        // Inputs that the linker does not produce
        // Too little header padding for LC_CODE_SIGNATURE: codesign writes the command over the first bytes of __text anyway, and still verifies the broken file
        yield return new MachCase("refuse/x86_64/no-header-space", () => MachEdits.FillHeaderPadding(Compile(SmallSource, "exe", "x86_64", "11.0")), KeyKind.Rsa2048, HashAlgorithmName.SHA256, FastCodeSignRefuses: typeof(InvalidDataException));

        // An existing LC_CODE_SIGNATURE before another load command: codesign re-signs the file, FastCodeSign refuses to remove a signature from the middle of the commands
        yield return new MachCase("refuse/arm64/code-signature-not-last", () => MachEdits.MoveCodeSignatureCommand(Compile(SmallSource, "exe", "arm64", "11.0")), KeyKind.Rsa2048, HashAlgorithmName.SHA256, FastCodeSignRefuses: typeof(InvalidDataException));

        // The hardened runtime on a binary that records no SDK version, which leaves nothing for a version 0x20500 CodeDirectory to hold
        yield return Rsa("options/x86_64/runtime-without-sdk", () => Compile(SmallSource, "exe", "x86_64", "11.0", "-Wl,-platform_version,macos,11.0,0.0")) with { Runtime = true };

        // Option flags (-o) and the hardened runtime version (--runtime-version), which replaces the SDK version, also in a binary without one
        const MachObjectSigningFlags allFlags = MachObjectSigningFlags.Kill | MachObjectSigningFlags.Hard | MachObjectSigningFlags.Host | MachObjectSigningFlags.Expires | MachObjectSigningFlags.LibraryValidation;
        yield return Rsa("flags/x86_64/all", exe) with { Flags = allFlags };
        yield return Rsa("flags/arm64/kill-hard-runtime", () => Compile(SmallSource, "exe", "arm64", "11.0")) with { Flags = MachObjectSigningFlags.Kill | MachObjectSigningFlags.Hard, Runtime = true };
        yield return Rsa("flags/fat/library", () => Lipo(Compile(SmallSource, "exe", "x86_64", "11.0"), Compile(SmallSource, "exe", "arm64", "11.0"))) with { Flags = MachObjectSigningFlags.LibraryValidation };
        yield return Rsa("flags/dylib/expires", () => Compile(SmallSource, "dylib", "x86_64", "11.0")) with { Flags = MachObjectSigningFlags.Expires };
        yield return Rsa("runtime-version/x86_64/three-parts", exe) with { Runtime = true, RuntimeVersion = "12.3.4" };
        yield return Rsa("runtime-version/x86_64/one-part", exe) with { Runtime = true, RuntimeVersion = "255" };
        yield return Rsa("runtime-version/x86_64/without-runtime", exe) with { RuntimeVersion = "12.3.4" };
        yield return Rsa("runtime-version/x86_64/without-sdk", () => Compile(SmallSource, "exe", "x86_64", "11.0", "-Wl,-platform_version,macos,11.0,0.0")) with { Runtime = true, RuntimeVersion = "10.14" };

        // Ad hoc signatures (codesign -s -): no CMS, an empty requirement set and the adhoc flag. An arm64 binary is already signed ad hoc by the linker.
        yield return Rsa("adhoc/x86_64/exe", exe) with { AdHoc = true };
        yield return Rsa("adhoc/arm64/exe-over-linker-signature", () => Compile(SmallSource, "exe", "arm64", "11.0")) with { AdHoc = true };
        yield return Rsa("adhoc/fat/exe", () => Lipo(Compile(SmallSource, "exe", "x86_64", "11.0"), Compile(SmallSource, "exe", "arm64", "11.0"))) with { AdHoc = true };
        yield return Rsa("adhoc/x86_64/dylib", () => Compile(SmallSource, "dylib", "x86_64", "11.0")) with { AdHoc = true };
        yield return Rsa("adhoc/x86_64/runtime-and-entitlements", exe) with { AdHoc = true, Runtime = true, Entitlements = ["com.apple.security.cs.allow-jit"] };
        yield return Rsa("adhoc/x86_64/default-digest-macos10.9", () => Compile(SmallSource, "exe", "x86_64", "10.9")) with { AdHoc = true, DefaultDigest = true };
        yield return Rsa("adhoc/x86_64/requirement", exe) with { AdHoc = true, Requirement = new CustomRequirement($"designated => identifier \"{id}\"", () => Designated(Expr.Ident(id))) };
        yield return Rsa("adhoc/x86_64/large", () => Compile(LargeSource, "exe", "x86_64", "11.0")) with { AdHoc = true };

        // Launch and library constraints: codesign wraps each property list in {ccat, comp, reqs, vers} and embeds it as CoreEntitlements DER in slots 8 to 11, for every file type
        Constraint team = new Constraint(ConstraintKind.Self, Constraint.Plist("<key>team-identifier</key><string>ABCDE12345</string>"));
        Constraint operators = new Constraint(ConstraintKind.Self, Constraint.Plist("""
                                                                                    <key>$or</key><dict><key>team-identifier</key><string>ABCDE12345</string><key>signing-identifier</key><dict><key>$in</key><array><string>a</string><string>b</string></array></dict></dict>
                                                                                    <key>launch-type</key><integer>0</integer><key>is-init-proc</key><false/><key>cdhash</key><data>AAECAwQ=</data>
                                                                                    """));

        Constraint[] all = [team, team with { Kind = ConstraintKind.Parent }, team with { Kind = ConstraintKind.Responsible }, team with { Kind = ConstraintKind.Library }];
        yield return Rsa("constraints/x86_64/self", exe) with { Constraints = [team] };
        yield return Rsa("constraints/x86_64/operators", exe) with { Constraints = [operators] };
        yield return Rsa("constraints/x86_64/all", exe) with { Constraints = all, Entitlements = ["com.apple.security.cs.allow-jit"], Runtime = true };
        yield return Rsa("constraints/x86_64/dylib", () => Compile(SmallSource, "dylib", "x86_64", "11.0")) with { Constraints = all };
        yield return Rsa("constraints/fat/library", () => Lipo(Compile(SmallSource, "exe", "x86_64", "11.0"), Compile(SmallSource, "exe", "arm64", "11.0"))) with { Constraints = [team with { Kind = ConstraintKind.Library }] };
        yield return Rsa("constraints/x86_64/adhoc", exe) with { AdHoc = true, Constraints = [operators, team with { Kind = ConstraintKind.Parent }] };

        // Code page sizes: 0 is one hash of all of the code; codesign refuses a size that is not a power of two
        yield return Rsa("pagesize/x86_64/none", exe) with { PageSize = 0 };
        yield return Rsa("pagesize/x86_64/1024", exe) with { PageSize = 1024 };
        yield return Rsa("pagesize/x86_64/16384", exe) with { PageSize = 16384 };
        yield return Rsa("pagesize/x86_64/larger-than-file", exe) with { PageSize = 1 << 20 };
        yield return Rsa("pagesize/x86_64/large-16384", () => Compile(LargeSource, "exe", "x86_64", "11.0")) with { PageSize = 16384 };
        yield return Rsa("pagesize/x86_64/large-none-sha1", () => Compile(LargeSource, "exe", "x86_64", "11.0")) with { PageSize = 0, Hash = HashAlgorithmName.SHA1 };
        yield return Rsa("pagesize/fat/16384", () => Lipo(Compile(SmallSource, "exe", "x86_64", "11.0"), Compile(SmallSource, "exe", "arm64", "11.0"))) with { PageSize = 16384 };
        yield return Rsa("pagesize/x86_64/adhoc-none", exe) with { AdHoc = true, PageSize = 0 };
        yield return Rsa("pagesize/x86_64/not-power-of-two", exe) with { PageSize = 3000, BothRefuse = true };

        // --force-library-entitlements embeds the entitlements in libraries and bundles too, with the exec segment flags they give but without the main binary flag
        Entitlement[] jit = ["get-task-allow", "dynamic-codesigning", "com.apple.security.cs.allow-jit"];
        yield return Rsa("force-library-entitlements/x86_64/dylib", () => Compile(SmallSource, "dylib", "x86_64", "11.0")) with { Entitlements = jit, ForceLibraryEntitlements = true };
        yield return Rsa("force-library-entitlements/x86_64/bundle", () => Compile(SmallSource, "bundle", "x86_64", "11.0")) with { Entitlements = ["com.apple.security.cs.allow-jit"], ForceLibraryEntitlements = true, Runtime = true };
        yield return Rsa("force-library-entitlements/x86_64/dylib-without", () => Compile(SmallSource, "dylib", "x86_64", "11.0")) with { Entitlements = jit };
        yield return Rsa("force-library-entitlements/x86_64/exe", exe) with { Entitlements = jit, ForceLibraryEntitlements = true, Runtime = true };
        yield return Rsa("force-library-entitlements/fat/dylib-adhoc", () => Lipo(Compile(SmallSource, "dylib", "x86_64", "11.0"), Compile(SmallSource, "dylib", "arm64", "11.0"))) with { Entitlements = jit, ForceLibraryEntitlements = true, AdHoc = true };

        // --preserve-metadata keeps what an explicit option does not replace: the entitlements XML as it is, with the DER and exec segment flags made from it again
        const MachObjectPreserveMetadata everything = MachObjectPreserveMetadata.Identifier | MachObjectPreserveMetadata.Entitlements | MachObjectPreserveMetadata.Requirements | MachObjectPreserveMetadata.Flags | MachObjectPreserveMetadata.Runtime | MachObjectPreserveMetadata.LaunchConstraints;
        Func<byte[]> presigned = () => PresignedWithMetadata(Compile(SmallSource, "exe", "x86_64", "11.0"));
        yield return Rsa("preserve/x86_64/everything", presigned) with { Identifier = null, FileName = "tool", Preserve = everything };

        foreach (MachObjectPreserveMetadata one in Enum.GetValues<MachObjectPreserveMetadata>().Where(x => x != MachObjectPreserveMetadata.None))
            yield return Rsa("preserve/x86_64/" + MacSigners.PreserveNames(one), presigned) with { Identifier = null, FileName = "tool", Preserve = one };

        yield return Rsa("preserve/x86_64/explicit-wins", presigned) with { Identifier = "com.fastcodesign.new", Flags = MachObjectSigningFlags.Hard, Entitlements = ["get-task-allow"], Preserve = everything };
        yield return Rsa("preserve/x86_64/adhoc", presigned) with { Identifier = null, FileName = "tool", Preserve = everything, AdHoc = true };
        yield return Rsa("preserve/fat/everything", () => PresignedWithMetadata(Lipo(Compile(SmallSource, "exe", "x86_64", "11.0"), Compile(SmallSource, "exe", "arm64", "11.0")))) with { Identifier = null, FileName = "tool", Preserve = everything };
        yield return Rsa("preserve/x86_64/unsigned-input", exe) with { Identifier = null, FileName = "tool", Preserve = everything };

        // Implicit identifiers: from the embedded Info.plist, or the file name without its extension; --prefix for one without a dot; ad hoc code gets a unique suffix
        Func<byte[]> dylib = () => Compile(SmallSource, "dylib", "x86_64", "11.0");
        Func<byte[]> fat = () => Lipo(Compile(SmallSource, "exe", "x86_64", "11.0"), Compile(SmallSource, "exe", "arm64", "11.0"));
        yield return Rsa("identifier/implicit/file-name", exe) with { Identifier = null, FileName = "tool" };
        yield return Rsa("identifier/implicit/versioned-dylib", dylib) with { Identifier = null, FileName = "libfoo.1.2.3.dylib" };
        yield return Rsa("identifier/implicit/prefix", exe) with { Identifier = null, FileName = "tool", Prefix = "com.fastcodesign." };
        yield return Rsa("identifier/implicit/prefix-not-needed", dylib) with { Identifier = null, FileName = "libfoo.1.dylib", Prefix = "com.fastcodesign." };
        yield return Rsa("identifier/implicit/embedded-info-plist", () => CompileWithInfoPlist("x86_64")) with { Identifier = null, FileName = "tool", Prefix = "com.fastcodesign." };
        yield return Rsa("identifier/explicit/prefix-ignored", exe) with { Identifier = "tool", Prefix = "com.fastcodesign." };
        yield return Rsa("identifier/implicit/adhoc", exe) with { Identifier = null, FileName = "tool", AdHoc = true };
        yield return Rsa("identifier/implicit/adhoc-fat", fat) with { Identifier = null, FileName = "tool", AdHoc = true };
        yield return Rsa("identifier/implicit/adhoc-without-uuid", () => Compile(SmallSource, "exe", "x86_64", "11.0", "-Wl,-no_uuid")) with { Identifier = null, FileName = "tool", AdHoc = true };
        yield return Rsa("identifier/implicit/adhoc-prefix", exe) with { Identifier = null, FileName = "tool", AdHoc = true, Prefix = "com.fastcodesign." };

        // Without --digest-algorithm, codesign picks the CodeDirectories from the deployment target: SHA-1 and SHA-256 before macOS 10.11.4, SHA-256 alone after
        yield return Rsa("digest/x86_64/default-macos10.9", () => Compile(SmallSource, "exe", "x86_64", "10.9")) with { DefaultDigest = true };
        yield return Rsa("digest/x86_64/default-macos11", exe) with { DefaultDigest = true };
        yield return Rsa("digest/fat/default-macos10.9-and-11", () => Lipo(Compile(SmallSource, "exe", "x86_64", "10.9"), Compile(SmallSource, "exe", "arm64", "11.0"))) with { DefaultDigest = true };

        // Timestamps from the harness's timestamp authority, which codesign requests as it does from Apple's
        yield return Rsa("timestamp/x86_64/exe", exe) with { Timestamp = true };
        yield return Rsa("timestamp/x86_64/runtime-and-entitlements", exe) with { Timestamp = true, Runtime = true, Entitlements = ["com.apple.security.cs.allow-jit"] };
        yield return Rsa("timestamp/fat/exe", () => Lipo(Compile(SmallSource, "exe", "x86_64", "11.0"), Compile(SmallSource, "exe", "arm64", "11.0"))) with { Timestamp = true };

        // 32-bit and big-endian slices, built by hand: i386 (ret), PowerPC (blr), and i386 beside x86_64 in a universal file
        Func<byte[]> i386 = () => MachEdits.Build32(7, 3, false, [0xC3, 0x90, 0x90, 0x90]);
        yield return Rsa("handmade/i386/exe", i386);
        yield return Rsa("handmade/ppc/exe", () => MachEdits.Build32(18, 0, true, [0x4E, 0x80, 0x00, 0x20]));
        yield return Rsa("handmade/fat/i386-and-x86_64", () => Lipo(i386(), Compile(SmallSource, "exe", "x86_64", "11.0")));

        // 4) Re-signing over a codesign signature
        yield return Rsa("resign/x86_64/over-codesign", () => MacSigners.SignWithCodesign(Compile(SmallSource, "exe", "x86_64", "11.0"), new MachCase("", null!, KeyKind.Rsa3072, HashAlgorithmName.SHA1, "com.fastcodesign.previous")));
        yield return Rsa("resign/fat/over-codesign-with-runtime", () => MacSigners.SignWithCodesign(Lipo(Compile(SmallSource, "exe", "x86_64", "11.0"), Compile(SmallSource, "exe", "arm64", "11.0")), new MachCase("", null!, KeyKind.Rsa3072, HashAlgorithmName.SHA384, "com.fastcodesign.previous", true)));

        // 5) The system's own binaries, which carry Apple's signature that both signers replace
        foreach (string path in SystemFiles())
            yield return Rsa($"system/{Path.GetFileName(path)}", () => File.ReadAllBytes(path));
    }

    private static Requirements Designated(Expr expr)
    {
        Requirements requirements = Requirements.CreateEmpty();
        requirements.Add(RequirementType.Designated, expr);
        return requirements;
    }

    private static MachCase Rsa(string id, Func<byte[]> input) => new MachCase(id, input, KeyKind.Rsa2048, HashAlgorithmName.SHA256);

    /// <summary>A stable sample of /usr/bin: about one in 25 files, chosen by a hash of the name.</summary>
    private static IEnumerable<string> SystemFiles()
    {
        if (!Directory.Exists("/usr/bin"))
            return [];

        return Directory.GetFiles("/usr/bin")
                        .Where(x => !new FileInfo(x).Attributes.HasFlag(FileAttributes.ReparsePoint))
                        .Where(x => SHA256.HashData(Encoding.UTF8.GetBytes(Path.GetFileName(x)))[0] < 256 / 25)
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

    /// <summary>Signs the input ad hoc with codesign, with every kind of metadata that --preserve-metadata keeps, the entitlements in an unusual layout.</summary>
    internal static byte[] PresignedWithMetadata(byte[] input)
    {
        string path = Workspace.NewFile("");
        string dir = Path.GetDirectoryName(path)!;
        string entitlements = Path.Combine(dir, "old.entitlements");
        string constraint = Path.Combine(dir, "old.constraint.plist");
        File.WriteAllText(entitlements, """
                                        <?xml version="1.0" encoding="UTF-8"?>
                                        <plist version="1.0">
                                        <dict>
                                            <key>com.apple.security.cs.allow-jit</key>    <true/>
                                            <key>get-task-allow</key><true/>
                                            <key>list</key><array><string>a</string><integer>5</integer></array>
                                        </dict>
                                        </plist>
                                        """);

        File.WriteAllText(constraint, Constraint.Plist("<key>team-identifier</key><string>ABCDE12345</string>"));
        File.WriteAllBytes(path, input);

        try
        {
            MacTools.RunChecked(MacTools.Codesign, "--sign", "-", "--force", "--identifier", "com.fastcodesign.old", "--options=runtime,kill", "--runtime-version=12.1", "--entitlements", entitlements, "-r=designated => identifier \"com.fastcodesign.old\" or identifier tool or identifier \"com.fastcodesign.new\"", "--launch-constraint-self", constraint, path);
            return File.ReadAllBytes(path);
        }
        finally
        {
            Workspace.Delete(path);
        }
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