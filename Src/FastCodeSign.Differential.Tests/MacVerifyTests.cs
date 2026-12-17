using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Genbox.FastCodeSign.Differential.Tests.Code;
using Genbox.FastCodeSign.Differential.Tests.Code.Mac;
using Genbox.FastCodeSign.Models;

namespace Genbox.FastCodeSign.Differential.Tests;

/// <summary>
/// Verifies files that FastCodeSign did not sign, and requires its verdict to match codesign --verify --strict: the system's binaries as Apple signed them,
/// with Apple's certificates, several CodeDirectories and arm64e slices, and ad hoc signatures, which have no CMS.
/// </summary>
[SupportedOSPlatform("macos")]
public class MacVerifyTests
{
    public static bool IsMac => MacTools.IsAvailable;

    public static TheoryData<string> AppleSigned => new TheoryData<string>(IsMac ? AppleSignedFiles() : ["none"]);

    public static TheoryData<string> AdHoc => new TheoryData<string>(IsMac ? AdHocInputs.Keys.Order(StringComparer.Ordinal) : ["none"]);

    /// <summary>Apple's signatures are valid and trusted through the system's Apple roots, so FastCodeSign must report success as codesign does.</summary>
    [Theory(Skip = "macOS with the Command Line Tools and passwordless sudo only", SkipUnless = nameof(IsMac))]
    [MemberData(nameof(AppleSigned))]
    public void AppleSignaturesVerify(string path)
    {
        MacKnownDifference observed = MacKnownDifference.None;
        string? failure = VerifyAppleSigned(path, ref observed);
        Assert.True(failure == null, failure);
    }

    /// <summary>Verifies a system file as Apple signed it with both verifiers. Returns why FastCodeSign's verdict is wrong, or null.</summary>
    internal static string? VerifyAppleSigned(string path, ref MacKnownDifference observed)
    {
        byte[] data = File.ReadAllBytes(path);
        if (!MacSigners.CodesignAccepts(data, out string codesignDetail))
            return $"codesign rejects the copied file: {codesignDetail}";

        CodeSignVerificationResult result = CodeSignProvider.FromData(data, null, "file", true).VerifySignature(new CodeSignVerificationOptions { RevocationMode = X509RevocationMode.NoCheck });
        string detail = $"integrity {result.IntegrityStatus}, trust {result.TrustStatus}: {result.Diagnostic}; signers: {string.Join("; ", result.Signers.Select(x => $"{x.Certificate?.Subject} {x.TrustStatus} [{string.Join(", ", x.ChainStatuses.Select(s => s.Status))}] {x.Diagnostic}"))}";
        TestContext.Current.TestOutputHelper?.WriteLine(detail);

        if (result.Success)
            return null;

        // The only problem is that the certificates have expired, which codesign does not consider
        bool expiredOnly = result.IntegrityStatus == SignatureIntegrityStatus.Valid && result.Signers.Count > 0
                           && result.Signers.All(x => x.ChainStatuses.Count > 0 && x.ChainStatuses.All(s => s.Status == X509ChainStatusFlags.NotTimeValid));

        if (expiredOnly)
        {
            observed |= MacKnownDifference.CertificateExpiry;
            if (MacKnownDifferences.IsTolerated(MacKnownDifference.CertificateExpiry))
                return null;
        }

        return $"FastCodeSign does not accept Apple's signature: {detail}";
    }

    /// <summary>
    /// An ad hoc signature has a CodeDirectory but no CMS, so nothing identifies a signer. codesign accepts it; FastCodeSign does not support ad hoc signatures
    /// and must not report one as a successful signature.
    /// </summary>
    [Theory(Skip = "macOS with the Command Line Tools and passwordless sudo only", SkipUnless = nameof(IsMac))]
    [MemberData(nameof(AdHoc))]
    public void AdHocSignaturesAreNotSuccessful(string id)
    {
        byte[] data = AdHocInputs[id]();
        Assert.True(MacSigners.CodesignAccepts(data, out string codesignDetail), $"codesign rejects the ad hoc signature: {codesignDetail}");

        string detail;
        bool success;

        try
        {
            CodeSignVerificationResult result = MacSigners.VerifyWithFastCodeSign(data, SigningKeys.Get(KeyKind.Rsa2048));
            detail = $"integrity {result.IntegrityStatus}, trust {result.TrustStatus}: {result.Diagnostic}";
            success = result.Success;
        }
        catch (Exception ex) when (ex is InvalidDataException or CryptographicException or InvalidOperationException or NotSupportedException)
        {
            detail = $"threw {ex.GetType().Name}: {ex.Message}";
            success = false;
        }

        TestContext.Current.TestOutputHelper?.WriteLine(detail);
        Assert.False(success, $"FastCodeSign reports an ad hoc signature as successful: {detail}");
    }

    private static readonly Dictionary<string, Func<byte[]>> AdHocInputs = new Dictionary<string, Func<byte[]>>(StringComparer.Ordinal)
    {
        ["codesign/x86_64/exe"] = () => SignAdHoc(MachCases.Compile(MachCases.SmallSource, "exe", "x86_64", "11.0")),
        ["codesign/x86_64/dylib"] = () => SignAdHoc(MachCases.Compile(MachCases.SmallSource, "dylib", "x86_64", "11.0")),
        ["codesign/fat/exe"] = () => SignAdHoc(MachCases.Lipo(MachCases.Compile(MachCases.SmallSource, "exe", "x86_64", "11.0"), MachCases.Compile(MachCases.SmallSource, "exe", "arm64", "11.0"))),
        ["linker/arm64/exe"] = () => MachCases.Compile(MachCases.SmallSource, "exe", "arm64", "11.0") // The arm64 linker signs ad hoc
    };

    private static byte[] SignAdHoc(byte[] input)
    {
        string path = Workspace.NewFile("");
        File.WriteAllBytes(path, input);

        try
        {
            MacTools.RunChecked(MacTools.Codesign, "--sign", "-", "--force", path);
            return File.ReadAllBytes(path);
        }
        finally
        {
            Workspace.Delete(path);
        }
    }

    /// <summary>A stable sample of the system's Mach-O files outside the dyld shared cache: about one in ten, chosen by a hash of the path.</summary>
    private static IEnumerable<string> AppleSignedFiles() => ((string[])["/bin", "/sbin", "/usr/bin", "/usr/sbin", "/usr/libexec"])
                                                             .Where(Directory.Exists)
                                                             .SelectMany(Directory.GetFiles)
                                                             .Where(x => !new FileInfo(x).Attributes.HasFlag(FileAttributes.ReparsePoint))
                                                             .Where(x => SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(x))[0] < 256 / 10)
                                                             .Where(IsMachO)
                                                             .Order(StringComparer.Ordinal);

    private static bool IsMachO(string path)
    {
        try
        {
            byte[] header = MachCases.ReadHeader(path);
            return MachLayout.IsFat(header) || header is [0xCF, 0xFA, 0xED, 0xFE, ..] or [0xCE, 0xFA, 0xED, 0xFE, ..];
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or IOException)
        {
            return false;
        }
    }
}
