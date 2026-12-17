using System.Runtime.Versioning;
using System.Security.Cryptography;
using Genbox.FastCodeSign.Differential.Tests.Code;
using Genbox.FastCodeSign.Misc;
using Genbox.FastCodeSign.Models;
using Genbox.FastCodeSign.Native.Authenticode;

namespace Genbox.FastCodeSign.Differential.Tests;

// Real installer files (see MsiCorpus): FastCodeSign must judge their signatures as WinVerifyTrust does, and sign and timestamp them as SignerSignEx3 and
// SignerTimeStampEx3 do, which is what signtool sign and signtool timestamp call
[SupportedOSPlatform("windows")]
public class MsiCorpusTests
{
    private const string Extension = ".msi";

    public static bool IsAvailable => OperatingSystem.IsWindows() && MsiCorpus.IsAvailable;

    public static TheoryData<string> Cases => new TheoryData<string>(IsAvailable ? MsiCorpus.Ids : ["none"]);

    [Theory(Skip = "Needs Windows and installer files in the corpus folder", SkipUnless = nameof(IsAvailable))]
    [MemberData(nameof(Cases))]
    public void ExistingSignatureIsJudgedLikeWindows(string id)
    {
        byte[] input = MsiCorpus.Read(id);

        Verdict windows = WindowsVerdict(input, out string windowsDetail);
        Verdict ours = FastCodeSignVerdict(input, out string oursDetail);

        Assert.True(windows == ours, $"{id}: WinVerifyTrust says {windows} ({windowsDetail}), FastCodeSign says {ours} ({oursDetail}).");
    }

    [Theory(Skip = "Needs Windows and installer files in the corpus folder", SkipUnless = nameof(IsAvailable))]
    [MemberData(nameof(Cases))]
    public void SignsLikeWindows(string id)
        => DifferentialRunner.Run(new SigningCase("msi/corpus/" + id, Extension, () => MsiCorpus.Read(id), KeyKind.Rsa2048, HashAlgorithmName.SHA256), FileFormat.Msi);

    // Timestamping writes the existing signature again, whoever made it and whether or not it covers the MsiDigitalSignatureEx stream, so the streams must come out
    // the same and the signature must stay as valid as it was
    [Theory(Skip = "Needs Windows and installer files in the corpus folder", SkipUnless = nameof(IsAvailable))]
    [MemberData(nameof(Cases))]
    public void TimestampsLikeWindows(string id)
    {
        byte[] input = MsiCorpus.Read(id);
        Verdict before = WindowsVerdict(input, out string beforeDetail);
        if (before != Verdict.Intact)
            Assert.Skip($"Only files with an intact signature are timestamped. WinVerifyTrust says {before} ({beforeDetail}).");

        byte[]? windows = null;
        byte[]? ours = null;
        Exception? windowsError = null;
        Exception? oursError = null;

        try
        {
            windows = Signers.TimestampWithWindows(input, Extension, HashAlgorithmName.SHA256, 0);
        }
        catch (InvalidOperationException ex)
        {
            windowsError = ex;
        }

        try
        {
            ours = Signers.TimestampWithFastCodeSign(input, Extension, HashAlgorithmName.SHA256, 0);
        }
        catch (Exception ex) when (ex is InvalidDataException or InvalidFileException or CryptographicException or ArgumentException or NotSupportedException or InvalidOperationException)
        {
            oursError = ex;
        }

        List<string> failures = [];

        if (windowsError != null || oursError != null)
        {
            if (windowsError == null || oursError == null)
                failures.Add($"Only one side refused to timestamp. Windows: {windowsError?.Message ?? "timestamped"}. FastCodeSign: {(oursError == null ? "timestamped" : oursError.GetType().Name + ": " + oursError.Message)}.");
        }
        else
        {
            CompareEntries(windows!, ours!, failures);

            // Windows does not trust the test timestamp authority, so a file whose signer it trusts fails with TRUST_E_TIME_STAMP. It must fail the same way for
            // both files, and the signature itself must hold.
            Signers.WindowsAcceptsIntegrity(windows!, Extension, out WinVerifyTrustResult windowsOwn);
            Signers.WindowsAcceptsIntegrity(ours!, Extension, out WinVerifyTrustResult windowsOurs);

            if (windowsOwn != windowsOurs)
                failures.Add($"WinVerifyTrust returns {windowsOwn} for the Windows timestamp, but {windowsOurs} for the FastCodeSign timestamp.");

            if (windowsOurs is WinVerifyTrustResult.TRUST_E_BAD_DIGEST or WinVerifyTrustResult.TRUST_E_NOSIGNATURE or WinVerifyTrustResult.TRUST_E_SUBJECT_FORM_UNKNOWN or WinVerifyTrustResult.TRUST_E_CERT_SIGNATURE)
                failures.Add($"WinVerifyTrust returns {windowsOurs} for the FastCodeSign timestamp.");

            foreach ((string name, byte[] data) in (ReadOnlySpan<(string, byte[])>)[("the Windows timestamp", windows!), ("the FastCodeSign timestamp", ours!)])
            {
                if (FastCodeSignVerdict(data, out string detail) is not Verdict.Intact and var verdict)
                    failures.Add($"FastCodeSign says {verdict} for {name} ({detail}).");
            }
        }

        if (failures.Count == 0)
            return;

        string artifacts = Workspace.SaveArtifacts("msi/corpus-timestamp/" + id, Extension, ("input", input), ("windows", windows), ("fastcodesign", ours));
        Assert.Fail($"{id}:{Environment.NewLine}- {string.Join(Environment.NewLine + "- ", failures)}{Environment.NewLine}Files: {artifacts}");
    }

    // An edit signs nothing new, and the test timestamp authority answers equal requests with equal tokens, so every stream must be the same
    private static void CompareEntries(byte[] windows, byte[] ours, List<string> failures)
    {
        IReadOnlyList<CompoundFileEntry> w = ReadEntries(windows);
        IReadOnlyList<CompoundFileEntry> o = ReadEntries(ours);

        static string Name(CompoundFileEntry entry) => entry.Path.Replace("\u0005", "\\5", StringComparison.Ordinal);

        if (!w.Select(x => x.Path).SequenceEqual(o.Select(x => x.Path), StringComparer.Ordinal))
        {
            failures.Add($"The installer entries differ: Windows [{string.Join(", ", w.Select(Name))}], FastCodeSign [{string.Join(", ", o.Select(Name))}].");
            return;
        }

        for (int i = 0; i < w.Count; i++)
        {
            if (w[i].IsStorage != o[i].IsStorage || w[i].Clsid != o[i].Clsid)
                failures.Add($"The installer entry {Name(w[i])} differs in type or class.");
            else if (!w[i].Data.AsSpan().SequenceEqual(o[i].Data))
                failures.Add($"The installer stream {Name(w[i])} differs (Windows {w[i].Data.Length} bytes, FastCodeSign {o[i].Data.Length}).");
        }
    }

    private static IReadOnlyList<CompoundFileEntry> ReadEntries(byte[] data)
    {
        string path = Workspace.NewFile(Extension);
        try
        {
            File.WriteAllBytes(path, data);
            return CompoundFileReader.Read(path);
        }
        finally
        {
            Workspace.Delete(path);
        }
    }

    // What the signature says about the file, apart from whether its certificates are trusted, valid now or revoked
    private static Verdict WindowsVerdict(byte[] data, out string detail)
    {
        Signers.WindowsAcceptsIntegrity(data, Extension, out WinVerifyTrustResult result);
        detail = result.ToString();

        return result switch
        {
            WinVerifyTrustResult.TRUST_E_NOSIGNATURE or WinVerifyTrustResult.TRUST_E_SUBJECT_FORM_UNKNOWN => Verdict.NotSigned,
            WinVerifyTrustResult.TRUST_E_BAD_DIGEST or WinVerifyTrustResult.TRUST_E_CERT_SIGNATURE or WinVerifyTrustResult.TRUST_E_NO_SIGNER_CERT or WinVerifyTrustResult.TRUST_E_TIME_STAMP or WinVerifyTrustResult.TRUST_E_COUNTER_SIGNER => Verdict.Broken,
            _ => Verdict.Intact
        };
    }

    private static Verdict FastCodeSignVerdict(byte[] data, out string detail)
    {
        try
        {
            CodeSignVerificationResult result = Signers.VerifyWithFastCodeSign(data, Extension, SigningKeys.Get(KeyKind.Rsa2048));
            detail = $"{result.IntegrityStatus} {result.Diagnostic}".Trim();

            return result.IntegrityStatus switch
            {
                SignatureIntegrityStatus.NotSigned => Verdict.NotSigned,
                SignatureIntegrityStatus.Valid => Verdict.Intact,
                _ => Verdict.Broken
            };
        }
        catch (Exception ex) when (ex is InvalidDataException or InvalidFileException or CryptographicException or ArgumentException or NotSupportedException or InvalidOperationException)
        {
            detail = $"threw {ex.GetType().Name}: {ex.Message}";
            return Verdict.Broken;
        }
    }

    private enum Verdict
    {
        NotSigned,
        Broken,
        Intact
    }
}