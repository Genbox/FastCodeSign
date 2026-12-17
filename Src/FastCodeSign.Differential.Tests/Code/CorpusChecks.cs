using System.Runtime.Versioning;
using System.Security.Cryptography;
using Genbox.FastCodeSign.Misc;
using Genbox.FastCodeSign.Models;
using Genbox.FastCodeSign.Native.Authenticode;

namespace Genbox.FastCodeSign.Differential.Tests.Code;

// The checks every corpus runs: FastCodeSign must judge the existing signatures as WinVerifyTrust does, and sign and timestamp the files as SignerSignEx3 and
// SignerTimeStampEx3 do, which is what signtool sign and signtool timestamp call
[SupportedOSPlatform("windows")]
internal static class CorpusChecks
{
    internal static void ExistingSignatureIsJudgedLikeWindows(Corpus corpus, string id)
    {
        byte[] input = corpus.Read(id);

        Verdict windows = WindowsVerdict(input, corpus.Extension, out string windowsDetail);
        Verdict ours = FastCodeSignVerdict(input, corpus.Extension, out string oursDetail);

        Assert.True(windows == ours, $"{id}: WinVerifyTrust says {windows} ({windowsDetail}), FastCodeSign says {ours} ({oursDetail}).");
    }

    internal static void SignsLikeWindows(Corpus corpus, string id, FileFormat format)
        => DifferentialRunner.Run(new SigningCase(corpus.Extension.TrimStart('.') + "/corpus/" + id, corpus.Extension, () => corpus.Read(id), KeyKind.Rsa2048, HashAlgorithmName.SHA256), format);

    // Timestamping writes the existing signature again, whoever made it, so the files must come out the same (as compareFiles decides) and the signature must
    // stay as valid as it was
    internal static void TimestampsLikeWindows(Corpus corpus, string id, Action<byte[], byte[], List<string>> compareFiles)
    {
        string extension = corpus.Extension;
        byte[] input = corpus.Read(id);
        Verdict before = WindowsVerdict(input, extension, out string beforeDetail);
        if (before != Verdict.Intact)
            Assert.Skip($"Only files with an intact signature are timestamped. WinVerifyTrust says {before} ({beforeDetail}).");

        byte[]? windows = null;
        byte[]? ours = null;
        Exception? windowsError = null;
        Exception? oursError = null;

        try
        {
            windows = Signers.TimestampWithWindows(input, extension, HashAlgorithmName.SHA256, 0);
        }
        catch (InvalidOperationException ex)
        {
            windowsError = ex;
        }

        try
        {
            ours = Signers.TimestampWithFastCodeSign(input, extension, HashAlgorithmName.SHA256, 0);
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
            compareFiles(windows!, ours!, failures);

            // Windows does not trust the test timestamp authority, so a file whose signer it trusts fails with TRUST_E_TIME_STAMP. It must fail the same way for
            // both files, and the signature itself must hold.
            Signers.WindowsAcceptsIntegrity(windows!, extension, out WinVerifyTrustResult windowsOwn);
            Signers.WindowsAcceptsIntegrity(ours!, extension, out WinVerifyTrustResult windowsOurs);

            if (windowsOwn != windowsOurs)
                failures.Add($"WinVerifyTrust returns {windowsOwn} for the Windows timestamp, but {windowsOurs} for the FastCodeSign timestamp.");

            if (windowsOurs is WinVerifyTrustResult.TRUST_E_BAD_DIGEST or WinVerifyTrustResult.TRUST_E_NOSIGNATURE or WinVerifyTrustResult.TRUST_E_SUBJECT_FORM_UNKNOWN or WinVerifyTrustResult.TRUST_E_CERT_SIGNATURE)
                failures.Add($"WinVerifyTrust returns {windowsOurs} for the FastCodeSign timestamp.");

            foreach ((string name, byte[] data) in (ReadOnlySpan<(string, byte[])>)[("the Windows timestamp", windows!), ("the FastCodeSign timestamp", ours!)])
            {
                if (FastCodeSignVerdict(data, extension, out string detail) is not Verdict.Intact and var verdict)
                    failures.Add($"FastCodeSign says {verdict} for {name} ({detail}).");
            }
        }

        if (failures.Count == 0)
            return;

        string artifacts = Workspace.SaveArtifacts(extension.TrimStart('.') + "/corpus-timestamp/" + id, extension, ("input", input), ("windows", windows), ("fastcodesign", ours));
        Assert.Fail($"{id}:{Environment.NewLine}- {string.Join(Environment.NewLine + "- ", failures)}{Environment.NewLine}Files: {artifacts}");
    }

    // What the signature says about the file, apart from whether its certificates are trusted, valid now or revoked
    private static Verdict WindowsVerdict(byte[] data, string extension, out string detail)
    {
        Signers.WindowsAcceptsIntegrity(data, extension, out WinVerifyTrustResult result);
        detail = result.ToString();

        return result switch
        {
            WinVerifyTrustResult.TRUST_E_NOSIGNATURE or WinVerifyTrustResult.TRUST_E_SUBJECT_FORM_UNKNOWN => Verdict.NotSigned,
            WinVerifyTrustResult.TRUST_E_BAD_DIGEST or WinVerifyTrustResult.TRUST_E_CERT_SIGNATURE or WinVerifyTrustResult.TRUST_E_NO_SIGNER_CERT or WinVerifyTrustResult.TRUST_E_TIME_STAMP or WinVerifyTrustResult.TRUST_E_COUNTER_SIGNER => Verdict.Broken,
            _ => Verdict.Intact
        };
    }

    private static Verdict FastCodeSignVerdict(byte[] data, string extension, out string detail)
    {
        try
        {
            CodeSignVerificationResult result = Signers.VerifyWithFastCodeSign(data, extension, SigningKeys.Get(KeyKind.Rsa2048));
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