using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Genbox.FastCodeSign.Misc;
using Genbox.FastCodeSign.Models;

namespace Genbox.FastCodeSign.Differential.Tests.Code.Mac;

/// <summary>Signs one Mach-O case with codesign and with FastCodeSign, compares the outputs and checks that each verifier accepts both.</summary>
[SupportedOSPlatform("macos")]
internal static class MacDifferentialRunner
{
    /// <summary>Runs the case and fails the test on any difference that is not tolerated. Returns the known differences it saw.</summary>
    internal static MacKnownDifference Run(MachCase tc)
    {
        X509Certificate2 certificate = SigningKeys.Get(tc.Key);
        byte[] input = tc.Input();

        byte[]? codesign = null;
        byte[]? ours = null;
        Exception? codesignError = null;
        Exception? oursError = null;

        try
        {
            codesign = MacSigners.SignWithCodesign(input, tc);
        }
        catch (InvalidOperationException ex)
        {
            codesignError = ex;
        }

        try
        {
            ours = MacSigners.SignWithFastCodeSign(input, tc);
        }
        catch (Exception ex) when (ex is InvalidDataException or InvalidFileException or CryptographicException or ArgumentException or NotSupportedException or InvalidOperationException)
        {
            oursError = ex;
        }

        List<string> failures = [];
        MacKnownDifference observed = MacKnownDifference.None;

        if (tc.FastCodeSignRefuses != null)
        {
            if (oursError?.GetType() != tc.FastCodeSignRefuses)
                failures.Add($"FastCodeSign was expected to refuse this input with {tc.FastCodeSignRefuses.Name}, but {(oursError == null ? "it signed it" : "threw " + oursError.GetType().Name + ": " + oursError.Message)}.");
        }
        else if (tc.BothRefuse)
        {
            if (codesignError == null)
                failures.Add("codesign was expected to refuse this input, but it signed it.");

            if (oursError == null)
                failures.Add("FastCodeSign was expected to refuse this input, but it signed it.");
        }
        else if (codesignError != null && oursError != null)
            failures.Add($"Both signers refused the input. codesign: {codesignError.Message}. FastCodeSign: {oursError.GetType().Name}: {oursError.Message}");
        else if (codesignError != null && tc.Key is KeyKind.RsaNoEku or KeyKind.RsaServerAuthEku && codesignError.Message.Contains("no identity found", StringComparison.Ordinal))
        {
            observed |= MacKnownDifference.SignsWithNonCodeSigningCertificate;

            if (!MacKnownDifferences.IsTolerated(MacKnownDifference.SignsWithNonCodeSigningCertificate))
                failures.Add($"codesign finds no identity for the certificate, but FastCodeSign signed with it: {codesignError.Message}");

            // With nothing to compare: codesign rejects the certificate when it verifies too, and FastCodeSign must find the signature intact
            if (MacSigners.CodesignAccepts(ours!, out string oursResult) || !oursResult.Contains("Invalid Extended Key Usage", StringComparison.Ordinal))
                failures.Add($"codesign --verify was expected to reject the certificate's extended key usage in the FastCodeSign signature: {oursResult}");

            CertificateTrustStatus expectedTrust = SigningKeys.IsWrongUsage(tc.Key) ? CertificateTrustStatus.Untrusted : CertificateTrustStatus.Trusted;
            CodeSignVerificationResult own = MacSigners.VerifyWithFastCodeSign(ours!, certificate);
            if (own.IntegrityStatus != SignatureIntegrityStatus.Valid || own.TrustStatus != expectedTrust)
                failures.Add($"FastCodeSign verifies its own signature as integrity {own.IntegrityStatus}, trust {own.TrustStatus}; expected Valid and {expectedTrust}.");
        }
        else if (oursError != null && SigningKeys.GetIntermediates(tc.Key).Length > 0 && oursError.Message == "Unable to build certificate chain")
        {
            observed |= MacKnownDifference.NonAppleIntermediateChain;

            if (!MacKnownDifferences.IsTolerated(MacKnownDifference.NonAppleIntermediateChain))
                failures.Add($"FastCodeSign cannot build the chain through the intermediate, but codesign signed it: {oursError.Message}");
        }
        else if (codesignError != null)
            failures.Add($"codesign refused the input, but FastCodeSign signed it: {codesignError.Message}");
        else if (oursError != null)
            failures.Add($"FastCodeSign refused the input, but codesign signed it: {oursError.GetType().Name}: {oursError.Message}");
        else
        {
            failures.AddRange(MachComparer.Compare(codesign!, ours!, tc, ref observed));
            CrossVerify(failures, codesign!, ours!, certificate, tc);
        }

        if (failures.Count > 0)
        {
            string artifacts = Workspace.SaveArtifacts($"mac/{tc.Id}", "", ("input", input), ("codesign", codesign), ("fastcodesign", ours));
            Assert.Fail($"{tc.Id}:\n  - {string.Join("\n  - ", failures)}\nFiles: {artifacts}");
        }

        return observed;
    }

    private static void CrossVerify(List<string> failures, byte[] codesign, byte[] ours, X509Certificate2 certificate, MachCase tc)
    {
        KeyKind key = tc.Key;
        // A certificate that is not valid for code signing, or has expired, leaves the signature intact but untrusted to FastCodeSign
        CertificateTrustStatus expectedTrust = SigningKeys.IsWrongUsage(key) || SigningKeys.IsExpired(key) ? CertificateTrustStatus.Untrusted : CertificateTrustStatus.Trusted;

        if (!MacSigners.CodesignAccepts(ours, out string oursResult))
            failures.Add($"codesign --verify rejects the FastCodeSign signature: {oursResult}");

        if (!MacSigners.CodesignAccepts(codesign, out string codesignResult))
            failures.Add($"codesign --verify rejects its own signature ({codesignResult}); the harness or the input is broken.");

        try
        {
            CodeSignVerificationResult verification = MacSigners.VerifyWithFastCodeSign(codesign, certificate, tc.Timestamp);
            if (verification.IntegrityStatus != SignatureIntegrityStatus.Valid || verification.TrustStatus != expectedTrust)
                failures.Add($"FastCodeSign does not verify the codesign signature: integrity {verification.IntegrityStatus}, trust {verification.TrustStatus}. {verification.Diagnostic}");

            CodeSignVerificationResult own = MacSigners.VerifyWithFastCodeSign(ours, certificate, tc.Timestamp);
            if (own.IntegrityStatus != SignatureIntegrityStatus.Valid || own.TrustStatus != expectedTrust)
                failures.Add($"FastCodeSign does not verify its own signature: integrity {own.IntegrityStatus}, trust {own.TrustStatus}. {own.Diagnostic}");
        }
        catch (Exception ex) when (ex is InvalidDataException or InvalidFileException or CryptographicException or ArgumentException or NotSupportedException or InvalidOperationException)
        {
            failures.Add($"FastCodeSign throws when verifying: {ex.GetType().Name}: {ex.Message}");
        }
    }
}
