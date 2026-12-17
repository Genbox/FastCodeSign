using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;
using Genbox.FastCodeSign.Differential.Tests.Code;
using Genbox.FastCodeSign.Enums;
using Genbox.FastCodeSign.Misc;
using Genbox.FastCodeSign.Models;
using Genbox.FastCodeSign.Native.Authenticode;
using Genbox.FastCodeSign.Native.Authenticode.Internal.Enums;

namespace Genbox.FastCodeSign.Differential.Tests;

/// <summary>
/// Signatures that FastCodeSign must verify as WinVerifyTrust does: nested signatures (signtool /as), and two it cannot write: legacy Authenticode
/// timestamps (signtool /t) and timestamped signatures whose certificate has since expired.
/// </summary>
[SupportedOSPlatform("windows")]
public class PeVerifyTests
{
    // SPC_NESTED_SIGNATURE_OBJID: the unsigned attribute that holds a nested signature as a whole SignedData
    private const string NestedSignatureOid = "1.3.6.1.4.1.311.2.4.1";

    public static bool IsWindows => OperatingSystem.IsWindows();

    [Theory(Skip = "Windows only", SkipUnless = nameof(IsWindows))]
    [InlineData("dll")]
    [InlineData("exe")]
    public void NestedSignaturesAreJudgedLikeWindows(string kind)
    {
        string ext = "." + kind;
        byte[] signed = Signers.SignWithWindows(PeCases.Fixture(kind), ext, SigningKeys.Get(KeyKind.Rsa2048), HashAlgorithmName.SHA256);
        byte[] nested = Signers.SignWithWindows(signed, ext, SigningKeys.Get(KeyKind.Rsa3072), HashAlgorithmName.SHA384, append: true);

        SignerInfo primary = ReadSigner(nested);
        AsnEncodedData attribute = Assert.Single(primary.UnsignedAttributes.Cast<CryptographicAttributeObject>(), x => x.Oid.Value == NestedSignatureOid).Values[0];
        SignedCms inner = new SignedCms();
        inner.Decode(attribute.RawData);

        List<string> failures = [];
        Judge(failures, "nested", nested, ext, true, true);
        Judge(failures, "nested signature value flipped", Flip(nested, inner.SignerInfos[0].GetSignature()), ext, null, null);
        Assert.True(failures.Count == 0, string.Join('\n', failures));
    }

    /// <summary>A legacy Authenticode timestamp (signtool /t) is a PKCS #9 countersignature (1.2.840.113549.1.9.6), which FastCodeSign must check as Windows does.</summary>
    [Theory(Skip = "Windows only", SkipUnless = nameof(IsWindows))]
    [InlineData("dll")]
    [InlineData("exe")]
    public void LegacyTimestampsAreJudgedLikeWindows(string kind)
    {
        string ext = "." + kind;
        byte[] signed = Signers.SignWithWindows(PeCases.Fixture(kind), ext, SigningKeys.Get(KeyKind.Rsa2048), HashAlgorithmName.SHA256, HashAlgorithmName.SHA256, timestampType: TimeStampType.Authenticode);
        SignerInfo counterSigner = Assert.Single(ReadSigner(signed).CounterSignerInfos.Cast<SignerInfo>());

        List<string> failures = [];
        Judge(failures, "legacy timestamp", signed, ext, true, true);
        Judge(failures, "legacy timestamp countersignature flipped", Flip(signed, counterSigner.GetSignature()), ext, null, null);
        Assert.True(failures.Count == 0, string.Join('\n', failures));
    }

    /// <summary>
    /// Signs with a certificate that expires seconds later, with and without timestamps, and verifies after it expired. A timestamp from while the certificate was
    /// valid keeps the signature valid. Without one, FastCodeSign must not trust it. WinVerifyTrust reports CERT_E_UNTRUSTEDROOT rather than CERT_E_EXPIRED for a
    /// self-signed certificate that expired moments ago, so for those it must only give both signers' files the same verdict.
    /// </summary>
    [Fact(Skip = "Windows only", SkipUnless = nameof(IsWindows))]
    public async Task ExpiredCertificatesAreJudgedLikeWindows()
    {
        // The certificate must be valid at the authority's time, which is when it started, and still valid while both sign
        DateTimeOffset notAfter = DateTimeOffset.UtcNow.AddSeconds(15);
        using X509Certificate2 certificate = SigningKeys.CreateShortLived(TimestampAuthority.Instance.Time.AddMinutes(-1), notAfter);
        byte[] input = PeCases.Fixture("exe");

        (string Name, byte[] Data, bool Timestamped)[] files =
        [
            ("Windows, RFC 3161 timestamp", Signers.SignWithWindows(input, ".exe", certificate, HashAlgorithmName.SHA256, HashAlgorithmName.SHA256), true),
            ("Windows, Authenticode timestamp", Signers.SignWithWindows(input, ".exe", certificate, HashAlgorithmName.SHA256, HashAlgorithmName.SHA256, timestampType: TimeStampType.Authenticode), true),
            ("FastCodeSign, RFC 3161 timestamp", Signers.SignWithFastCodeSign(input, ".exe", certificate, HashAlgorithmName.SHA256, HashAlgorithmName.SHA256), true),
            ("Windows, no timestamp", Signers.SignWithWindows(input, ".exe", certificate, HashAlgorithmName.SHA256), false),
            ("FastCodeSign, no timestamp", Signers.SignWithFastCodeSign(input, ".exe", certificate, HashAlgorithmName.SHA256), false)
        ];

        Assert.True(DateTimeOffset.UtcNow < notAfter.AddSeconds(-1), "Signing took so long that the certificate expired before it was checked while valid.");
        List<string> failures = [];

        foreach ((string name, byte[] data, bool _) in files)
            Expect(failures, $"{name}, before expiry", data, certificate, [WinVerifyTrustResult.SUCCESS, WinVerifyTrustResult.CERT_E_UNTRUSTEDROOT], true);

        // X.509 times have whole seconds
        TimeSpan wait = notAfter - DateTimeOffset.UtcNow + TimeSpan.FromSeconds(2);
        if (wait > TimeSpan.Zero)
            await Task.Delay(wait, TestContext.Current.CancellationToken);

        HashSet<WinVerifyTrustResult> untimestamped = [];

        foreach ((string name, byte[] data, bool timestamped) in files)
        {
            WinVerifyTrustResult result = timestamped
                ? Expect(failures, $"{name}, after expiry", data, certificate, [WinVerifyTrustResult.SUCCESS, WinVerifyTrustResult.CERT_E_UNTRUSTEDROOT], true)
                : Expect(failures, $"{name}, after expiry", data, certificate, [WinVerifyTrustResult.CERT_E_EXPIRED, WinVerifyTrustResult.CERT_E_UNTRUSTEDROOT], false);

            if (!timestamped)
                untimestamped.Add(result);
        }

        if (untimestamped.Count > 1)
            failures.Add($"WinVerifyTrust gives the untimestamped files different results: {string.Join(", ", untimestamped)}");

        Assert.True(failures.Count == 0, string.Join('\n', failures));
    }

    /// <summary>Requires WinVerifyTrust's result to be one of <paramref name="windows" />, FastCodeSign's integrity to be valid, and its trust to be as given.</summary>
    /// <summary>
    /// <see cref="CodeSignVerificationOptions.SignatureIndex" /> verifies one signature alone, as signtool verify /ds and WinVerifyTrust with WSS_VERIFY_SPECIFIC
    /// do: the same signer at each index, the same verdict when another signature is broken, and no signature past the last.
    /// </summary>
    [Theory(Skip = "Windows only", SkipUnless = nameof(IsWindows))]
    [InlineData("dll")]
    [InlineData("exe")]
    public void ChosenSignaturesAreVerifiedLikeWindows(string kind)
    {
        string ext = "." + kind;
        byte[] signed = Signers.SignWithWindows(PeCases.Fixture(kind), ext, SigningKeys.Get(KeyKind.Rsa2048), HashAlgorithmName.SHA256, HashAlgorithmName.SHA256);
        signed = Signers.SignWithWindows(signed, ext, SigningKeys.Get(KeyKind.Rsa3072), HashAlgorithmName.SHA384, append: true);
        signed = Signers.SignWithWindows(signed, ext, SigningKeys.Get(KeyKind.EcdsaP256), HashAlgorithmName.SHA256, HashAlgorithmName.SHA384, append: true);

        SignedCms rsa3072 = ReadNested(signed).Single(x => x.SignerInfos[0].Certificate!.Subject.Contains("Rsa3072", StringComparison.Ordinal));
        byte[] broken = Flip(signed, rsa3072.SignerInfos[0].GetSignature());

        List<string> failures = [];
        CompareChosen(failures, "three signatures", signed, ext);
        CompareChosen(failures, "a nested signature value flipped", broken, ext);
        CompareChosen(failures, "one signature", Signers.SignWithWindows(PeCases.Fixture(kind), ext, SigningKeys.Get(KeyKind.Rsa2048), HashAlgorithmName.SHA256), ext);
        Assert.True(failures.Count == 0, string.Join('\n', failures));
    }

    private static void CompareChosen(List<string> failures, string name, byte[] data, string ext)
    {
        string path = Workspace.NewFile(ext);
        File.WriteAllBytes(path, data);

        try
        {
            for (int index = 0; index <= 4; index++)
            {
                WinVerifyTrustResult windows = AuthenticodeVerifier.VerifyFileSignature(path, (uint)index, out byte[]? windowsCertificate, out _);
                CodeSignVerificationResult ours = CodeSignProvider.FromData(data.ToArray(), null, "file" + ext).VerifySignature(new CodeSignVerificationOptions
                {
                    TrustMode = X509ChainTrustMode.CustomRootTrust,
                    CustomTrustRoots = [.. SigningCase.KeyMatrix.Select(x => SigningKeys.GetRoot(x.Key)).Distinct(), TimestampAuthority.Instance.Certificate],
                    RevocationMode = X509RevocationMode.NoCheck,
                    SignatureIndex = index
                });

                bool windowsAccepts = windows is WinVerifyTrustResult.SUCCESS or WinVerifyTrustResult.CERT_E_UNTRUSTEDROOT;
                string verdicts = $"{name}, index {index}: WinVerifyTrust {windows}, FastCodeSign integrity {ours.IntegrityStatus}, trust {ours.TrustStatus}, {ours.Diagnostic}";

                if (windowsAccepts != ours.Success)
                    failures.Add("Different verdicts: " + verdicts);
                // WinVerifyTrust also reports a nested signature that does not verify as TRUST_E_NOSIGNATURE, which FastCodeSign reports as Invalid
                else if (ours.IntegrityStatus == SignatureIntegrityStatus.NotSigned && windows != WinVerifyTrustResult.TRUST_E_NOSIGNATURE)
                    failures.Add("Different missing signature: " + verdicts);
                else if (windowsAccepts && (ours.Signers.Count != 1 || !ours.Signers[0].Certificate!.RawData.AsSpan().SequenceEqual(windowsCertificate)))
                    failures.Add($"Different signer ({string.Join(", ", ours.Signers.Select(x => x.Certificate?.Subject))}): " + verdicts);
            }
        }
        finally
        {
            Workspace.Delete(path);
        }
    }

    private static IEnumerable<SignedCms> ReadNested(byte[] data)
    {
        foreach (AsnEncodedData value in ReadSigner(data).UnsignedAttributes.Cast<CryptographicAttributeObject>().Where(x => x.Oid.Value == NestedSignatureOid).SelectMany(x => x.Values.Cast<AsnEncodedData>()))
        {
            SignedCms cms = new SignedCms();
            cms.Decode(value.RawData);
            yield return cms;
        }
    }

    private static WinVerifyTrustResult Expect(List<string> failures, string name, byte[] data, X509Certificate2 certificate, WinVerifyTrustResult[] windows, bool trusted)
    {
        Signers.WindowsAcceptsIntegrity(data, ".exe", out WinVerifyTrustResult windowsResult);
        CodeSignVerificationResult ours = Verify(data, certificate);

        if (!windows.Contains(windowsResult))
            failures.Add($"{name}: WinVerifyTrust gives {windowsResult}, expected {string.Join(" or ", windows)}");

        if (ours.IntegrityStatus != SignatureIntegrityStatus.Valid)
            failures.Add($"{name}: FastCodeSign's integrity is {ours.IntegrityStatus} ({ours.Diagnostic})");

        if ((ours.TrustStatus == CertificateTrustStatus.Trusted) != trusted)
            failures.Add($"{name}: FastCodeSign's trust is {ours.TrustStatus} ({ours.Diagnostic}), expected {(trusted ? "trusted" : "not trusted")}; WinVerifyTrust gives {windowsResult}");

        return windowsResult;
    }

    private static CodeSignVerificationResult Verify(byte[] data, X509Certificate2 certificate)
        => CodeSignProvider.FromData(data.ToArray(), null, "file.exe").VerifySignature(new CodeSignVerificationOptions
        {
            TrustMode = X509ChainTrustMode.CustomRootTrust,
            CustomTrustRoots = [certificate, TimestampAuthority.Instance.Certificate],
            RevocationMode = X509RevocationMode.NoCheck
        });

    /// <summary>Adds a failure when a verifier's verdict is not the expected one (null: the verdicts must only agree).</summary>
    private static void Judge(List<string> failures, string name, byte[] data, string ext, bool? windowsAccepts, bool? oursAccepts)
    {
        (bool windows, bool ours, string verdicts) = Verdicts(data, ext, SigningKeys.Get(KeyKind.Rsa2048));

        if ((windowsAccepts ?? ours) != windows || (oursAccepts ?? windows) != ours)
            failures.Add($"{name}: {verdicts}");
    }

    private static (bool Windows, bool Ours, string Verdicts) Verdicts(byte[] data, string ext, X509Certificate2 certificate)
    {
        bool windows = Signers.WindowsAcceptsIntegrity(data, ext, out WinVerifyTrustResult windowsResult);
        bool ours = Signers.FastCodeSignAcceptsIntegrity(data, ext, certificate, out string detail);
        return (windows, ours, $"Windows {(windows ? "accepts" : "rejects")} ({windowsResult}), FastCodeSign {(ours ? "accepts" : "rejects")} ({detail})");
    }

    private static SignerInfo ReadSigner(byte[] data)
    {
        SignedCms cms = new SignedCms();
        cms.Decode(PeLayout.Read(data).GetFirstCms(data));
        return cms.SignerInfos[0];
    }

    /// <summary>Flips a byte in the middle of a value that occurs exactly once in the file.</summary>
    private static byte[] Flip(byte[] data, byte[] value)
    {
        int at = data.AsSpan().IndexOf(value);
        Assert.True(at >= 0 && data.AsSpan(at + 1).IndexOf(value) < 0, "The value is not found exactly once in the file.");

        byte[] copy = data.ToArray();
        copy[at + (value.Length / 2)] ^= 0x01;
        return copy;
    }
}
