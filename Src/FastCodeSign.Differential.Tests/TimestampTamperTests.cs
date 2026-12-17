using System.Runtime.Versioning;
using System.Security.Cryptography;
using Genbox.FastCodeSign.Differential.Tests.Code;
using Genbox.FastCodeSign.Enums;
using Genbox.FastCodeSign.Misc;
using Genbox.FastCodeSign.Models;
using Genbox.FastCodeSign.Native.Authenticode;

namespace Genbox.FastCodeSign.Differential.Tests;

/// <summary>
/// Tampers with the RFC 3161 timestamp of files that FastCodeSign and Windows signed, and requires both verifiers to reach the expected verdict.
/// The signature itself is untouched, so it must stay valid; only the timestamp's status may change.
/// </summary>
[SupportedOSPlatform("windows")]
public class TimestampTamperTests
{
    private static readonly Lazy<Dictionary<string, TimestampedInput>> Inputs = new Lazy<Dictionary<string, TimestampedInput>>(()
        => TimestampTampering.Inputs().ToDictionary(x => x.Name, StringComparer.Ordinal));

    public static bool IsWindows => OperatingSystem.IsWindows();

    public static TheoryData<string, string> Cases
    {
        get
        {
            TheoryData<string, string> data = new TheoryData<string, string>();

            // A placeholder row elsewhere, since a theory without data fails rather than skips
            if (!OperatingSystem.IsWindows())
            {
                data.Add("none", "none");
                return data;
            }

            foreach (string input in Inputs.Value.Keys)
            {
                foreach (TimestampMutation mutation in TimestampTampering.Mutations)
                    data.Add(input, mutation.Name);
            }

            return data;
        }
    }

    [Theory(Skip = "Windows only", SkipUnless = nameof(IsWindows))]
    [MemberData(nameof(Cases))]
    public void TimestampVerdictsMatchExpectation(string input, string mutation)
    {
        TimestampedInput signed = Inputs.Value[input];
        TimestampMutation change = TimestampTampering.Mutations.Single(x => x.Name == mutation);

        // The untampered file must pass both, or the mutation proves nothing
        Assert.True(Signers.WindowsAcceptsIntegrity(signed.Signed, signed.Extension, out WinVerifyTrustResult baseline), $"WinVerifyTrust rejects the untampered file: {baseline}");
        CodeSignVerificationResult before = Signers.VerifyWithFastCodeSign(signed.Signed, signed.Extension, SigningKeys.Get(KeyKind.Rsa2048));
        Assert.True(before.Signers is [{ TimestampStatus: TimestampVerificationStatus.Trusted }], $"FastCodeSign does not trust the untampered timestamp: {string.Join(", ", before.Signers.Select(x => x.TimestampStatus))}");

        byte[] tampered = change.Apply(signed);
        Assert.False(tampered.AsSpan().SequenceEqual(signed.Signed), "The mutation did not change the file.");

        Signers.WindowsAcceptsIntegrity(tampered, signed.Extension, out WinVerifyTrustResult windows);
        string ours;
        bool ok;

        try
        {
            CodeSignVerificationResult result = Signers.VerifyWithFastCodeSign(tampered, signed.Extension, SigningKeys.Get(KeyKind.Rsa2048));
            ours = $"integrity {result.IntegrityStatus}, trust {result.TrustStatus}, timestamp {string.Join(", ", result.Signers.Select(x => x.TimestampStatus))}";
            // A broken timestamp makes the signature invalid, as on Windows; a removed one does not
            SignatureIntegrityStatus integrity = change.Timestamp == TimestampVerificationStatus.Invalid ? SignatureIntegrityStatus.Invalid : SignatureIntegrityStatus.Valid;
            ok = result.IntegrityStatus == integrity && result.TrustStatus == CertificateTrustStatus.Trusted && result.Signers is [{ } only] && only.TimestampStatus == change.Timestamp;
        }
        catch (Exception ex) when (ex is InvalidDataException or InvalidFileException or CryptographicException or ArgumentException or NotSupportedException or InvalidOperationException)
        {
            ours = $"threw {ex.GetType().Name}: {ex.Message}";
            ok = false;
        }

        string verdicts = $"Windows {windows}, FastCodeSign {ours}";
        TestContext.Current.TestOutputHelper?.WriteLine(verdicts);

        if (!change.Windows.Contains(windows))
            ok = false;

        if (!ok)
        {
            string artifacts = Workspace.SaveArtifacts($"timestamp-tamper/{input}/{mutation}", signed.Extension, ("signed", signed.Signed), ("tampered", tampered));
            Assert.Fail($"{input}, {mutation}: expected Windows {string.Join(" or ", change.Windows)} and FastCodeSign a valid, trusted signature with timestamp {change.Timestamp}, but {verdicts}. Files: {artifacts}");
        }
    }
}
