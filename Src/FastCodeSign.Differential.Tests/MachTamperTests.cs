using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Genbox.FastCodeSign.Differential.Tests.Code;
using Genbox.FastCodeSign.Differential.Tests.Code.Mac;
using Genbox.FastCodeSign.Misc;
using Genbox.FastCodeSign.Models;

namespace Genbox.FastCodeSign.Differential.Tests;

/// <summary>
/// Tampers with Mach-O files that codesign and FastCodeSign signed, and requires FastCodeSign's verdict (a valid and trusted signature) to match codesign --verify --strict.
/// </summary>
[SupportedOSPlatform("macos")]
public class MachTamperTests
{
    private static readonly Lazy<Dictionary<string, MachTamperInput>> Inputs = new Lazy<Dictionary<string, MachTamperInput>>(()
        => MacTampering.Inputs().ToDictionary(x => x.Name, StringComparer.Ordinal));

    public static bool IsMac => MacTools.IsAvailable;

    public static TheoryData<string, string> Cases
    {
        get
        {
            TheoryData<string, string> data = new TheoryData<string, string>();

            if (!IsMac)
            {
                data.Add("none", "none");
                return data;
            }

            foreach (MachTamperInput input in Inputs.Value.Values)
            {
                foreach (MachMutation mutation in MacTampering.Mutations.Where(x => (!x.NeedsEntitlements || input.HasEntitlements) && (!x.NeedsAlternate || input.HasAlternate) && (!x.NeedsFat || MachLayout.IsFat(input.Signed))))
                    data.Add(input.Name, mutation.Name);
            }

            return data;
        }
    }

    [Theory(Skip = "macOS with the Command Line Tools and passwordless sudo only", SkipUnless = nameof(IsMac))]
    [MemberData(nameof(Cases))]
    public void VerdictsMatchCodesign(string input, string mutation)
    {
        MachTamperInput signed = Inputs.Value[input];
        MachMutation change = MacTampering.Mutations.Single(x => x.Name == mutation);
        X509Certificate2 key = SigningKeys.Get(KeyKind.Rsa2048);

        // The untampered file must pass both, or the mutation proves nothing
        Assert.True(MacSigners.CodesignAccepts(signed.Signed, out string baseline), $"codesign rejects the untampered file: {baseline}");
        Assert.True(FastCodeSignAccepts(signed.Signed, key, out string baselineDetail), $"FastCodeSign rejects the untampered file: {baselineDetail}");

        byte[] tampered = change.Apply(signed.Signed.ToArray());
        Assert.False(tampered.AsSpan().SequenceEqual(signed.Signed), "The mutation did not change the file.");

        bool codesign = MacSigners.CodesignAccepts(tampered, out string codesignDetail);
        bool ours = FastCodeSignAccepts(tampered, key, out string oursDetail);

        string verdicts = $"codesign {(codesign ? "accepts" : "rejects")} ({codesignDetail.ReplaceLineEndings(" ")}), FastCodeSign {(ours ? "accepts" : "rejects")} ({oursDetail})";
        TestContext.Current.TestOutputHelper?.WriteLine(verdicts);

        bool ok = change.Expectation switch
        {
            Expectation.BothReject => !codesign && !ours,
            Expectation.BothAccept => codesign && ours,
            Expectation.Agree => codesign == ours,
            Expectation.FastCodeSignRejects => !ours,
            _ => false
        };

        if (!ok && !codesign && ours && change.Known != MacKnownDifference.None && MacKnownDifferences.IsTolerated(change.Known))
        {
            TestContext.Current.TestOutputHelper?.WriteLine($"Tolerated known difference: {change.Known}");
            return;
        }

        if (!ok)
        {
            string artifacts = Workspace.SaveArtifacts($"mac-tamper/{input}/{mutation}", "", ("signed", signed.Signed), ("tampered", tampered));
            Assert.Fail($"{input}, {mutation}: expected {change.Expectation}, but {verdicts}. Files: {artifacts}");
        }
    }

    private static bool FastCodeSignAccepts(byte[] data, X509Certificate2 key, out string detail)
    {
        try
        {
            CodeSignVerificationResult result = MacSigners.VerifyWithFastCodeSign(data, key);
            detail = $"integrity {result.IntegrityStatus}, trust {result.TrustStatus} {result.Diagnostic}".Trim();
            return result.Success; // codesign --verify checks the designated requirement, which names the certificate, so trust is part of the verdict
        }
        catch (Exception ex) when (ex is InvalidDataException or InvalidFileException or CryptographicException or ArgumentException or NotSupportedException or InvalidOperationException)
        {
            detail = $"threw {ex.GetType().Name}: {ex.Message}";
            return false;
        }
    }}
