using System.Runtime.Versioning;
using Genbox.FastCodeSign.Differential.Tests.Code;
using Genbox.FastCodeSign.Native.Authenticode;

namespace Genbox.FastCodeSign.Differential.Tests;

/// <summary>Tampers with files signed by FastCodeSign and requires FastCodeSign's verdict to match WinVerifyTrust's.</summary>
[SupportedOSPlatform("windows")]
public class TamperTests
{
    private static readonly Lazy<Dictionary<string, (string Extension, byte[] Signed)>> Inputs = new Lazy<Dictionary<string, (string, byte[])>>(()
        => Tampering.PeInputs().Concat(Tampering.ScriptInputs()).ToDictionary(x => x.Name, x => (x.Extension, x.Signed), StringComparer.Ordinal));

    public static bool IsWindows => OperatingSystem.IsWindows();

    public static TheoryData<string, string> PeCases => Cases(Code.PeCases.TamperInputs().Select(x => x.Name), Tampering.PeMutations);

    public static TheoryData<string, string> ScriptCases => Cases(["ps1 utf8-bom", "ps1 utf16le-bom", "ps1xml utf8-bom"], Tampering.ScriptMutations);

    [Theory(Skip = "Windows only", SkipUnless = nameof(IsWindows))]
    [MemberData(nameof(PeCases))]
    public void PeVerdictsMatchWindows(string input, string mutation) => Check(input, Tampering.PeMutations.Single(x => x.Name == mutation));

    [Theory(Skip = "Windows only", SkipUnless = nameof(IsWindows))]
    [MemberData(nameof(ScriptCases))]
    public void ScriptVerdictsMatchWindows(string input, string mutation) => Check(input, Tampering.ScriptMutations.Single(x => x.Name == mutation));

    private static TheoryData<string, string> Cases(IEnumerable<string> inputs, Mutation[] mutations)
    {
        TheoryData<string, string> data = new TheoryData<string, string>();

        if (!OperatingSystem.IsWindows())
        {
            data.Add("none", "none");
            return data;
        }

        foreach (string input in inputs)
        {
            foreach (Mutation mutation in mutations)
                data.Add(input, mutation.Name);
        }

        return data;
    }

    private static void Check(string input, Mutation mutation)
    {
        (string ext, byte[] signed) = Inputs.Value[input];

        // The untampered file must pass both, or the mutation proves nothing
        Assert.True(Signers.WindowsAcceptsIntegrity(signed, ext, out WinVerifyTrustResult baseline), $"WinVerifyTrust rejects the untampered file: {baseline}");
        Assert.True(Signers.FastCodeSignAcceptsIntegrity(signed, ext, Code.SigningKeys.Get(KeyKind.Rsa2048), out string baselineDetail), $"FastCodeSign rejects the untampered file: {baselineDetail}");

        byte[] tampered = mutation.Apply(signed.ToArray());
        Assert.False(tampered.AsSpan().SequenceEqual(signed), "The mutation did not change the file.");
        bool windows = Signers.WindowsAcceptsIntegrity(tampered, ext, out WinVerifyTrustResult windowsResult);
        bool ours = Signers.FastCodeSignAcceptsIntegrity(tampered, ext, Code.SigningKeys.Get(KeyKind.Rsa2048), out string oursDetail);

        string verdicts = $"Windows {(windows ? "accepts" : "rejects")} ({windowsResult}), FastCodeSign {(ours ? "accepts" : "rejects")} ({oursDetail})";
        TestContext.Current.TestOutputHelper?.WriteLine(verdicts);

        bool ok = mutation.Expectation switch
        {
            Expectation.BothReject => !windows && !ours,
            Expectation.BothAccept => windows && ours,
            Expectation.Agree => windows == ours,
            Expectation.FastCodeSignRejects => !ours,
            _ => false
        };

        if (!ok)
        {
            string artifacts = Workspace.SaveArtifacts($"tamper/{input}/{mutation.Name}", ext, ("signed", signed), ("tampered", tampered));
            Assert.Fail($"{input}, {mutation.Name}: expected {mutation.Expectation}, but {verdicts}. Files: {artifacts}");
        }
    }
}
