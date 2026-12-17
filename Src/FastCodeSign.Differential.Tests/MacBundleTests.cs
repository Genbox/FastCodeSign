using System.Runtime.Versioning;
using Genbox.FastCodeSign.Differential.Tests.Code;
using Genbox.FastCodeSign.Differential.Tests.Code.Mac;

namespace Genbox.FastCodeSign.Differential.Tests;

/// <summary>Signs application bundles with FastCodeSign and with codesign --deep, and requires the same files, resource seals and signatures.</summary>
[SupportedOSPlatform("macos")]
public class MacBundleTests
{
    public static bool IsMac => MacTools.IsAvailable;

    public static TheoryData<string> Cases => new TheoryData<string>(OperatingSystem.IsMacOS() ? MacBundles.Ids : ["none"]);

    public static TheoryData<string> Mutations => new TheoryData<string>(MacBundles.Mutations.Select(x => x.Name));

    [Theory(Skip = "macOS with the Command Line Tools and passwordless sudo only", SkipUnless = nameof(IsMac))]
    [MemberData(nameof(Cases))]
    public void BundlesMatchCodesign(string id) => _ = MacBundles.Run(MacBundles.Get(id));

    /// <summary>Signs the bundle with FastCodeSign and with codesign, changes each copy, and requires both verifiers to reach the verdict the mutation expects on both copies.</summary>
    [Theory(Skip = "macOS with the Command Line Tools and passwordless sudo only", SkipUnless = nameof(IsMac))]
    [MemberData(nameof(Mutations))]
    public void TamperedBundlesAreJudgedLikeCodesign(string name) => _ = Tamper(name);

    internal static MacKnownDifference Tamper(string name)
    {
        BundleMutation mutation = MacBundles.Mutations.Single(x => x.Name == name);
        BundleCase tc = MacBundles.Get(MacBundles.TamperCase);
        (string root, string source) = MacBundles.BuildNew(tc);
        List<string> failures = [];
        MacKnownDifference observed = MacKnownDifference.None;

        try
        {
            string codesign = MacBundles.Copy(source, Path.Combine(root, "codesign"));
            string ours = MacBundles.Copy(source, Path.Combine(root, "fastcodesign"));
            MacBundles.SignWithCodesign(codesign, tc);
            MacBundles.SignWithFastCodeSign(ours, tc);

            foreach ((string signer, string app) in new[] { ("codesign", codesign), ("FastCodeSign", ours) })
            {
                mutation.Apply(app);
                bool codesignAccepts = MacBundles.CodesignAccepts(app, out string codesignOutput);
                bool fastCodeSignAccepts = MacBundles.FastCodeSignAccepts(app, out string detail);

                if (mutation.Known != MacKnownDifference.None && !codesignAccepts && fastCodeSignAccepts)
                {
                    observed |= mutation.Known;
                    continue;
                }

                string verdicts = $"codesign {(codesignAccepts ? "accepts" : "rejects")} ({codesignOutput.Trim()}), FastCodeSign {(fastCodeSignAccepts ? "accepts" : "rejects")} ({detail})";

                if (mutation.Expectation == Expectation.BothReject && (codesignAccepts || fastCodeSignAccepts))
                    failures.Add($"{signer}'s bundle, {name}: both must reject, but {verdicts}");
                else if (mutation.Expectation == Expectation.Agree && codesignAccepts != fastCodeSignAccepts)
                    failures.Add($"{signer}'s bundle, {name}: the verifiers disagree: {verdicts}");
            }
        }
        finally
        {
            Workspace.Delete(Path.Combine(root, "x"));
        }

        Assert.True(failures.Count == 0, string.Join('\n', failures));
        return observed;
    }
}
