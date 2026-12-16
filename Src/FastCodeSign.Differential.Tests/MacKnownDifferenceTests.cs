using System.Runtime.Versioning;
using Genbox.FastCodeSign.Differential.Tests.Code.Mac;

namespace Genbox.FastCodeSign.Differential.Tests;

/// <summary>Keeps <see cref="MacKnownDifferences.Tolerated" /> honest: fails when a tolerated difference no longer occurs, so it can be removed and checked strictly.</summary>
[SupportedOSPlatform("macos")]
public class MacKnownDifferenceTests
{
    public static bool IsMac => MacTools.IsAvailable;

    [Fact(Skip = "macOS with the Command Line Tools and passwordless sudo only", SkipUnless = nameof(IsMac))]
    public void ToleratedDifferencesStillOccur()
    {
        MacKnownDifference observed = MacDifferentialRunner.Run(MachCases.Get("options/x86_64/runtime-and-entitlements"))
                                      | MacDifferentialRunner.Run(MachCases.Get("options/x86_64/keys/Rsa2048-SHA1"))
                                      | MacDifferentialRunner.Run(MachCases.Get("options/dylib/runtime-and-entitlements"))
                                      | MacDifferentialRunner.Run(MachCases.Get("built/fat/exe/macos11"))
                                      | MacDifferentialRunner.Run(MachCases.Get("built/x86_64/exe/embedded-info-plist"))
                                      | TamperDifference("byte appended to the file");

        MacKnownDifference gone = MacKnownDifferences.Tolerated & ~observed;
        Assert.True(gone == MacKnownDifference.None, $"These differences no longer occur. Remove them from MacKnownDifferences.Tolerated so they are checked strictly: {gone}");
    }

    /// <summary>The mutation's known difference, when FastCodeSign still accepts the tampered file that codesign rejects.</summary>
    private static MacKnownDifference TamperDifference(string mutation)
    {
        MachMutation change = MacTampering.Mutations.Single(x => x.Name == mutation);
        MachCase tc = MachCases.Get("built/x86_64/exe/macos11");
        byte[] tampered = change.Apply(MacSigners.SignWithFastCodeSign(tc.Input(), tc));

        bool codesign = MacSigners.CodesignAccepts(tampered, out _);
        bool ours = MacSigners.VerifyWithFastCodeSign(tampered, Code.SigningKeys.Get(tc.Key)).Success;
        return !codesign && ours ? change.Known : MacKnownDifference.None;
    }
}
