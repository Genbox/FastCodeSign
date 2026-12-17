using System.Runtime.Versioning;
using Genbox.FastCodeSign.Differential.Tests.Code;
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
                                      | MacDifferentialRunner.Run(MachCases.Get("options/x86_64/certificates/RsaNonAsciiSubject"))
                                      | MacDifferentialRunner.Run(MachCases.Get("options/x86_64/certificates/RsaNoEku"))
                                      | MacDifferentialRunner.Run(MachCases.Get("options/x86_64/certificates/RsaChain"))
                                      | MacDifferentialRunner.Run(MachCases.Get("digest/x86_64/default-macos10.9"))
                                      | MacDifferentialRunner.Run(MachCases.Get("handmade/i386/exe"))
                                      | MacBundles.Run(MacBundles.Get("app/dylib"))
                                      | MacBundleTests.Tamper("file added beside Contents");
        Assert.Null(MacVerifyTests.VerifyAppleSigned("/usr/bin/diff", ref observed));

        // FastCodeSign accepts a changed alternate CodeDirectory
        byte[] tampered = MacTampering.Mutations.Single(x => x.Name == "alternate CodeDirectory first code slot flipped").Apply(MacTampering.DualInput().Signed);
        if (MacSigners.VerifyWithFastCodeSign(tampered, SigningKeys.Get(KeyKind.Rsa2048)).Success)
            observed |= MacKnownDifference.AlternateCodeDirectoryNotVerified;

        MacKnownDifference gone = MacKnownDifferences.Tolerated & ~observed;
        Assert.True(gone == MacKnownDifference.None, $"These differences no longer occur. Remove them from MacKnownDifferences.Tolerated so they are checked strictly: {gone}");
    }
}
