using System.Runtime.Versioning;
using Genbox.FastCodeSign.Differential.Tests.Code;

namespace Genbox.FastCodeSign.Differential.Tests;

/// <summary>Keeps <see cref="KnownDifferences.Tolerated" /> honest: fails when a tolerated difference no longer occurs, so it can be removed and checked strictly.</summary>
[SupportedOSPlatform("windows")]
public class KnownDifferenceTests
{
    public static bool IsWindows => OperatingSystem.IsWindows();

    [Fact(Skip = "Windows only", SkipUnless = nameof(IsWindows))]
    public void ToleratedDifferencesStillOccur()
    {
        KnownDifference observed = DifferentialRunner.Run(PeCases.Get("fixture/exe/Rsa2048-SHA256"), FileFormat.Pe)
                                   | DifferentialRunner.Run(PeCases.Get("fixture/exe/EcdsaP256-SHA256"), FileFormat.Pe)
                                   | DifferentialRunner.Run(PeCases.Get("variant/exe/timestamp/Rsa2048-SHA256-ts-SHA256"), FileFormat.Pe)
                                   | DifferentialRunner.Run(PeCases.Get("variant/exe/certificates/RsaNoEku"), FileFormat.Pe)
                                   | DifferentialRunner.Run(PeCases.Get("variant/exe/certificates/RsaExpired"), FileFormat.Pe);

        KnownDifference gone = KnownDifferences.Tolerated & ~observed;
        Assert.True(gone == KnownDifference.None, $"These differences no longer occur. Remove them from KnownDifferences.Tolerated so they are checked strictly: {gone}");
    }
}
