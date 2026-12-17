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
        // Nothing is tolerated now. Run a case that shows each difference added to KnownDifferences.Tolerated, so this test fails once it is fixed.
        KnownDifference observed = KnownDifference.None;

        KnownDifference gone = KnownDifferences.Tolerated & ~observed;
        Assert.True(gone == KnownDifference.None, $"These differences no longer occur. Remove them from KnownDifferences.Tolerated so they are checked strictly: {gone}");
    }
}
