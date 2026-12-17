namespace Genbox.FastCodeSign.Differential.Tests.Code.Mac;

/// <summary>
/// Known, understood differences between FastCodeSign and codesign. The comparison tolerates only these, each in the exact form described, so any other difference fails a test.
/// MacKnownDifferenceTests fails when one of them no longer occurs, so remove it from <see cref="MacKnownDifferences.Tolerated" /> when FastCodeSign is fixed.
/// </summary>
[Flags]
internal enum MacKnownDifference
{
    None = 0
}
