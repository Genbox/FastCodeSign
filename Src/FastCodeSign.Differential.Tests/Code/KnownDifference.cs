namespace Genbox.FastCodeSign.Differential.Tests.Code;

/// <summary>
/// Known, understood differences between FastCodeSign and Windows. The comparison tolerates only these, each in the exact form described, so any other difference fails a test.
/// KnownDifferenceTests fails when one of them no longer occurs, so remove it from <see cref="KnownDifferences.Tolerated" /> when FastCodeSign is fixed.
/// </summary>
[Flags]
internal enum KnownDifference
{
    None = 0
}
