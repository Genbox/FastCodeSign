namespace Genbox.FastCodeSign.Differential.Tests.Code;

internal static class KnownDifferences
{
    internal const KnownDifference Tolerated = KnownDifference.StatementTypeWithoutCodeSigningEku;

    internal static bool IsTolerated(KnownDifference difference) => (Tolerated & difference) == difference;
}
