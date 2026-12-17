namespace Genbox.FastCodeSign.Differential.Tests.Code;

internal static class KnownDifferences
{
    internal const KnownDifference Tolerated = KnownDifference.EcdsaSignatureAlgorithmOid | KnownDifference.AbsentDigestParameters
                                               | KnownDifference.TimestampNonce | KnownDifference.StatementTypeWithoutCodeSigningEku
                                               | KnownDifference.SignsWithExpiredCertificate;

    internal static bool IsTolerated(KnownDifference difference) => (Tolerated & difference) == difference;
}
