namespace Genbox.FastCodeSign.Differential.Tests.Code;

internal static class KnownDifferences
{
    internal const KnownDifference Tolerated = KnownDifference.EncapsulatedContentForm | KnownDifference.PeImageFlagsEncoding | KnownDifference.MissingRsaNullParameters
                                               | KnownDifference.EcdsaSignatureAlgorithmOid | KnownDifference.Utf16BigEndianScripts | KnownDifference.AbsentDigestParameters;

    internal static bool IsTolerated(KnownDifference difference) => (Tolerated & difference) == difference;
}
