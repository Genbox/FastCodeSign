namespace Genbox.FastCodeSign.Differential.Tests.Code.Mac;

internal static class MacKnownDifferences
{
    internal const MacKnownDifference Tolerated = MacKnownDifference.RsaSignatureAlgorithm
                                                  | MacKnownDifference.AbsentDigestParameters
                                                  | MacKnownDifference.CmsDigestAlgorithm
                                                  | MacKnownDifference.RuntimeVersion
                                                  | MacKnownDifference.EntitlementsXmlFormat
                                                  | MacKnownDifference.LibraryEntitlements
                                                  | MacKnownDifference.FatSliceAlignment
                                                  | MacKnownDifference.EmbeddedInfoPlist
                                                  | MacKnownDifference.SignatureSpaceEstimate
                                                  | MacKnownDifference.TrailingData;

    internal static bool IsTolerated(MacKnownDifference difference) => (Tolerated & difference) == difference;
}
