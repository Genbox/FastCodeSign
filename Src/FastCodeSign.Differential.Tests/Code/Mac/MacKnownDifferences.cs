namespace Genbox.FastCodeSign.Differential.Tests.Code.Mac;

internal static class MacKnownDifferences
{
    internal const MacKnownDifference Tolerated = MacKnownDifference.AbsentDigestParameters
                                                  | MacKnownDifference.EntitlementsXmlFormat
                                                  | MacKnownDifference.CertificateExpiry
                                                  | MacKnownDifference.NonAppleRequirementAnchor
                                                  | MacKnownDifference.SignsWithNonCodeSigningCertificate
                                                  | MacKnownDifference.NonAppleIntermediateChain
                                                  | MacKnownDifference.DualCodeDirectories
                                                  | MacKnownDifference.AlternateCodeDirectoryNotVerified
                                                  | MacKnownDifference.LegacyCodeDirectoryVersion;

    internal static bool IsTolerated(MacKnownDifference difference) => (Tolerated & difference) == difference;
}
