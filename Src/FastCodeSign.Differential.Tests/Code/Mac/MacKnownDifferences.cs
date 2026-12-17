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
                                                  | MacKnownDifference.LegacyCodeDirectoryVersion
                                                  | MacKnownDifference.SealFormatting
                                                  | MacKnownDifference.NestedCodeIdentifierExtension
                                                  | MacKnownDifference.UnsealedBundleRootAccepted;

    internal static bool IsTolerated(MacKnownDifference difference) => (Tolerated & difference) == difference;
}
