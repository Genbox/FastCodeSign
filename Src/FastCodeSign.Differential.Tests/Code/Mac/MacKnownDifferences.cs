namespace Genbox.FastCodeSign.Differential.Tests.Code.Mac;

internal static class MacKnownDifferences
{
    internal const MacKnownDifference Tolerated = MacKnownDifference.AbsentDigestParameters
                                                  | MacKnownDifference.CertificateExpiry
                                                  | MacKnownDifference.LegacyCodeDirectoryVersion;

    internal static bool IsTolerated(MacKnownDifference difference) => (Tolerated & difference) == difference;
}
