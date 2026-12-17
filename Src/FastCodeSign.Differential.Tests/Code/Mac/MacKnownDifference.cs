namespace Genbox.FastCodeSign.Differential.Tests.Code.Mac;

/// <summary>
/// Known, understood differences between FastCodeSign and codesign. The comparison tolerates only these, each in the exact form described, so any other difference fails a test.
/// MacKnownDifferenceTests fails when one of them no longer occurs, so remove it from <see cref="MacKnownDifferences.Tolerated" /> when FastCodeSign is fixed.
/// </summary>
[Flags]
internal enum MacKnownDifference
{
    None = 0,

    /// <summary>
    /// codesign does not consider certificate expiry unless asked to (kSecCSConsiderExpiration), so a signature stays valid after its certificates expire.
    /// FastCodeSign checks the chain at the current time when there is no trusted timestamp, as Windows does. Apple's Software Signing certificate,
    /// which signs the system's binaries, and its intermediate expired on 24 October 2026, so FastCodeSign reports them as untrusted.
    /// </summary>
    CertificateExpiry = 128,

    /// <summary>
    /// codesign writes a version 0x20100 CodeDirectory, without the team, 64-bit code limit and executable segment fields, for a 32-bit executable that records no
    /// deployment target. FastCodeSign always writes version 0x20400 (or 0x20500 for the hardened runtime). Older systems ignore fields they do not know.
    /// </summary>
    LegacyCodeDirectoryVersion = 8192
}
