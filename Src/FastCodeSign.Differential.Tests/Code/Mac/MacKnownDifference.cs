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
    /// FastCodeSign omits the parameters of digest AlgorithmIdentifiers in the CMS, codesign writes NULL. RFC 3370 section 2.1 and RFC 5754 section 2 prefer absent parameters
    /// and require verifiers to accept both, so this is not a FastCodeSign defect.
    /// </summary>
    AbsentDigestParameters = 2,

    /// <summary>
    /// codesign embeds the entitlements file as given. FastCodeSign takes the entitlements as values and writes them as CoreFoundation does, with the keys sorted,
    /// so the XML entitlements blob and its special slot hash differ, although the plist is the same, when the file was not written that way (here, keys out of
    /// order). The DER entitlements are equal.
    /// </summary>
    EntitlementsXmlFormat = 16,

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
