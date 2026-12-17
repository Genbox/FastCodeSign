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
    /// codesign embeds the entitlements file as given. FastCodeSign serializes the entitlements itself, with other whitespace and an encoding name in lower case,
    /// so the XML entitlements blob and its special slot hash differ although the plist is the same. The DER entitlements are equal.
    /// </summary>
    EntitlementsXmlFormat = 16,

    /// <summary>
    /// codesign does not consider certificate expiry unless asked to (kSecCSConsiderExpiration), so a signature stays valid after its certificates expire.
    /// FastCodeSign checks the chain at the current time when there is no trusted timestamp, as Windows does. Apple's Software Signing certificate,
    /// which signs the system's binaries, and its intermediate expired on 24 October 2026, so FastCodeSign reports them as untrusted.
    /// </summary>
    CertificateExpiry = 128,

    /// <summary>
    /// For a signer that is not Apple's, codesign anchors the designated requirement at the highest certificate in the chain that has the leaf's Organization, or at
    /// the root when every certificate has it (DRMaker::nonAppleAnchor in Apple's Security framework). FastCodeSign always writes "certificate leaf = H". They differ when
    /// the leaf has an Organization, so the requirements blob, its special slot hash and the signature differ.
    /// </summary>
    NonAppleRequirementAnchor = 256,

    /// <summary>
    /// codesign finds no signing identity for a certificate without the code signing EKU, so it refuses to sign, and codesign --verify rejects such a signature
    /// ("Invalid Extended Key Usage for policy"), even when the certificate has no EKU extension at all. FastCodeSign signs with it, and trusts a certificate without
    /// an EKU extension, as Windows does.
    /// </summary>
    SignsWithNonCodeSigningCertificate = 512,

    /// <summary>
    /// FastCodeSign builds the Mach-O signer's chain from the certificate itself and Apple's CAs only, so it refuses to sign ("Unable to build certificate chain") with
    /// a certificate issued by any other intermediate CA, even when the CmsSigner callback adds the intermediate. codesign finds the intermediate in the keychain.
    /// </summary>
    NonAppleIntermediateChain = 1024,

    /// <summary>
    /// Without --digest-algorithm, codesign signs a file whose deployment target is older than macOS 10.11.4 with a SHA-1 CodeDirectory and an alternate SHA-256
    /// CodeDirectory, so that older systems, which know only SHA-1, can verify it. FastCodeSign signs with its default digest, SHA-256, alone.
    /// </summary>
    DualCodeDirectories = 2048,

    /// <summary>
    /// FastCodeSign verifies the CodeDirectory in slot 0 and ignores alternate CodeDirectories, so it accepts a file whose alternate SHA-256 CodeDirectory was changed
    /// or removed from the index, although the CMS signs its hash. codesign rejects such a file, and macOS enforces code pages with the strongest CodeDirectory.
    /// A FastCodeSign defect.
    /// </summary>
    AlternateCodeDirectoryNotVerified = 4096,

    /// <summary>
    /// codesign writes a version 0x20100 CodeDirectory, without the team, 64-bit code limit and executable segment fields, for a 32-bit executable that records no
    /// deployment target. FastCodeSign always writes version 0x20400 (or 0x20500 for the hardened runtime). Older systems ignore fields they do not know.
    /// </summary>
    LegacyCodeDirectoryVersion = 8192,

    /// <summary>
    /// FastCodeSign writes _CodeSignature/CodeResources with a lowercase "utf-8" declaration, two-space indents, "<true />", one-line <data> and dictionary keys
    /// in insertion order. codesign writes CFPropertyList XML: tabs, "<true/>", base64 on its own line and keys in ordinal order. The plists say the same, but the hash of
    /// CodeResources in special slot 3, and so the CDHash of the bundle, differ.
    /// </summary>
    SealFormatting = 16384,

    /// <summary>
    /// FastCodeSign names nested code outside a bundle, such as a dylib in Frameworks, by its file name ("libextra.dylib"). codesign uses
    /// DiskRep::canonicalIdentifier, which drops the extension ("libextra"); the identifier is in the CodeDirectory and in the designated requirement.
    /// </summary>
    NestedCodeIdentifierExtension = 32768,

    /// <summary>
    /// A FastCodeSign defect: it accepts a bundle with a file beside Contents, which no seal covers. codesign --verify --strict rejects it as
    /// "unsealed contents present in the bundle root".
    /// </summary>
    UnsealedBundleRootAccepted = 65536
}
