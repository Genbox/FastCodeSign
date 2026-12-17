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
    NonAppleIntermediateChain = 1024
}
