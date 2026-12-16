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
    /// The CMS signatureAlgorithm: FastCodeSign writes rsaEncryption without parameters, codesign writes sha256WithRSAEncryption with NULL parameters.
    /// RFC 3370 section 3.2 requires NULL parameters with rsaEncryption, so the missing NULL is a FastCodeSign defect; the choice of OID is not.
    /// </summary>
    RsaSignatureAlgorithm = 1,

    /// <summary>
    /// FastCodeSign omits the parameters of digest AlgorithmIdentifiers in the CMS, codesign writes NULL. RFC 3370 section 2.1 and RFC 5754 section 2 prefer absent parameters
    /// and require verifiers to accept both, so this is not a FastCodeSign defect.
    /// </summary>
    AbsentDigestParameters = 2,

    /// <summary>
    /// codesign signs the CMS with SHA-256 whatever the CodeDirectory digest is. FastCodeSign uses the CodeDirectory digest, so a SHA-1 CodeDirectory gets a SHA-1 CMS signature,
    /// and SHA-384 one a SHA-384 signature. A FastCodeSign defect for SHA-1: the CMS signature is the weakest link.
    /// </summary>
    CmsDigestAlgorithm = 4,

    /// <summary>
    /// With the hardened runtime, codesign writes CodeDirectory version 0x20500 and puts the SDK version from LC_BUILD_VERSION in its runtime field.
    /// FastCodeSign writes version 0x20400, which has no runtime field. A FastCodeSign defect: the runtime version tells the system which hardened runtime rules apply.
    /// </summary>
    RuntimeVersion = 8,

    /// <summary>
    /// codesign embeds the entitlements file as given. FastCodeSign serializes the entitlements itself, with other whitespace and an encoding name in lower case,
    /// so the XML entitlements blob and its special slot hash differ although the plist is the same. The DER entitlements are equal.
    /// </summary>
    EntitlementsXmlFormat = 16,

    /// <summary>codesign does not embed entitlements in a dylib or bundle, only in an executable. FastCodeSign embeds them in every file type.</summary>
    LibraryEntitlements = 32,

    /// <summary>
    /// In a universal file, codesign (codesign_allocate) aligns every slice to 2^14, FastCodeSign keeps the input's alignment. Both are valid layouts.
    /// </summary>
    FatSliceAlignment = 64,

    /// <summary>
    /// codesign binds an Info.plist embedded in the __TEXT,__info_plist section by its hash in special slot 1. FastCodeSign leaves the slot empty.
    /// The section is in __TEXT, so the code slots cover it either way, but the binding is missing.
    /// </summary>
    EmbeddedInfoPlist = 128,

    /// <summary>
    /// Both signers reserve 16-byte-aligned space for the SuperBlob: its header, one index entry per blob, the blobs and 18,000 bytes for the CMS.
    /// FastCodeSign does not count the CMS blob's index entry, so its space is 16 bytes smaller when the 8 missing bytes cross a 16-byte boundary.
    /// The space is in the hashed header (LC_CODE_SIGNATURE and __LINKEDIT), so the first code slot differs too.
    /// </summary>
    SignatureSpaceEstimate = 256,

    /// <summary>
    /// codesign rejects a file with bytes after the end of the signature (after __LINKEDIT in a thin file, after the last slice in a universal one), even without --strict.
    /// FastCodeSign accepts it, so unsigned data can be appended to a signed file. A FastCodeSign defect.
    /// </summary>
    TrailingData = 512
}
