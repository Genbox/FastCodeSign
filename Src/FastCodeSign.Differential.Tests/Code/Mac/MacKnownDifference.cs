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

    /// <summary>codesign does not embed entitlements in a dylib or bundle, only in an executable. FastCodeSign embeds them in every file type.</summary>
    LibraryEntitlements = 32,

    /// <summary>
    /// In a universal file, codesign (codesign_allocate) aligns every slice to 2^14, FastCodeSign keeps the input's alignment. Both are valid layouts.
    /// </summary>
    FatSliceAlignment = 64
}
