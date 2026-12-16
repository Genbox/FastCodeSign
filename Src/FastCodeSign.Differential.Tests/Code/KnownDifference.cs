namespace Genbox.FastCodeSign.Differential.Tests.Code;

/// <summary>
/// Known, understood differences between FastCodeSign and Windows. The comparison tolerates only these, each in the exact form described, so any other difference fails a test.
/// KnownDifferenceTests fails when one of them no longer occurs, so remove it from <see cref="KnownDifferences.Tolerated" /> when FastCodeSign is fixed.
/// </summary>
[Flags]
internal enum KnownDifference
{
    None = 0,

    /// <summary>
    /// FastCodeSign writes the RFC 5652 form: SignedData version 3 with the SpcIndirectDataContent wrapped in an OCTET STRING.
    /// Windows writes the PKCS #7 v1.5 form that the Authenticode spec profiles ("version: This field must be set to 1"), with the content directly in [0].
    /// The forms hash different bytes into messageDigest, so the signed attributes and signature value differ as a consequence.
    /// </summary>
    EncapsulatedContentForm = 1,

    /// <summary>FastCodeSign encodes the empty SpcPeImageFlags as 03 02 00 00. DER requires the trailing zero bits of a named bit list to be removed: 03 01 00, as Windows writes.</summary>
    PeImageFlagsEncoding = 2,

    /// <summary>FastCodeSign omits the NULL parameters of the rsaEncryption signature AlgorithmIdentifier. Windows includes them, and RFC 3370 section 3.2 requires them.</summary>
    MissingRsaNullParameters = 4,

    /// <summary>
    /// Windows uses id-ecPublicKey as the ECDSA signatureAlgorithm. FastCodeSign uses the ecdsa-with-SHA* OID that names the signer's digest algorithm, with absent parameters,
    /// as RFC 5753 section 2.1.1 and RFC 5758 section 3.2 specify. Not a FastCodeSign defect.
    /// </summary>
    EcdsaSignatureAlgorithmOid = 8,

    /// <summary>
    /// Windows' PowerShell SIP refuses to sign UTF-16 big-endian scripts ("The data is invalid") and WinVerifyTrust reports TRUST_E_NOSIGNATURE for them,
    /// but FastCodeSign signs them and verifies its own signature.
    /// </summary>
    Utf16BigEndianScripts = 16,

    /// <summary>
    /// FastCodeSign omits the parameters of digest AlgorithmIdentifiers, Windows writes NULL. RFC 3370 section 2.1 and RFC 5754 section 2 prefer absent parameters
    /// and require verifiers to accept both, so this is not a FastCodeSign defect, but it changes the bytes.
    /// </summary>
    AbsentDigestParameters = 32
}
