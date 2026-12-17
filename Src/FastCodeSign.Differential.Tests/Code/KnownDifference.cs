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
    /// Windows uses id-ecPublicKey as the ECDSA signatureAlgorithm. FastCodeSign uses the ecdsa-with-SHA* OID that names the signer's digest algorithm, with absent parameters,
    /// as RFC 5753 section 2.1.1 and RFC 5758 section 3.2 specify. Not a FastCodeSign defect.
    /// </summary>
    EcdsaSignatureAlgorithmOid = 8,

    /// <summary>
    /// FastCodeSign omits the parameters of digest AlgorithmIdentifiers, Windows writes NULL. RFC 3370 section 2.1 and RFC 5754 section 2 prefer absent parameters
    /// and require verifiers to accept both, so this is not a FastCodeSign defect, but it changes the bytes.
    /// </summary>
    AbsentDigestParameters = 32,

    /// <summary>
    /// Windows (SignerSignEx3) sends its RFC 3161 timestamp request without a nonce, FastCodeSign sends one, so the tokens differ in it.
    /// RFC 3161 section 2.4.1 makes the nonce optional and recommends it against replayed responses, so this is not a FastCodeSign defect.
    /// </summary>
    TimestampNonce = 64,

    /// <summary>
    /// Windows (SignerSignEx3) writes the SpcStatementType signed attribute only when the signing certificate has the code signing EKU; for a certificate
    /// without an EKU extension, or with other EKUs, it leaves it out. FastCodeSign always writes it. The attribute is optional (Authenticode PE specification,
    /// "Authenticode-Specific SignerInfo Authenticated Attributes"), so verifiers accept both.
    /// </summary>
    StatementTypeWithoutCodeSigningEku = 128,

    /// <summary>
    /// Windows (SignerSignEx3) refuses to sign with an expired certificate. FastCodeSign signs, and the signature is valid but its certificate untrusted.
    /// </summary>
    SignsWithExpiredCertificate = 256
}
