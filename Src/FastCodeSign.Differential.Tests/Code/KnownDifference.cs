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
    /// Windows (SignerSignEx3) writes the SpcStatementType signed attribute only when the signing certificate has the code signing EKU; for a certificate
    /// without an EKU extension, or with other EKUs, it leaves it out. FastCodeSign always writes it. The attribute is optional (Authenticode PE specification,
    /// "Authenticode-Specific SignerInfo Authenticated Attributes"), so verifiers accept both.
    /// </summary>
    StatementTypeWithoutCodeSigningEku = 128
}
