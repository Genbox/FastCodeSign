namespace Genbox.FastCodeSign.Differential.Tests.Code;

/// <summary>What both verifiers must conclude about a tampered file.</summary>
internal enum Expectation
{
    /// <summary>Both must reject the file.</summary>
    BothReject,

    /// <summary>Both must accept the file: the change is outside what the signature covers.</summary>
    BothAccept,

    /// <summary>The verdicts must be the same, whatever they are.</summary>
    Agree,

    /// <summary>
    /// FastCodeSign must reject the file, and the other verifier's verdict is not checked, for a reason the mutation gives. Windows, for one,
    /// ignores data the signature does not cover in the certificate table by default (CVE-2013-3900).
    /// </summary>
    FastCodeSignRejects
}
