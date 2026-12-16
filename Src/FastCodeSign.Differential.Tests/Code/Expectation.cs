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

    /// <summary>FastCodeSign must reject the file. Windows' verdict is not checked: by default it ignores data the signature does not cover in the certificate table (CVE-2013-3900).</summary>
    FastCodeSignRejects
}
