namespace Genbox.FastCodeSign.Enums;

/// <summary>Controls how signing handles an existing signature.</summary>
public enum ExistingSignatureBehavior
{
    /// <summary>Reject files and bundles that already contain a signature.</summary>
    Fail,
    /// <summary>Remove the existing signature before creating a replacement signature.</summary>
    Replace,
    /// <summary>
    /// Keep the existing signature and add the new one as a nested signature of it, as signtool /as does. A PE file without a signature is signed as usual.
    /// Only PE files can hold more than one signature: Windows does not nest signatures in scripts, so other formats and bundles throw
    /// <see cref="NotSupportedException" />, even when unsigned.
    /// </summary>
    Append
}
