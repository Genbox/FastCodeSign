using System.Security.Cryptography.Pkcs;
using Genbox.FastCodeSign.Models;

namespace Genbox.FastCodeSign.Extensions;

public static class SignedCmsExtensions
{
    /// <summary>
    /// Returns a list of RFC3161 counter-signatures on a signed CMS.
    /// </summary>
    /// <returns>A list of counter-signatures</returns>
    /// <exception cref="InvalidOperationException">If the file contains invalid counter-signatures</exception>
    public static IEnumerable<CounterSignature> GetCounterSignatures(this SignedCms signedCms)
    {
        ArgumentNullException.ThrowIfNull(signedCms);
        return GetCounterSignaturesIterator(signedCms);
    }

    /// <summary>Extracts nested signatures from all SignerInfos in the SignedCms</summary>
    /// <returns>Nested signatures</returns>
    public static IEnumerable<SignedCms> GetNestedSignatures(this SignedCms signedCms)
    {
        ArgumentNullException.ThrowIfNull(signedCms);
        return GetNestedSignaturesIterator(signedCms);
    }

    private static IEnumerable<CounterSignature> GetCounterSignaturesIterator(SignedCms signedCms)
    {
        // There are no signer infos at all, so there are no counter-signatures
        if (signedCms.SignerInfos.Count == 0)
            yield break;

        // RFC3161 (Time-Stamp Protocol)
        foreach (SignerInfo info in signedCms.SignerInfos)
        {
            foreach (CounterSignature signature in info.GetCounterSignatures())
                yield return signature;
        }
    }

    private static IEnumerable<SignedCms> GetNestedSignaturesIterator(SignedCms signedCms)
    {
        if (signedCms.SignerInfos.Count == 0)
            yield break;

        foreach (SignerInfo signerInfo in signedCms.SignerInfos)
        {
            foreach (SignedCms sig in signerInfo.GetNestedSignatures())
                yield return sig;
        }
    }
}