using System.Security.Cryptography.Pkcs;

namespace Genbox.FastCodeSign.Internal.Helpers;

internal static class CmsHelper
{
    // SignedCms.CheckSignature also checks every countersignature, and some that Windows accepts fail .NET's checks, such as legacy timestamps whose RSA
    // signature holds a bare hash. Countersignatures are timestamps, which SignatureVerification judges on their own, so only the signers are checked here.
    internal static void CheckSigners(SignedCms signedCms)
    {
        foreach (SignerInfo signer in signedCms.SignerInfos)
            signer.CheckSignature(true);
    }
}