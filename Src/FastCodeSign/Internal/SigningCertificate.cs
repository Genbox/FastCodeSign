using System.Security.Cryptography.X509Certificates;

namespace Genbox.FastCodeSign.Internal;

internal static class SigningCertificate
{
    /// <summary>
    /// Refuses a certificate outside its validity period, as Windows (SignerSignEx3) and codesign do: a signature made with it would never be trusted without
    /// a timestamp from inside that period, and a timestamp is always later than the signature.
    /// </summary>
    internal static void ThrowIfNotValidNow(X509Certificate2 certificate)
    {
        DateTime now = DateTime.UtcNow;
        if (now < certificate.NotBefore.ToUniversalTime() || now > certificate.NotAfter.ToUniversalTime())
            throw new InvalidOperationException($"The signing certificate is valid from {certificate.NotBefore.ToUniversalTime():O} to {certificate.NotAfter.ToUniversalTime():O}, so it cannot sign now.");
    }
}
