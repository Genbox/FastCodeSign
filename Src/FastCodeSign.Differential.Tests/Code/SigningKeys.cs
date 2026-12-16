using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Genbox.FastCodeSign.Differential.Tests.Code;

/// <summary>Ephemeral self-signed code signing certificates. Both signers get the same certificate and key, so RSA signatures must match byte for byte.</summary>
internal static class SigningKeys
{
    private static readonly ConcurrentDictionary<KeyKind, Lazy<X509Certificate2>> Cache = new ConcurrentDictionary<KeyKind, Lazy<X509Certificate2>>();

    internal static X509Certificate2 Get(KeyKind kind) => Cache.GetOrAdd(kind, k => new Lazy<X509Certificate2>(() => Create(k))).Value;

    internal static AsymmetricAlgorithm GetPrivateKey(X509Certificate2 certificate)
        => (AsymmetricAlgorithm?)certificate.GetRSAPrivateKey() ?? certificate.GetECDsaPrivateKey() ?? throw new InvalidOperationException("The certificate has no supported private key.");

    internal static bool IsDeterministic(KeyKind kind) => kind is KeyKind.Rsa2048 or KeyKind.Rsa3072 or KeyKind.Rsa4096;

    private static X509Certificate2 Create(KeyKind kind)
    {
        string subject = $"CN=FastCodeSign Differential {kind}";

        switch (kind)
        {
            case KeyKind.Rsa2048:
            case KeyKind.Rsa3072:
            case KeyKind.Rsa4096:
            {
                using RSA rsa = RSA.Create(kind switch { KeyKind.Rsa2048 => 2048, KeyKind.Rsa3072 => 3072, _ => 4096 });
                return CreateSelfSigned(new CertificateRequest(subject, rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));
            }
            case KeyKind.EcdsaP256:
            {
                using ECDsa ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
                return CreateSelfSigned(new CertificateRequest(subject, ecdsa, HashAlgorithmName.SHA256));
            }
            case KeyKind.EcdsaP384:
            {
                using ECDsa ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP384);
                return CreateSelfSigned(new CertificateRequest(subject, ecdsa, HashAlgorithmName.SHA384));
            }
            default:
                throw new ArgumentOutOfRangeException(nameof(kind), kind, null);
        }
    }

    private static X509Certificate2 CreateSelfSigned(CertificateRequest request)
    {
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid("1.3.6.1.5.5.7.3.3")], false));
        request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, false));

        DateTimeOffset now = DateTimeOffset.UtcNow;
        return request.CreateSelfSigned(now.AddDays(-1), now.AddYears(1));
    }
}
