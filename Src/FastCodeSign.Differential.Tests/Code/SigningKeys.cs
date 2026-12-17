using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Genbox.FastCodeSign.Differential.Tests.Code;

/// <summary>
/// Ephemeral code signing certificates. Both signers get the same certificate and key, so RSA signatures must match byte for byte. Most are self-signed;
/// <see cref="KeyKind.RsaChain" /> is issued by an intermediate CA under a root, as real code signing certificates are.
/// </summary>
internal static class SigningKeys
{
    private const string CodeSigningEku = "1.3.6.1.5.5.7.3.3";
    private const string ServerAuthEku = "1.3.6.1.5.5.7.3.1";

    private static readonly ConcurrentDictionary<KeyKind, Lazy<Identity>> Cache = new ConcurrentDictionary<KeyKind, Lazy<Identity>>();

    /// <summary>The signing certificate, with its private key.</summary>
    internal static X509Certificate2 Get(KeyKind kind) => GetIdentity(kind).Certificate;

    /// <summary>The CA certificates between the signing certificate and its root, which a signer must embed for a verifier to build the chain.</summary>
    internal static X509Certificate2[] GetIntermediates(KeyKind kind) => GetIdentity(kind).Intermediates;

    /// <summary>
    /// The certificates both signers are given to embed besides the signing certificate, as signtool /ac does: the intermediates and the root. WinVerifyTrust can then build
    /// the whole chain from the signature and report only that the root is not trusted, which tells a correct chain from a broken one.
    /// </summary>
    internal static X509Certificate2[] GetAdditionalCertificates(KeyKind kind) => GetIdentity(kind) is { Intermediates.Length: > 0 } x ? [.. x.Intermediates, x.Root] : [];

    /// <summary>The root a verifier must trust: the certificate itself when it is self-signed.</summary>
    internal static X509Certificate2 GetRoot(KeyKind kind) => GetIdentity(kind).Root;

    /// <summary>The root for a signing certificate of any kind, or the certificate itself when the harness did not make it.</summary>
    internal static X509Certificate2 GetRoot(X509Certificate2 certificate)
        => Cache.Values.Where(x => x.IsValueCreated).Select(x => x.Value).FirstOrDefault(x => x.Certificate.Thumbprint == certificate.Thumbprint)?.Root ?? certificate;

    /// <summary>A new self-signed RSA-2048 code signing certificate that expires at <paramref name="notAfter" />, for a test that needs it to expire while it runs.</summary>
    internal static X509Certificate2 CreateShortLived(DateTimeOffset notBefore, DateTimeOffset notAfter)
    {
        using RSA rsa = RSA.Create(2048);
        return CodeSigningRequest("CN=FastCodeSign Differential ShortLived", rsa).CreateSelfSigned(notBefore, notAfter);
    }

    internal static AsymmetricAlgorithm GetPrivateKey(X509Certificate2 certificate)
        => (AsymmetricAlgorithm?)certificate.GetRSAPrivateKey() ?? certificate.GetECDsaPrivateKey() ?? throw new InvalidOperationException("The certificate has no supported private key.");

    internal static bool IsDeterministic(KeyKind kind) => kind is not (KeyKind.EcdsaP256 or KeyKind.EcdsaP384);

    /// <summary>The certificate is not valid for code signing, so verifiers accept the signature's integrity but not its trust.</summary>
    internal static bool IsWrongUsage(KeyKind kind) => kind == KeyKind.RsaServerAuthEku;

    /// <summary>The certificate has expired, so verifiers accept the signature's integrity but not its trust, unless a timestamp from its validity period says otherwise.</summary>
    internal static bool IsExpired(KeyKind kind) => kind == KeyKind.RsaExpired;

    /// <summary>The certificates that get their own name in case ids, beyond the key matrix: one of each unusual certificate.</summary>
    internal static readonly KeyKind[] UnusualCertificates = [KeyKind.RsaChain, KeyKind.RsaHighSerial, KeyKind.RsaNonAsciiSubject, KeyKind.RsaNoEku, KeyKind.RsaServerAuthEku, KeyKind.RsaExpired];

    private static Identity GetIdentity(KeyKind kind) => Cache.GetOrAdd(kind, k => new Lazy<Identity>(() => Create(k))).Value;

    private static Identity Create(KeyKind kind)
    {
        string subject = $"CN=FastCodeSign Differential {kind}";
        DateTimeOffset now = DateTimeOffset.UtcNow;

        switch (kind)
        {
            case KeyKind.Rsa2048:
            case KeyKind.Rsa3072:
            case KeyKind.Rsa4096:
            {
                using RSA rsa = RSA.Create(kind switch { KeyKind.Rsa2048 => 2048, KeyKind.Rsa3072 => 3072, _ => 4096 });
                return SelfSigned(CodeSigningRequest(subject, rsa));
            }
            case KeyKind.EcdsaP256:
            {
                using ECDsa ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
                return SelfSigned(CodeSigningRequest(LeafRequest(new CertificateRequest(subject, ecdsa, HashAlgorithmName.SHA256))));
            }
            case KeyKind.EcdsaP384:
            {
                using ECDsa ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP384);
                return SelfSigned(CodeSigningRequest(LeafRequest(new CertificateRequest(subject, ecdsa, HashAlgorithmName.SHA384))));
            }
            case KeyKind.RsaChain:
            {
                using RSA rootKey = RSA.Create(3072);
                using RSA intermediateKey = RSA.Create(3072);
                using RSA leafKey = RSA.Create(2048);

                CertificateRequest rootRequest = CaRequest($"CN=FastCodeSign Differential Root CA {Guid.NewGuid():N}", rootKey);
                using X509Certificate2 rootWithKey = rootRequest.CreateSelfSigned(now.AddDays(-2), now.AddYears(5));

                CertificateRequest intermediateRequest = CaRequest("CN=FastCodeSign Differential Intermediate CA, O=FastCodeSign", intermediateKey);
                intermediateRequest.CertificateExtensions.Add(X509AuthorityKeyIdentifierExtension.CreateFromCertificate(rootWithKey, true, false));
                using X509Certificate2 intermediate = intermediateRequest.Create(rootWithKey, now.AddDays(-2), now.AddYears(3), RandomSerial());
                using X509Certificate2 intermediateWithKey = intermediate.CopyWithPrivateKey(intermediateKey);

                CertificateRequest leafRequest = CodeSigningRequest(subject + ", O=FastCodeSign", leafKey);
                leafRequest.CertificateExtensions.Add(X509AuthorityKeyIdentifierExtension.CreateFromCertificate(intermediate, true, false));
                using X509Certificate2 leaf = leafRequest.Create(intermediateWithKey, now.AddDays(-1), now.AddYears(1), RandomSerial());

#pragma warning disable IDISP001 // The identity is cached for the life of the process and owns these
                X509Certificate2 intermediatePublic = X509CertificateLoader.LoadCertificate(intermediate.RawData);
                X509Certificate2 root = X509CertificateLoader.LoadCertificate(rootWithKey.RawData);
#pragma warning restore IDISP001
                return new Identity(leaf.CopyWithPrivateKey(leafKey), [intermediatePublic], root);
            }
            case KeyKind.RsaHighSerial:
            {
                // A positive serial number whose first byte has the high bit set needs a leading zero byte in DER
                using RSA rsa = RSA.Create(2048);
                byte[] serial = RandomSerial();
                serial[0] |= 0x80;
                return SelfSigned(CodeSigningRequest(subject, rsa), rsa, serial);
            }
            case KeyKind.RsaNonAsciiSubject:
            {
                // .NET encodes names that are not PrintableString as UTF8String
                using RSA rsa = RSA.Create(2048);
                return SelfSigned(CodeSigningRequest("CN=FastCodeSign Differential Ünïcödé 署名 подпись, O=Gënbøx", rsa));
            }
            case KeyKind.RsaNoEku:
            {
                // A certificate without the EKU extension is valid for every purpose
                using RSA rsa = RSA.Create(2048);
                return SelfSigned(BaseRequest(subject, rsa));
            }
            case KeyKind.RsaServerAuthEku:
            {
                using RSA rsa = RSA.Create(2048);
                CertificateRequest request = BaseRequest(subject, rsa);
                request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid(ServerAuthEku)], false));
                return SelfSigned(request);
            }
            case KeyKind.RsaExpired:
            {
                using RSA rsa = RSA.Create(2048);
                CertificateRequest request = CodeSigningRequest(subject, rsa);
                return new Identity(request.CreateSelfSigned(now.AddYears(-2), now.AddYears(-1)));
            }
            default:
                throw new ArgumentOutOfRangeException(nameof(kind), kind, null);
        }

        static Identity SelfSigned(CertificateRequest request, RSA? rsa = null, byte[]? serial = null)
        {
            DateTimeOffset now = DateTimeOffset.UtcNow;

            if (serial == null || rsa == null)
                return new Identity(request.CreateSelfSigned(now.AddDays(-1), now.AddYears(1)));

            // CreateSelfSigned picks its own serial number, so sign with the key and a chosen one
            using X509Certificate2 certificate = request.Create(request.SubjectName, X509SignatureGenerator.CreateForRSA(rsa, RSASignaturePadding.Pkcs1), now.AddDays(-1), now.AddYears(1), serial);
            return new Identity(certificate.CopyWithPrivateKey(rsa));
        }
    }

    private static CertificateRequest CodeSigningRequest(string subject, RSA rsa) => CodeSigningRequest(BaseRequest(subject, rsa));

    private static CertificateRequest CodeSigningRequest(CertificateRequest request)
    {
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid(CodeSigningEku)], false));
        return request;
    }

    private static CertificateRequest BaseRequest(string subject, RSA rsa)
        => LeafRequest(new CertificateRequest(subject, rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));

    private static CertificateRequest LeafRequest(CertificateRequest request)
    {
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, false));
        return request;
    }

    private static CertificateRequest CaRequest(string subject, RSA rsa)
    {
        CertificateRequest request = new CertificateRequest(subject, rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, false));
        return request;
    }

    private static byte[] RandomSerial()
    {
        byte[] serial = RandomNumberGenerator.GetBytes(16);
        serial[0] &= 0x7F;
        serial[0] |= 0x10; // No leading zero byte to trim, and positive
        return serial;
    }

    private sealed record Identity(X509Certificate2 Certificate, X509Certificate2[] Intermediates, X509Certificate2 Root)
    {
        internal Identity(X509Certificate2 certificate) : this(certificate, [], certificate) {}
    }
}
