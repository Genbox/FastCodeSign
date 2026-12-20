using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Genbox.FastCodeSign.Enums;

namespace Genbox.FastCodeSign;

public sealed class SignOptions
{
    private HashAlgorithmName? _hashAlgorithm;

    /// <summary>
    /// The certificate to sign with. Null signs ad hoc, as codesign -s - does: a Mach-O file or bundle gets a CodeDirectory with the adhoc flag, an empty
    /// requirement set and no CMS, so it is identified only by its CDHash. Other formats need a certificate.
    /// </summary>
    public required X509Certificate2? Certificate { get; set; }

    // ReSharper disable once UnusedAutoPropertyAccessor.Global // Public API
    /// <summary>The private key to use. You need to set this if you want to provide a custom private key implementation, such as using a HSM.</summary>
    public AsymmetricAlgorithm? PrivateKey { get; set; }

    /// <summary>
    /// The hash algorithm to use when creating the signature. It defaults to SHA-256. For a Mach-O file it is the CodeDirectory hash; when it is not set, the
    /// CodeDirectories are chosen as codesign chooses them without --digest-algorithm: a SHA-1 CodeDirectory and an alternate SHA-256 one when any architecture
    /// targets a system older than macOS 10.11.4, iOS or tvOS 11, or watchOS 12, which do not all know SHA-256, and SHA-256 alone otherwise.
    /// </summary>
    public HashAlgorithmName HashAlgorithm
    {
        get => _hashAlgorithm ?? HashAlgorithmName.SHA256;
        set => _hashAlgorithm = value;
    }

    /// <summary>True when <see cref="HashAlgorithm" /> was set, as codesign's --digest-algorithm is given.</summary>
    internal bool HasHashAlgorithm => _hashAlgorithm != null;

    /// <summary>The optional RFC3161 timestamp configuration</summary>
    public TimestampOptions? Timestamp { get; set; }

    /// <summary>Controls how an existing signature is handled. The default preserves the historical fail-fast behavior.</summary>
    public ExistingSignatureBehavior ExistingSignatureBehavior { get; set; }

    /// <summary>
    /// Intermediate CA certificates to build the certificate chain with and include in the signature, for a certificate that was not issued directly by a root.
    /// For Mach-O files and bundles, the chain also decides the anchor of the default designated requirement.
    /// </summary>
    public IEnumerable<X509Certificate2>? AdditionalCertificates { get; set; }

    /// <summary>
    /// The description of the signed content, as signtool /d takes it, which Windows shows as the program name when it asks for consent. Authenticode only (PE files
    /// and scripts): it is written in the SpcSpOpusInfo attribute.
    /// </summary>
    public string? Description { get; set; }

    /// <summary>A URL with more information about the signed content, as signtool /du takes it. Authenticode only: it is written in the SpcSpOpusInfo attribute.</summary>
    public Uri? DescriptionUrl { get; set; }

    /// <summary>A bool indicating if the underlying key provider can ask for PIN or not</summary>
    public bool Silent { get; set; } = true;
}