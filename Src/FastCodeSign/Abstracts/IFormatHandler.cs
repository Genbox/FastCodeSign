using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using Genbox.FastCodeSign.Enums;
using Genbox.FastCodeSign.Internal.Helpers;
using Genbox.FastCodeSign.Models;

namespace Genbox.FastCodeSign.Abstracts;

/// <summary>
/// This is the low-level API for format handlers.
/// It provides implementers with a small cross-section of responsibilities when implementing a handler.
/// </summary>
public interface IFormatHandler
{
    int MinValidSize { get; }
    string[] ValidExt { get; }
    bool IsValidHeader(ReadOnlySpan<byte> data);

    /// <summary>
    /// True when a signer certificate must list the required extended key usages itself, as Apple's code signing policy requires. Otherwise a certificate without
    /// an extended key usage extension is valid for every usage, as on Windows.
    /// </summary>
    bool RequiresExplicitExtendedKeyUsage => false;

    /// <summary>
    /// Whether a signer certificate must be within its validity period by default, when <see cref="CodeSignVerificationOptions.ConsiderExpiration" /> is not set.
    /// Windows checks it. Apple's codesign does not, unless asked to (kSecCSConsiderExpiration).
    /// </summary>
    bool ConsidersExpirationByDefault => true;

    /// <summary>Whether a signature can hold nested signatures (Ms-SpcNestedSignature), so <see cref="ExistingSignatureBehavior.Append" /> can add one.</summary>
    bool SupportsNestedSignatures => false;

    IContext GetContext(ReadOnlySpan<byte> data);

    /// <summary>Extracts the range of bytes that represent the CMS blob</summary>
    ReadOnlySpan<byte> ExtractSignature(IContext context, ReadOnlySpan<byte> data);

    /// <summary>Extracts every CMS blob represented by the format. Normal formats contain one CMS.</summary>
    IReadOnlyList<byte[]> ExtractSignatures(IContext context, ReadOnlySpan<byte> data) => [ExtractSignature(context, data).ToArray()];

    /// <summary>Computes a hash of the data as defined by the signing specification.</summary>
    byte[] ComputeHash(IContext context, ReadOnlySpan<byte> data, HashAlgorithmName hashAlgorithm);

    /// <summary>Computes the hash for a CMS extracted at <paramref name="signatureIndex" />.</summary>
    byte[] ComputeHash(IContext context, ReadOnlySpan<byte> data, HashAlgorithmName hashAlgorithm, int signatureIndex)
        => ComputeHash(context, data, hashAlgorithm);

    // The digest of the content a nested signature signs. Authenticode nests signatures over the same content, but Windows signs the nested signatures of a
    // catalog over the whole encoded certificate trust list.
    internal byte[] ComputeNestedHash(IContext context, ReadOnlySpan<byte> data, HashAlgorithmName hashAlgorithm, int signatureIndex)
        => ComputeHash(context, data, hashAlgorithm, signatureIndex);

    /// <summary>Remove the signature from the data.</summary>
    /// <returns>The number of bytes removed. It is used by the higher-level APIs for truncation of the file.</returns>
    long RemoveSignature(IContext context, Span<byte> data);

    /// <summary>
    /// Removes a signature and resizes the allocation. This low-level operation mutates the allocation immediately.
    /// Callers that require atomic replacement should stage work in a separate allocation first.
    /// </summary>
    long RemoveSignature(IContext context, IAllocation allocation)
    {
        ArgumentNullException.ThrowIfNull(allocation);

        Span<byte> data = allocation.GetSpan();
        long delta = RemoveSignature(context, data);
        allocation.SetLength(checked((uint)(data.Length - delta)));
        return delta;
    }

    /// <summary>The handler can add properties to the CMS signer object which are needed to envelope the signature.</summary>
    /// <param name="context">The context</param>
    /// <param name="data">The data</param>
    /// <param name="signOptions"></param>
    /// <param name="formatOptions"></param>
    /// <param name="configureSigner">An action to modify the CmsSigner object before signing</param>
    /// <returns>The ContentInfo object to sign in the CMS structure</returns>
    Signature CreateSignature(IContext context, ReadOnlySpan<byte> data, SignOptions signOptions, IFormatOptions? formatOptions = null, Action<CmsSigner>? configureSigner = null);

    // The provider passes the file name it was given, from which a Mach-O file derives its identifier
    internal Signature CreateSignature(IContext context, ReadOnlySpan<byte> data, SignOptions signOptions, IFormatOptions? formatOptions, Action<CmsSigner>? configureSigner, string? fileName)
        => CreateSignature(context, data, signOptions, formatOptions, configureSigner);

    // Creates a signature to nest in the existing one (signtool /as), from the data without its signature
    internal Signature CreateNestedSignature(IContext context, ReadOnlySpan<byte> data, SignOptions signOptions, IFormatOptions? formatOptions, Action<CmsSigner>? configureSigner, string? fileName)
        => CreateSignature(context, data, signOptions, formatOptions, configureSigner, fileName);

    /// <summary>Writes the encoded CMS structure into a signature structure.</summary>
    void WriteSignature(IContext context, IAllocation allocation, Signature signature);

    /// <summary>Verifies the CMS signature bytes independently of certificate trust.</summary>
    void CheckSignature(IContext context, ReadOnlySpan<byte> data, SignedCms signedCms)
    {
        ArgumentNullException.ThrowIfNull(signedCms);

        if (signedCms.SignerInfos.Count == 0)
            throw new CryptographicException("The CMS does not contain a signer.");

        CmsHelper.CheckSigners(signedCms);
    }

    // Checks what the signed content says about the file beyond its digest, such as PE page hashes. Called once the digest matches.
    internal void CheckSignedContent(IContext context, ReadOnlySpan<byte> data, SignedCms signedCms)
    {
    }

    // True for a signature without a CMS, such as a Mach-O ad hoc signature, which only its CodeDirectory binds
    internal bool IsAdHocSigned(IContext context, ReadOnlySpan<byte> data) => false;

    // Checks an ad hoc signature against the file, and throws when it does not match
    internal void CheckAdHocSignature(IContext context, ReadOnlySpan<byte> data) => throw new NotSupportedException("The format has no ad hoc signatures.");

    // True when the signature at the index makes every verification check certificate expiry, as a Mach-O CodeDirectory with the expires flag (CS_EXPIRES) does
    internal bool ForcesExpirationCheck(IContext context, ReadOnlySpan<byte> data, int signatureIndex) => false;

    /// <summary>Reads what the options keep from the signature, before it is removed for a new one.</summary>
    internal IFormatOptions? PreserveMetadata(IContext context, ReadOnlySpan<byte> data, IFormatOptions? options) => options;

    // The provider already knows the source slice when decoding an embedded signature.
    internal void CheckEmbeddedSignature(IContext context, ReadOnlySpan<byte> data, SignedCms signedCms, int index)
        => CheckSignature(context, data, signedCms);

    /// <summary>Extracts the hash from a signed CMS structure. File formats usually save it in an attribute or as part of the ContentInfo.</summary>
    /// <param name="signedCms">The CMS structure</param>
    /// <param name="digest">The digest</param>
    /// <param name="algo">The algorithm that was used to originally create the digest</param>
    /// <returns>True, if it was possible to find the hash, otherwise false.</returns>
    bool ExtractHashFromSignedCms(SignedCms signedCms, [NotNullWhen(true)]out byte[]? digest, out HashAlgorithmName algo);
}