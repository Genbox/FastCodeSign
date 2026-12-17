using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using Genbox.FastCodeSign.Abstracts;
using Genbox.FastCodeSign.Internal;
using Genbox.FastCodeSign.Internal.Catalog;
using Genbox.FastCodeSign.Internal.Helpers;
using Genbox.FastCodeSign.Internal.WinPe;
using Genbox.FastCodeSign.Models;

namespace Genbox.FastCodeSign.Handlers;

/// <summary>
/// Handles signatures of Windows catalog files (cat), as the catalog SIP signs them. A catalog is PKCS #7 SignedData over a certificate trust list of file hashes, so
/// the signature signs the list itself instead of an SpcIndirectDataContent, and the whole file is the signature.
/// </summary>
public sealed class CatalogFormatHandler : IFormatHandler
{
    public int MinValidSize => 32;
    bool IFormatHandler.SupportsNestedSignatures => true;
    public string[] ValidExt => ["cat"];
    public bool IsValidHeader(ReadOnlySpan<byte> data) => data[0] == 0x30 && CatalogContext.IsCatalog(data);

    IContext IFormatHandler.GetContext(ReadOnlySpan<byte> data) => CatalogContext.Create(data);

    ReadOnlySpan<byte> IFormatHandler.ExtractSignature(IContext context, ReadOnlySpan<byte> data) => context.IsSigned ? data : ReadOnlySpan<byte>.Empty;

    // The primary signature digests the content octets of the list, like any PKCS #7 content
    byte[] IFormatHandler.ComputeHash(IContext context, ReadOnlySpan<byte> data, HashAlgorithmName hashAlgorithm)
    {
        CatalogContext obj = (CatalogContext)context;
        return CryptographicOperations.HashData(hashAlgorithm, data.Slice(obj.ContentOffset, obj.ContentLength));
    }

    // Windows signs a nested signature as detached id-data over the whole encoded list, with its tag and length
    byte[] IFormatHandler.ComputeNestedHash(IContext context, ReadOnlySpan<byte> data, HashAlgorithmName hashAlgorithm, int signatureIndex)
    {
        CatalogContext obj = (CatalogContext)context;
        return CryptographicOperations.HashData(hashAlgorithm, data.Slice(obj.CtlOffset, obj.CtlLength));
    }

    long IFormatHandler.RemoveSignature(IContext context, Span<byte> data)
    {
        CatalogContext obj = (CatalogContext)context;
        byte[] unsigned = CatalogContext.EncodeUnsigned(data.Slice(obj.CtlOffset, obj.CtlLength));

        unsigned.CopyTo(data);
        data[unsigned.Length..].Clear();
        return data.Length - unsigned.Length;
    }

    void IFormatHandler.WriteSignature(IContext context, IAllocation allocation, Signature signature)
    {
        CatalogContext obj = (CatalogContext)context;
        SignedCms signedCms = signature.SignedCms ?? throw new InvalidOperationException("The signature has no CMS.");

        if (signedCms.ContentInfo.ContentType.Value != OidConstants.CertificateTrustList || !signedCms.ContentInfo.Content.AsSpan().SequenceEqual(allocation.GetReadOnlySpan().Slice(obj.CtlOffset, obj.CtlLength)))
            throw new InvalidOperationException("The signature does not sign the certificate trust list of the catalog.");

        byte[] encoded = signedCms.Encode();
        allocation.SetLength(checked((uint)encoded.Length));
        encoded.CopyTo(allocation.GetSpan());
    }

    Signature IFormatHandler.CreateSignature(IContext context, ReadOnlySpan<byte> data, SignOptions signOptions, IFormatOptions? formatOptions, Action<CmsSigner>? configureSigner)
    {
        CatalogContext obj = (CatalogContext)context;
        CmsSigner signer = AuthenticodeCms.CreateSigner(signOptions);
        configureSigner?.Invoke(signer);

        return new Signature(AuthenticodeCms.Sign(new Oid(OidConstants.CertificateTrustList), data.Slice(obj.CtlOffset, obj.CtlLength).ToArray(), signer, signOptions.Silent), null);
    }

    Signature IFormatHandler.CreateNestedSignature(IContext context, ReadOnlySpan<byte> data, SignOptions signOptions, IFormatOptions? formatOptions, Action<CmsSigner>? configureSigner, string? fileName)
    {
        CatalogContext obj = (CatalogContext)context;
        CmsSigner signer = AuthenticodeCms.CreateSigner(signOptions);
        configureSigner?.Invoke(signer);

        return new Signature(AuthenticodeCms.SignDetached(data.Slice(obj.CtlOffset, obj.CtlLength).ToArray(), signer, signOptions.Silent), null);
    }

    void IFormatHandler.CheckSignature(IContext context, ReadOnlySpan<byte> data, SignedCms signedCms)
    {
        ArgumentNullException.ThrowIfNull(signedCms);

        if (signedCms.SignerInfos.Count == 0)
            throw new CryptographicException("The CMS does not contain a signer.");

        CatalogContext obj = (CatalogContext)context;

        if (signedCms.ContentInfo.ContentType.Value == OidConstants.CertificateTrustList)
        {
            // The primary signature is the file, but a CMS from elsewhere must sign this list
            if (!signedCms.ContentInfo.Content.AsSpan().SequenceEqual(data.Slice(obj.CtlOffset, obj.CtlLength)))
                throw new CryptographicException("The CMS does not sign the certificate trust list of the catalog.");

            CmsHelper.CheckSigners(signedCms);
            return;
        }

        // A nested signature is detached, so check it over the list it signs
        if (signedCms.ContentInfo.ContentType.Value != OidConstants.Pkcs7Data || signedCms.ContentInfo.Content.Length != 0)
            throw new CryptographicException("The nested CMS is not a detached signature of the catalog.");

        SignedCms detached = new SignedCms(new ContentInfo(data.Slice(obj.CtlOffset, obj.CtlLength).ToArray()), true);
        detached.Decode(signedCms.Encode());
        CmsHelper.CheckSigners(detached);
    }

    bool IFormatHandler.ExtractHashFromSignedCms(SignedCms signedCms, [NotNullWhen(true)]out byte[]? digest, out HashAlgorithmName algo)
    {
        digest = null;
        algo = default;

        if (signedCms.SignerInfos.Count == 0)
            return false;

        SignerInfo signer = signedCms.SignerInfos[0];

        foreach (CryptographicAttributeObject attribute in signer.SignedAttributes)
        {
            foreach (AsnEncodedData value in attribute.Values)
            {
                if (value is not Pkcs9MessageDigest messageDigest)
                    continue;

                try
                {
                    algo = OidHelper.OidToHashAlgorithm(signer.DigestAlgorithm.Value!);
                }
                catch (NotSupportedException)
                {
                    return false;
                }

                digest = messageDigest.MessageDigest;
                return true;
            }
        }

        return false;
    }
}
