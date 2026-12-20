using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using Genbox.FastCodeSign.Internal;
using Genbox.FastCodeSign.Internal.WinPe.Spc;
using Genbox.FastCodeSign.Models;

namespace Genbox.FastCodeSign.Extensions;

public static class SignatureExtensions
{
    /// <summary>Applies an RFC3161 timestamp to every signer in a signature.</summary>
    public static async Task ApplyTimestampAsync(this Signature signature, TimestampOptions timestampOptions, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(signature);
        ArgumentNullException.ThrowIfNull(timestampOptions);
        await ApplyTimestampAsync(signature.SignedCmsSignatures, timestampOptions, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Applies an RFC3161 timestamp to every signer in a bundle signature.</summary>
    public static async Task ApplyTimestampAsync(this BundleSignature signature, TimestampOptions timestampOptions, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(signature);
        ArgumentNullException.ThrowIfNull(timestampOptions);

        await ApplyTimestampAsync(signature.Signatures.SelectMany(static item => item.SignedCmsSignatures), timestampOptions, cancellationToken).ConfigureAwait(false);
    }

    internal static async Task ApplyTimestampAsync(IEnumerable<SignedCms> signedCmsSignatures, TimestampOptions timestampOptions, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(timestampOptions.TimestampAuthorityUri, nameof(timestampOptions));
        ValidateTimeout(timestampOptions.Timeout);
        ValidateMaximumResponseSize(timestampOptions.MaximumResponseSizeBytes);
        cancellationToken.ThrowIfCancellationRequested();

        HttpClient? configuredClient = timestampOptions.HttpClient;
        HttpClient client = configuredClient ?? new HttpClient();
        HttpClient? ownedClient = configuredClient == null ? client : null;

        try
        {
            List<(SignerInfo SignerInfo, AsnEncodedData Attribute)> attributes = new List<(SignerInfo, AsnEncodedData)>();

            foreach (SignedCms signedCms in signedCmsSignatures)
            {
                string attributeOid = GetTimestampAttributeOid(signedCms);

                foreach (SignerInfo signerInfo in signedCms.SignerInfos)
                    attributes.Add((signerInfo, await GetTimestampAttributeAsync(signerInfo, attributeOid, timestampOptions, client, cancellationToken).ConfigureAwait(false)));
            }

            cancellationToken.ThrowIfCancellationRequested();
            foreach ((SignerInfo signerInfo, AsnEncodedData attribute) in attributes)
                signerInfo.AddUnsignedAttribute(attribute);
        }
        finally
        {
            ownedClient?.Dispose();
        }
    }

    // Authenticode (PE, scripts and catalogs) stores the RFC3161 token under szOID_RFC3161_counterSign. Everything else, such as Apple code
    // signatures, uses id-aa-timeStampToken from RFC 3161 appendix A, which is what Apple's SecCmsSignerInfoAddTimeStamp writes.
    private static string GetTimestampAttributeOid(SignedCms signedCms) => IsAuthenticode(signedCms) ? OidConstants.MsCounterSign : OidConstants.Rfc3161TimestampToken;

    // The nested signatures of a catalog are detached id-data, as Apple's are, but their signers carry SpcSpOpusInfo, as every Authenticode signer does
    private static bool IsAuthenticode(SignedCms signedCms)
    {
        if (signedCms.ContentInfo.ContentType.Value is OidConstants.SpcIndirectData or OidConstants.CertificateTrustList)
            return true;

        foreach (SignerInfo signerInfo in signedCms.SignerInfos)
        {
            foreach (CryptographicAttributeObject attribute in signerInfo.SignedAttributes)
            {
                if (attribute.Oid.Value == SpcSpOpusInfo.ObjectIdentifier.Value)
                    return true;
            }
        }

        return false;
    }

    private static Task<AsnEncodedData> GetTimestampAttributeAsync(SignerInfo signerInfo, string attributeOid, TimestampOptions timestampOptions, HttpClient client, CancellationToken cancellationToken)
    {
        if (timestampOptions.Timeout is not TimeSpan timeout)
            return signerInfo.GetTimestampAttributeAsync(timestampOptions.TimestampAuthorityUri, timestampOptions.HashAlgorithm, client, timestampOptions.MaximumResponseSizeBytes, timestampOptions.RequireResponseContentType, timestampOptions.UseNonce, attributeOid, cancellationToken);

        return GetTimestampAttributeWithTimeoutAsync(signerInfo, attributeOid, timestampOptions.TimestampAuthorityUri, timestampOptions.HashAlgorithm, client, timestampOptions.MaximumResponseSizeBytes, timestampOptions.RequireResponseContentType, timestampOptions.UseNonce, timeout, cancellationToken);
    }

    private static async Task<AsnEncodedData> GetTimestampAttributeWithTimeoutAsync(SignerInfo signerInfo, string attributeOid, Uri timestampAuthorityUri, HashAlgorithmName hashAlgorithm, HttpClient client, int maximumResponseSizeBytes, bool requireResponseContentType, bool useNonce, TimeSpan timeout, CancellationToken cancellationToken)
    {
        using CancellationTokenSource timeoutCancellation = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeoutCancellation.CancelAfter(timeout);
        return await signerInfo.GetTimestampAttributeAsync(timestampAuthorityUri, hashAlgorithm, client, maximumResponseSizeBytes, requireResponseContentType, useNonce, attributeOid, timeoutCancellation.Token).ConfigureAwait(false);
    }

    private static void ValidateTimeout(TimeSpan? timeout)
    {
        if (timeout is not TimeSpan value)
            return;

        if (value < TimeSpan.Zero || value > TimeSpan.FromMilliseconds(uint.MaxValue - 1))
            throw new ArgumentOutOfRangeException(nameof(timeout), "Timeout must be non-negative and no greater than the maximum supported cancellation timeout.");
    }

    private static void ValidateMaximumResponseSize(int maximumResponseSizeBytes)
    {
        if (maximumResponseSizeBytes <= 0)
            throw new ArgumentOutOfRangeException(nameof(maximumResponseSizeBytes), "The maximum response size must be positive.");
    }
}