using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;
using Genbox.FastCodeSign.Extensions;
using Genbox.FastCodeSign.Abstracts;
using Genbox.FastCodeSign.Enums;
using Genbox.FastCodeSign.Internal.WinPe;
using Genbox.FastCodeSign.Models;

namespace Genbox.FastCodeSign.Internal;

internal sealed class SignatureVerification(IFormatHandler handler, IContext context, CodeSignVerificationOptions options)
{
    private const string Rfc3161TimestampTokenOid = "1.2.840.113549.1.9.16.2.14";
    private const string TimeStampingEkuOid = "1.3.6.1.5.5.7.3.8";
    private const int MaximumVerificationDepth = 16;
    private const int MaximumVerifiedSigners = 256;
    private readonly HashSet<string> _nestedCms = new HashSet<string>(StringComparer.Ordinal);
    private int _signerCount;

    internal List<SignerVerificationResult> Results { get; } = new List<SignerVerificationResult>();

    internal static int FindSignatureIndex(IReadOnlyList<byte[]> signatures, SignedCms cms)
    {
        byte[] encoded = cms.Encode();
        for (int i = 0; i < signatures.Count; i++)
        {
            if (MatchesSignature(signatures[i], encoded))
                return i;
        }

        return -1;
    }

    private static bool MatchesSignature(byte[] embedded, byte[] encoded)
    {
        if (embedded.AsSpan().SequenceEqual(encoded))
            return true;

        // A BER-encoded CMS (including Apple's indefinite-length encoding) may change on re-encoding.
        SignedCms candidate = new SignedCms();
        candidate.Decode(embedded);
        return candidate.Encode().AsSpan().SequenceEqual(encoded);
    }

    internal void VerifyCms(ReadOnlySpan<byte> data, SignedCms signedCms, int signatureIndex, int depth, bool nested)
    {
        if (depth > MaximumVerificationDepth)
            throw new InvalidDataException("The nested CMS signature depth exceeds the supported limit.");

        if (nested && !_nestedCms.Add(Convert.ToHexString(SHA256.HashData(signedCms.Encode()))))
            throw new InvalidDataException("The CMS signature contains a repeated nested signature.");

        if (nested)
        {
            handler.CheckSignature(context, data, signedCms);
            if (!handler.ExtractHashFromSignedCms(signedCms, out byte[]? expectedDigest, out HashAlgorithmName hashAlgorithm) || !expectedDigest.SequenceEqual(handler.ComputeNestedHash(context, data, hashAlgorithm, signatureIndex)))
                throw new CryptographicException("The nested CMS digest does not match the file content.");

            handler.CheckSignedContent(context, data, signedCms);
        }

        foreach (SignerInfo signerInfo in signedCms.SignerInfos)
            VerifySigner(data, signerInfo, signedCms.Certificates, signatureIndex, depth);
    }

    private void VerifySigner(ReadOnlySpan<byte> data, SignerInfo signerInfo, X509Certificate2Collection certificates, int signatureIndex, int depth)
    {
        if (depth > MaximumVerificationDepth)
            throw new InvalidDataException("The CMS signer depth exceeds the supported limit.");

        if (++_signerCount > MaximumVerifiedSigners)
            throw new InvalidDataException("The CMS signature contains too many signers.");

        List<TimestampVerificationResult> timestamps = VerifyTimestamps(signerInfo, certificates, options);
        X509Certificate2? certificate = signerInfo.Certificate;

        if (certificate == null)
            Results.Add(new SignerVerificationResult(null, CertificateTrustStatus.NoCertificate, [], timestamps, "The signer certificate is not present in the CMS."));
        else
        {
            DateTime? verificationTime = options.VerificationTime;

            if (options.UseTimestampTime)
            {
                TimestampVerificationResult? timestamp = timestamps.FirstOrDefault(static result => result.Status == TimestampVerificationStatus.Trusted);
                if (timestamp?.Timestamp is DateTimeOffset timestampTime)
                    verificationTime = timestampTime.UtcDateTime;
            }

            try
            {
                bool considerExpiration = (options.ConsiderExpiration ?? handler.ConsidersExpirationByDefault) || handler.ForcesExpirationCheck(context, data, signatureIndex);
                bool trusted = BuildChain(certificate, certificates, options, verificationTime, options.ApplicationPolicyOids, considerExpiration, out X509ChainStatus[] statuses);
                string? error = trusted ? null : "The signer certificate chain is not trusted.";

                // X509Chain takes a certificate without an EKU extension as valid for every usage
                if (trusted && handler.RequiresExplicitExtendedKeyUsage && !options.ApplicationPolicyOids.All(certificate.HasExtendedKeyUsage))
                {
                    trusted = false;
                    error = "The signer certificate does not list the required extended key usages.";
                }

                Results.Add(new SignerVerificationResult(certificate, trusted ? CertificateTrustStatus.Trusted : CertificateTrustStatus.Untrusted, statuses, timestamps, error));
            }
            catch (Exception ex) when (ex is CryptographicException or ArgumentException)
            {
                Results.Add(new SignerVerificationResult(certificate, CertificateTrustStatus.Untrusted, [], timestamps, ex.Message));
            }
        }

        // A chosen signature is verified alone, as signtool verify /ds does
        if (options.SignatureIndex != null)
            return;

        foreach (CryptographicAttributeObject attribute in signerInfo.UnsignedAttributes)
        {
            if (attribute.Oid.Value != OidConstants.MsNestedSignature)
                continue;

            foreach (AsnEncodedData value in attribute.Values)
                VerifyCms(data, DecodeNestedCms(value.RawData), signatureIndex, depth + 1, true);
        }
    }

    private static List<TimestampVerificationResult> VerifyTimestamps(SignerInfo signerInfo, X509Certificate2Collection certificates, CodeSignVerificationOptions options)
    {
        List<TimestampVerificationResult> results = new List<TimestampVerificationResult>();

        // Docs/authenticode_pe.pdf, "Authenticode Timestamp" and "Timestamp Processing": a PKCS#9 countersignature is a legacy
        // timestamp. Its certificate must chain with the time stamping EKU, and it is checked at the time it asserts.
        for (int i = 0; i < signerInfo.CounterSignerInfos.Count; i++)
            results.Add(VerifyCounterSignature(signerInfo, i, signerInfo.CounterSignerInfos[i], certificates, options));

        foreach (CryptographicAttributeObject attribute in signerInfo.UnsignedAttributes)
        {
            if (attribute.Oid.Value != OidConstants.MsCounterSign && attribute.Oid.Value != Rfc3161TimestampTokenOid)
                continue;

            foreach (AsnEncodedData value in attribute.Values)
            {
                try
                {
                    SignedCms timestampCms;
                    DateTimeOffset timestamp;
                    X509Certificate2? certificate;

                    if (Rfc3161TimestampToken.TryDecode(value.RawData, out Rfc3161TimestampToken? token, out _))
                    {
                        timestampCms = token.AsSignedCms();
                        timestamp = token.TokenInfo.Timestamp;

                        if (!token.VerifySignatureForSignerInfo(signerInfo, out certificate, timestampCms.Certificates) || certificate == null)
                        {
                            results.Add(new TimestampVerificationResult(TimestampVerificationStatus.Invalid, timestamp, certificate, [], "The RFC3161 timestamp does not match the signer."));
                            continue;
                        }
                    }
                    else
                    {
                        // .NET also refuses tokens that Windows accepts, such as those whose authority certificate has a non-critical timestamping EKU
                        string? error = WindowsTimestamps.CheckRfc3161Token(value.RawData, signerInfo, out SignedCms? cms, out DateTimeOffset? time, out certificate);
                        if (error != null || cms == null || time is not DateTimeOffset checkedTime || certificate == null)
                        {
                            results.Add(new TimestampVerificationResult(TimestampVerificationStatus.Invalid, time, certificate, [], error ?? "The RFC3161 timestamp token is invalid."));
                            continue;
                        }

                        timestampCms = cms;
                        timestamp = checkedTime;
                    }

                    if (!HasTimestampingUsage(certificate))
                    {
                        results.Add(new TimestampVerificationResult(TimestampVerificationStatus.Invalid, timestamp, certificate, [], "The timestamp authority certificate does not have the required RFC3161 extended key usage profile."));
                        continue;
                    }

                    bool trusted = BuildChain(certificate, timestampCms.Certificates, options, timestamp.UtcDateTime, [TimeStampingEkuOid], true, out X509ChainStatus[] statuses);
                    results.Add(new TimestampVerificationResult(trusted ? TimestampVerificationStatus.Trusted : TimestampVerificationStatus.Untrusted, timestamp, certificate, statuses, trusted ? null : "The timestamp authority certificate chain is not trusted."));
                }
                catch (Exception ex) when (ex is CryptographicException or ArgumentException)
                {
                    results.Add(new TimestampVerificationResult(TimestampVerificationStatus.Invalid, null, null, [], ex.Message));
                }
            }
        }

        return results;
    }

    private static TimestampVerificationResult VerifyCounterSignature(SignerInfo parent, int index, SignerInfo counterSigner, X509Certificate2Collection certificates, CodeSignVerificationOptions options)
    {
        X509Certificate2? certificate = counterSigner.Certificate;

        try
        {
            // Also checks that the messageDigest attribute is the hash of the parent signer's encryptedDigest
            counterSigner.CheckSignature(true);
        }
        catch (CryptographicException ex)
        {
            // Windows also accepts an RSA signature over the bare hash, without its DigestInfo
            if (!WindowsTimestamps.IsValidBareHashCounterSignature(parent, index, counterSigner))
                return new TimestampVerificationResult(TimestampVerificationStatus.Invalid, null, certificate, [], ex.Message);
        }

        DateTimeOffset? signingTime = null;

        foreach (CryptographicAttributeObject attribute in counterSigner.SignedAttributes)
        {
            foreach (AsnEncodedData value in attribute.Values)
            {
                if (value is Pkcs9SigningTime time)
                    signingTime = new DateTimeOffset(time.SigningTime.ToUniversalTime(), TimeSpan.Zero);
            }
        }

        if (certificate == null)
            return new TimestampVerificationResult(TimestampVerificationStatus.Invalid, signingTime, null, [], "The counter-signature certificate is not present in the CMS.");

        if (signingTime is not DateTimeOffset timestamp)
            return new TimestampVerificationResult(TimestampVerificationStatus.Invalid, null, certificate, [], "The counter-signature does not contain a signing time.");

        try
        {
            bool trusted = BuildChain(certificate, certificates, options, timestamp.UtcDateTime, [TimeStampingEkuOid], true, out X509ChainStatus[] statuses);
            return new TimestampVerificationResult(trusted ? TimestampVerificationStatus.Trusted : TimestampVerificationStatus.Untrusted, timestamp, certificate, statuses, trusted ? null : "The counter-signature certificate chain is not trusted.");
        }
        catch (Exception ex) when (ex is CryptographicException or ArgumentException)
        {
            return new TimestampVerificationResult(TimestampVerificationStatus.Invalid, timestamp, certificate, [], ex.Message);
        }
    }

    /// <summary>Gets the signature at <paramref name="index" /> as Windows numbers them, or null when there is none.</summary>
    internal static SignedCms? SelectSignature(SignedCms primary, int index)
    {
        if (index == 0)
            return primary;

        AsnEncodedData[] nested = NestedSignatures.GetInIndexOrder(primary.SignerInfos[0]);
        return index <= nested.Length ? DecodeNestedCms(nested[index - 1].RawData) : null;
    }

    private static SignedCms DecodeNestedCms(ReadOnlySpan<byte> encoded)
    {
        if (!AsnDecoder.TryReadEncodedValue(encoded, AsnEncodingRules.BER, out Asn1Tag tag, out _, out _, out int bytesConsumed) || !tag.HasSameClassAndValue(Asn1Tag.Sequence) || encoded.Length != bytesConsumed)
            throw new InvalidDataException("The nested CMS signature is malformed.");

        SignedCms nestedCms = new SignedCms();
        nestedCms.Decode(encoded);
        return nestedCms;
    }

    // RFC 3161 requires the timestamping EKU alone and critical, but Windows also accepts it non-critical, as Microsoft's timestamp authority issued it
    private static bool HasTimestampingUsage(X509Certificate2 certificate)
    {
        X509EnhancedKeyUsageExtension[] ekuExtensions = certificate.Extensions.OfType<X509EnhancedKeyUsageExtension>().ToArray();
        return ekuExtensions.Length == 1 && ekuExtensions[0].EnhancedKeyUsages.Count == 1 && ekuExtensions[0].EnhancedKeyUsages[0].Value == TimeStampingEkuOid;
    }

    private static bool BuildChain(X509Certificate2 certificate, X509Certificate2Collection extraCertificates, CodeSignVerificationOptions options, DateTime? verificationTime, IEnumerable<string> applicationPolicyOids, bool considerExpiration, out X509ChainStatus[] statuses)
    {
        using X509Chain chain = new X509Chain();
        X509ChainPolicy policy = chain.ChainPolicy;
        policy.RevocationMode = options.RevocationMode;
        policy.RevocationFlag = options.RevocationFlag;
        policy.TrustMode = options.TrustMode;
        policy.ExtraStore.AddRange(extraCertificates);
        foreach (X509Certificate2 root in options.CustomTrustRoots)
            policy.CustomTrustStore.Add(root);
        foreach (string oid in applicationPolicyOids)
            policy.ApplicationPolicy.Add(new Oid(oid));
        if (verificationTime.HasValue)
            policy.VerificationTime = verificationTime.Value;

        // The chain statuses still report the expiry
        if (!considerExpiration)
            policy.VerificationFlags |= X509VerificationFlags.IgnoreNotTimeValid | X509VerificationFlags.IgnoreCtlNotTimeValid;

        bool trusted = chain.Build(certificate);
        statuses = chain.ChainStatus.ToArray();
        return trusted;
    }
}