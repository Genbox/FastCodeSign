using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;

namespace Genbox.FastCodeSign.Differential.Tests.Code;

/// <summary>
/// Compares the unsigned attributes of two SignerInfos, which hold the RFC 3161 timestamp when one was requested.
/// <see cref="TimestampAuthority" /> answers deterministically, so the tokens differ only by what the requests differ in: the nonce, which each client picks at random,
/// and the message imprint, which is the digest of the signer's own signature value. Each side's imprint is checked against its own signature;
/// everything else must be equal, and with equal imprints and no nonces the tokens must be byte-identical.
/// </summary>
internal static class TimestampComparer
{
    // szOID_RFC3161_counterSign: Authenticode's unsigned attribute for an RFC 3161 token
    private const string Rfc3161CounterSignOid = "1.3.6.1.4.1.311.3.3.1";

    // id-aa-timeStampToken (RFC 3161 appendix A): the standard unsigned attribute, which codesign uses
    internal const string TimeStampTokenOid = "1.2.840.113549.1.9.16.2.14";

    internal static void Compare(List<string> diffs, string name, byte[]? windowsAttributes, byte[] windowsSignature, byte[]? ourAttributes, byte[] ourSignature, HashAlgorithmName? timestampHash, ref KnownDifference observed, string reference = "Windows", string attributeOid = Rfc3161CounterSignOid)
    {
        if (timestampHash is not HashAlgorithmName hash)
        {
            if (windowsAttributes != null || ourAttributes != null)
                diffs.Add($"{name} has unsigned attributes although no timestamp was requested: {reference} {(windowsAttributes == null ? "none" : "some")}, FastCodeSign {(ourAttributes == null ? "none" : "some")}");

            return;
        }

        Token? w = ReadToken(diffs, $"{name} {reference}", windowsAttributes, windowsSignature, hash, attributeOid);
        Token? o = ReadToken(diffs, $"{name} FastCodeSign", ourAttributes, ourSignature, hash, attributeOid);

        if (w == null || o == null)
            return;

        if (w.Encoded.AsSpan().SequenceEqual(o.Encoded))
            return;

        Rfc3161TimestampTokenInfo wi = w.Value.TokenInfo;
        Rfc3161TimestampTokenInfo oi = o.Value.TokenInfo;

        // The TSA echoes these from the request
        bool knownNonce = !wi.GetNonce().HasValue && oi.GetNonce().HasValue && Tolerate(KnownDifference.TimestampNonce, ref observed);
        if (wi.GetNonce().HasValue != oi.GetNonce().HasValue && !knownNonce)
            diffs.Add($"{name} timestamp nonce: {reference} {(wi.GetNonce().HasValue ? "sends one" : "sends none")}, FastCodeSign {(oi.GetNonce().HasValue ? "sends one" : "sends none")}");

        int wCertificates = w.Value.AsSignedCms().Certificates.Count;
        int oCertificates = o.Value.AsSignedCms().Certificates.Count;
        if (wCertificates != oCertificates)
            diffs.Add($"{name} timestamp certReq: the {reference} token has {wCertificates} certificates, the FastCodeSign token {oCertificates}");

        bool sameImprint = wi.GetMessageHash().Span.SequenceEqual(oi.GetMessageHash().Span);
        if (sameImprint && !wi.GetNonce().HasValue && !oi.GetNonce().HasValue)
            diffs.Add($"{name} timestamp tokens differ although the requests are equal");
    }

    private static bool Tolerate(KnownDifference difference, ref KnownDifference observed)
    {
        observed |= difference;
        return KnownDifferences.IsTolerated(difference);
    }

    private static Token? ReadToken(List<string> diffs, string side, byte[]? attributes, byte[] signature, HashAlgorithmName hash, string attributeOid)
    {
        if (attributes == null)
        {
            diffs.Add($"{side} signer has no timestamp");
            return null;
        }

        try
        {
            // unsignedAttrs [1] IMPLICIT SET OF Attribute, Attribute ::= SEQUENCE { attrType, attrValues SET OF }
            AsnReader root = new AsnReader(attributes, AsnEncodingRules.DER);
            AsnReader set = root.ReadSetOf(true, new Asn1Tag(TagClass.ContextSpecific, 1, true));
            root.ThrowIfNotEmpty();

            AsnReader attribute = set.ReadSequence();
            string oid = attribute.ReadObjectIdentifier();
            AsnReader values = attribute.ReadSetOf(true);
            byte[] encoded = values.ReadEncodedValue().ToArray();
            values.ThrowIfNotEmpty();
            attribute.ThrowIfNotEmpty();

            if (set.HasData)
                diffs.Add($"{side} signer has more than one unsigned attribute");

            if (oid != attributeOid)
                diffs.Add($"{side} timestamp attribute is {oid}, not {attributeOid}");

            if (!Rfc3161TimestampToken.TryDecode(encoded, out Rfc3161TimestampToken? token, out int consumed) || consumed != encoded.Length)
            {
                diffs.Add($"{side} timestamp attribute is not an RFC 3161 token");
                return null;
            }

            Rfc3161TimestampTokenInfo info = token.TokenInfo;
            if (info.HashAlgorithmId.Value != hash.ToOid())
                diffs.Add($"{side} timestamp message imprint uses {info.HashAlgorithmId.Value}, not the requested {hash.Name}");
            else if (!info.GetMessageHash().Span.SequenceEqual(CryptographicOperations.HashData(hash, signature)))
                diffs.Add($"{side} timestamp message imprint is not the {hash.Name} of the signature value");

            return new Token(token, encoded);
        }
        catch (Exception ex) when (ex is AsnContentException or CryptographicException)
        {
            diffs.Add($"{side} unsigned attributes are not valid DER: {ex.Message}");
            return null;
        }
    }

    private static string ToOid(this HashAlgorithmName hash) => hash.Name switch
    {
        "SHA1" => "1.3.14.3.2.26",
        "SHA256" => "2.16.840.1.101.3.4.2.1",
        "SHA384" => "2.16.840.1.101.3.4.2.2",
        "SHA512" => "2.16.840.1.101.3.4.2.3",
        _ => throw new NotSupportedException(hash.Name)
    };

    private sealed record Token(Rfc3161TimestampToken Value, byte[] Encoded);
}
