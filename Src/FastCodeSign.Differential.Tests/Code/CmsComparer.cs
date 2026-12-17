using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Genbox.FastCodeSign.Differential.Tests.Code;

/// <summary>
/// Compares two PKCS #7 / CMS SignedData encodings field by field, encoding details included, so a mismatch names the field that differs.
/// Both are parsed as strict DER with no data left over at any level. Each side's messageDigest and signature value are also checked on their own, because
/// the known differences change the signed attributes, so the signature values of the two sides cannot be compared directly while they remain.
/// Differences listed in <see cref="KnownDifference" /> are tolerated when <see cref="KnownDifferences.Tolerated" /> includes them, and reported as observed.
/// </summary>
internal static class CmsComparer
{
    private const string SignedDataOid = "1.2.840.113549.1.7.2";
    private const string MessageDigestOid = "1.2.840.113549.1.9.4";
    private const string SpcPeImageDataOid = "1.3.6.1.4.1.311.2.1.15";
    private const string EcPublicKeyOid = "1.2.840.10045.2.1";
    private const string SpcStatementTypeOid = "1.3.6.1.4.1.311.2.1.11";
    private const string CodeSigningEkuOid = "1.3.6.1.5.5.7.3.3";
    private static readonly byte[] Null = [0x05, 0x00];

    private static readonly Dictionary<string, HashAlgorithmName> DigestOids = new Dictionary<string, HashAlgorithmName>(StringComparer.Ordinal)
    {
        ["1.3.14.3.2.26"] = HashAlgorithmName.SHA1,
        ["2.16.840.1.101.3.4.2.1"] = HashAlgorithmName.SHA256,
        ["2.16.840.1.101.3.4.2.2"] = HashAlgorithmName.SHA384,
        ["2.16.840.1.101.3.4.2.3"] = HashAlgorithmName.SHA512
    };

    // RFC 5753 section 2.1.1 / RFC 5758 section 3.2: the signature algorithm names the digest algorithm
    private static readonly Dictionary<string, string> EcdsaOids = new Dictionary<string, string>(StringComparer.Ordinal)
    {
        ["1.3.14.3.2.26"] = "1.2.840.10045.4.1",
        ["2.16.840.1.101.3.4.2.1"] = "1.2.840.10045.4.3.2",
        ["2.16.840.1.101.3.4.2.2"] = "1.2.840.10045.4.3.3",
        ["2.16.840.1.101.3.4.2.3"] = "1.2.840.10045.4.3.4"
    };

    internal static List<string> Compare(byte[] windows, byte[] ours, X509Certificate2 certificate, bool deterministic, HashAlgorithmName? timestampHash, ref KnownDifference observed)
    {
        List<string> diffs = [];

        if (!TryRead(windows, "Windows", diffs, out SignedData? w) || !TryRead(ours, "FastCodeSign", diffs, out SignedData? o))
            return diffs;

        CheckSelf(diffs, "Windows", w, certificate);
        CheckSelf(diffs, "FastCodeSign", o, certificate);

        Check(diffs, "ContentInfo content type", w.OuterContentType, o.OuterContentType);

        if (w.Version != o.Version || w.ContentWrapped != o.ContentWrapped)
        {
            diffs.Add($"SignedData version / content form: Windows v{w.Version} {(w.ContentWrapped ? "wrapped" : "direct")}, FastCodeSign v{o.Version} {(o.ContentWrapped ? "wrapped" : "direct")}");
        }

        CompareAlgorithmLists(diffs, "digestAlgorithms", w.DigestAlgorithms, o.DigestAlgorithms, ref observed);
        Check(diffs, "content type", w.ContentType, o.ContentType);
        CompareIndirectData(diffs, w, o, ref observed);
        CheckBytes(diffs, "certificates", w.Certificates, o.Certificates);
        CheckBytes(diffs, "crls", w.Crls, o.Crls);
        Check(diffs, "signer count", w.Signers.Length, o.Signers.Length);

        for (int i = 0; i < Math.Min(w.Signers.Length, o.Signers.Length); i++)
            CompareSigner(diffs, $"signer {i}", w.Signers[i], o.Signers[i], deterministic, timestampHash, HasCodeSigningEku(certificate), ref observed);

        return diffs;
    }

    private static bool TryRead(byte[] encoded, string side, List<string> diffs, [System.Diagnostics.CodeAnalysis.NotNullWhen(true)] out SignedData? data)
    {
        try
        {
            data = SignedData.Read(encoded);
            return true;
        }
        catch (Exception ex) when (ex is AsnContentException or CryptographicException or InvalidDataException)
        {
            diffs.Add($"{side} CMS is not a strict DER SignedData: {ex.Message}");
            data = null;
            return false;
        }
    }

    /// <summary>
    /// Checks one side on its own: messageDigest must be the digest of the content, and the signature must verify over the signed attributes.
    /// PKCS #7 v1.5 section 9.3 digests the content octets of the content (without its tag and length), which is what Authenticode does;
    /// RFC 5652 section 5.4 digests the eContent OCTET STRING value.
    /// </summary>
    private static void CheckSelf(List<string> diffs, string side, SignedData data, X509Certificate2 certificate)
    {
        byte[] digested;
        if (data.ContentWrapped)
            digested = data.Content;
        else
        {
            AsnDecoder.ReadSequence(data.Content, AsnEncodingRules.DER, out int offset, out int length, out _);
            digested = data.Content.AsSpan(offset, length).ToArray();
        }

        foreach (SignerInfoData signer in data.Signers)
        {
            if (!DigestOids.TryGetValue(signer.DigestAlgorithm.Oid, out HashAlgorithmName hash))
            {
                diffs.Add($"{side} signer uses an unknown digest algorithm {signer.DigestAlgorithm.Oid}");
                continue;
            }

            Attribute? messageDigest = signer.SignedAttributes.FirstOrDefault(x => x.Oid == MessageDigestOid);
            if (messageDigest == null)
                diffs.Add($"{side} signer has no messageDigest attribute");
            else
            {
                AsnReader set = new AsnReader(messageDigest.Values, AsnEncodingRules.DER).ReadSetOf();
                byte[] value = set.ReadOctetString();
                set.ThrowIfNotEmpty();

                if (!value.AsSpan().SequenceEqual(CryptographicOperations.HashData(hash, digested)))
                    diffs.Add($"{side} messageDigest is not the {hash.Name} of the {(data.ContentWrapped ? "eContent OCTET STRING value" : "content octets")}");
            }

            if (signer.SignedAttributesEncoded == null)
            {
                diffs.Add($"{side} signer has no signed attributes");
                continue;
            }

            // The signature covers the signed attributes encoded as a SET OF, not with the [0] IMPLICIT tag they are stored with
            byte[] signed = signer.SignedAttributesEncoded.ToArray();
            signed[0] = 0x31;

            bool valid;
            using (RSA? rsa = certificate.GetRSAPublicKey())
            using (ECDsa? ecdsa = certificate.GetECDsaPublicKey())
            {
                if (rsa != null)
                    valid = rsa.VerifyData(signed, signer.Signature, hash, RSASignaturePadding.Pkcs1);
                else if (ecdsa != null)
                    valid = ecdsa.VerifyData(signed, signer.Signature, hash, DSASignatureFormat.Rfc3279DerSequence);
                else
                    throw new NotSupportedException("The test certificate has neither an RSA nor an ECDSA key.");
            }

            if (!valid)
                diffs.Add($"{side} signature value does not verify over its signed attributes with the certificate's public key");
        }
    }

    private static void CompareIndirectData(List<string> diffs, SignedData w, SignedData o, ref KnownDifference observed)
    {
        if (w.Content.AsSpan().SequenceEqual(o.Content))
            return;

        // SpcIndirectDataContent ::= SEQUENCE { data SpcAttributeTypeAndOptionalValue, messageDigest DigestInfo }
        (string wType, byte[]? wValue, AlgorithmId wAlg, byte[] wDigest) = ReadIndirectData(w.Content);
        (string oType, byte[]? oValue, AlgorithmId oAlg, byte[] oDigest) = ReadIndirectData(o.Content);

        Check(diffs, "SpcIndirectDataContent type", wType, oType);
        CompareAlgorithm(diffs, "SpcIndirectDataContent digest algorithm", wAlg, oAlg, ref observed);
        CheckBytes(diffs, "SpcIndirectDataContent digest (the file hash)", wDigest, oDigest);

        if (wValue == null || oValue == null || wValue.AsSpan().SequenceEqual(oValue))
        {
            CheckBytes(diffs, "SpcIndirectDataContent value", wValue, oValue);
            return;
        }

        if (wType == SpcPeImageDataOid && oType == SpcPeImageDataOid)
        {
            // SpcPeImageData ::= SEQUENCE { flags SpcPeImageFlags DEFAULT { includeResources }, file [0] SpcLink }
            (byte[]? wFlags, byte[] wFile) = ReadPeImageData(wValue);
            (byte[]? oFlags, byte[] oFile) = ReadPeImageData(oValue);

            CheckBytes(diffs, "SpcPeImageData file", wFile, oFile);

            CheckBytes(diffs, "SpcPeImageData flags", wFlags, oFlags);

            return;
        }

        CheckBytes(diffs, "SpcIndirectDataContent value", wValue, oValue);
    }

    private static void CompareSigner(List<string> diffs, string name, SignerInfoData w, SignerInfoData o, bool deterministic, HashAlgorithmName? timestampHash, bool codeSigningEku, ref KnownDifference observed)
    {
        Check(diffs, $"{name} version", w.Version, o.Version);
        CheckBytes(diffs, $"{name} signer identifier", w.SignerIdentifier, o.SignerIdentifier);
        CompareAlgorithm(diffs, $"{name} digest algorithm", w.DigestAlgorithm, o.DigestAlgorithm, ref observed);

        Attribute[] wAttributes = w.SignedAttributes;
        Attribute[] oAttributes = o.SignedAttributes;

        // Windows writes SpcStatementType only for a certificate with the code signing EKU, FastCodeSign always does
        if (!codeSigningEku && !wAttributes.Any(x => x.Oid == SpcStatementTypeOid) && oAttributes.Any(x => x.Oid == SpcStatementTypeOid) && Tolerate(KnownDifference.StatementTypeWithoutCodeSigningEku, ref observed))
            oAttributes = [.. oAttributes.Where(x => x.Oid != SpcStatementTypeOid)];

        string[] wOids = wAttributes.Select(x => x.Oid).ToArray();
        string[] oOids = oAttributes.Select(x => x.Oid).ToArray();

        if (!wOids.SequenceEqual(oOids))
            diffs.Add($"{name} signed attributes: Windows [{string.Join(", ", wOids)}], FastCodeSign [{string.Join(", ", oOids)}]");
        else
        {
            for (int i = 0; i < wOids.Length; i++)
            {
                // messageDigest depends on the content form; CheckSelf checks each side's value against its own content
                if (wOids[i] == MessageDigestOid)
                    continue;

                CheckBytes(diffs, $"{name} signed attribute {wOids[i]}", wAttributes[i].Values, oAttributes[i].Values);
            }
        }

        if (w.SignatureAlgorithm.Oid == EcPublicKeyOid && w.SignatureAlgorithm.Oid != o.SignatureAlgorithm.Oid)
        {
            // Windows names the key type, RFC 5753 the signature algorithm, which must match the digest algorithm and has absent parameters
            bool expected = EcdsaOids.TryGetValue(o.DigestAlgorithm.Oid, out string? ecdsaOid) && o.SignatureAlgorithm.Oid == ecdsaOid && o.SignatureAlgorithm.Parameters == null;

            if (!(expected && Tolerate(KnownDifference.EcdsaSignatureAlgorithmOid, ref observed)))
                diffs.Add($"{name} signature algorithm: Windows {w.SignatureAlgorithm.Oid}, FastCodeSign {o.SignatureAlgorithm.Oid} parameters {Hex(o.SignatureAlgorithm.Parameters)}; expected {ecdsaOid ?? "(unknown)"} with absent parameters");
        }
        else
            CompareAlgorithm(diffs, $"{name} signature algorithm", w.SignatureAlgorithm, o.SignatureAlgorithm, ref observed);

        // RSA PKCS #1 v1.5 is deterministic: the same signed attributes must give the same signature
        if (deterministic && w.SignedAttributesEncoded.AsSpan().SequenceEqual(o.SignedAttributesEncoded) && !w.Signature.AsSpan().SequenceEqual(o.Signature))
            diffs.Add($"{name} signature value differs although the signed attributes are identical");

        TimestampComparer.Compare(diffs, name, w.UnsignedAttributes, w.Signature, o.UnsignedAttributes, o.Signature, timestampHash, ref observed);
    }

    private static void CompareAlgorithmLists(List<string> diffs, string name, AlgorithmId[] w, AlgorithmId[] o, ref KnownDifference observed)
    {
        Check(diffs, $"{name} count", w.Length, o.Length);

        for (int i = 0; i < Math.Min(w.Length, o.Length); i++)
            CompareAlgorithm(diffs, $"{name} {i}", w[i], o[i], ref observed);
    }

    private static void CompareAlgorithm(List<string> diffs, string name, AlgorithmId w, AlgorithmId o, ref KnownDifference observed)
    {
        if (w.Oid != o.Oid)
        {
            diffs.Add($"{name}: Windows {w.Oid}, FastCodeSign {o.Oid}");
            return;
        }

        if (w.Parameters.AsSpan().SequenceEqual(o.Parameters) && (w.Parameters == null) == (o.Parameters == null))
            return;

        if (w.Parameters.AsSpan().SequenceEqual(Null) && o.Parameters == null && DigestOids.ContainsKey(w.Oid) && Tolerate(KnownDifference.AbsentDigestParameters, ref observed))
            return;

        diffs.Add($"{name} parameters: Windows {Hex(w.Parameters)}, FastCodeSign {Hex(o.Parameters)}");
    }

    private static bool HasCodeSigningEku(X509Certificate2 certificate)
        => certificate.Extensions.OfType<X509EnhancedKeyUsageExtension>().Any(x => x.EnhancedKeyUsages.Cast<Oid>().Any(o => o.Value == CodeSigningEkuOid));

    private static bool Tolerate(KnownDifference difference, ref KnownDifference observed)
    {
        observed |= difference;
        return KnownDifferences.IsTolerated(difference);
    }

    private static (string Type, byte[]? Value, AlgorithmId Algorithm, byte[] Digest) ReadIndirectData(byte[] content)
    {
        AsnReader outer = new AsnReader(content, AsnEncodingRules.DER);
        AsnReader seq = outer.ReadSequence();
        outer.ThrowIfNotEmpty();

        AsnReader data = seq.ReadSequence();
        string type = data.ReadObjectIdentifier();
        byte[]? value = data.HasData ? data.ReadEncodedValue().ToArray() : null;
        data.ThrowIfNotEmpty();

        AsnReader digestInfo = seq.ReadSequence();
        AlgorithmId algorithm = AlgorithmId.Read(digestInfo);
        byte[] digest = digestInfo.ReadOctetString();
        digestInfo.ThrowIfNotEmpty();
        seq.ThrowIfNotEmpty();
        return (type, value, algorithm, digest);
    }

    private static (byte[]? Flags, byte[] File) ReadPeImageData(byte[] value)
    {
        AsnReader outer = new AsnReader(value, AsnEncodingRules.DER);
        AsnReader seq = outer.ReadSequence();
        outer.ThrowIfNotEmpty();

        byte[]? flags = seq.PeekTag().HasSameClassAndValue(Asn1Tag.PrimitiveBitString) ? seq.ReadEncodedValue().ToArray() : null;
        byte[] file = seq.ReadEncodedValue().ToArray();
        seq.ThrowIfNotEmpty();
        return (flags, file);
    }

    private static void Check<T>(List<string> diffs, string field, T windows, T ours)
    {
        if (!EqualityComparer<T>.Default.Equals(windows, ours))
            diffs.Add($"{field}: Windows {windows}, FastCodeSign {ours}");
    }

    private static void CheckBytes(List<string> diffs, string field, byte[]? windows, byte[]? ours)
    {
        if (!windows.AsSpan().SequenceEqual(ours) || (windows == null) != (ours == null))
            diffs.Add($"{field}: Windows {Hex(windows)}, FastCodeSign {Hex(ours)}");
    }

    private static string Hex(byte[]? data)
    {
        if (data == null)
            return "(absent)";

        return data.Length > 96 ? $"{Convert.ToHexString(data.AsSpan(0, 96))}... ({data.Length} bytes)" : Convert.ToHexString(data);
    }

    internal sealed record AlgorithmId(string Oid, byte[]? Parameters)
    {
        internal static AlgorithmId Read(AsnReader reader)
        {
            AsnReader seq = reader.ReadSequence();
            string oid = seq.ReadObjectIdentifier();
            byte[]? parameters = seq.HasData ? seq.ReadEncodedValue().ToArray() : null;
            seq.ThrowIfNotEmpty();
            return new AlgorithmId(oid, parameters);
        }
    }

    internal sealed record Attribute(string Oid, byte[] Values);

    internal sealed record SignerInfoData(int Version, byte[] SignerIdentifier, AlgorithmId DigestAlgorithm, byte[]? SignedAttributesEncoded, Attribute[] SignedAttributes, AlgorithmId SignatureAlgorithm, byte[] Signature, byte[]? UnsignedAttributes);

    internal sealed record SignedData(string OuterContentType, int Version, AlgorithmId[] DigestAlgorithms, string ContentType, bool ContentWrapped, byte[] Content, byte[]? Certificates, byte[]? Crls, SignerInfoData[] Signers)
    {
        internal static SignedData Read(byte[] encoded)
        {
            // ContentInfo ::= SEQUENCE { contentType, content [0] EXPLICIT SignedData }, with nothing after it
            AsnReader root = new AsnReader(encoded, AsnEncodingRules.DER);
            AsnReader contentInfo = root.ReadSequence();
            root.ThrowIfNotEmpty();

            string outerType = contentInfo.ReadObjectIdentifier();
            if (outerType != SignedDataOid)
                throw new InvalidDataException($"The ContentInfo content type is {outerType}, not signedData.");

            AsnReader explicitSignedData = contentInfo.ReadSequence(new Asn1Tag(TagClass.ContextSpecific, 0, true));
            contentInfo.ThrowIfNotEmpty();
            AsnReader sd = explicitSignedData.ReadSequence();
            explicitSignedData.ThrowIfNotEmpty();

            int version = (int)sd.ReadInteger();

            List<AlgorithmId> digestAlgorithms = [];
            AsnReader set = sd.ReadSetOf(skipSortOrderValidation: true);
            while (set.HasData)
                digestAlgorithms.Add(AlgorithmId.Read(set));

            // EncapsulatedContentInfo: PKCS #7 puts the content directly in [0], CMS wraps it in an OCTET STRING, and a detached signature (Apple's) has none
            AsnReader encap = sd.ReadSequence();
            string contentType = encap.ReadObjectIdentifier();
            bool wrapped = false;
            byte[] content = [];

            if (encap.HasData)
            {
                AsnReader explicitContent = encap.ReadSequence(new Asn1Tag(TagClass.ContextSpecific, 0, true));
                wrapped = explicitContent.PeekTag().HasSameClassAndValue(Asn1Tag.PrimitiveOctetString);
                content = wrapped ? explicitContent.ReadOctetString() : explicitContent.ReadEncodedValue().ToArray();
                explicitContent.ThrowIfNotEmpty();
            }

            encap.ThrowIfNotEmpty();

            byte[]? certificates = null;
            byte[]? crls = null;

            if (sd.PeekTag().HasSameClassAndValue(new Asn1Tag(TagClass.ContextSpecific, 0)))
                certificates = sd.ReadEncodedValue().ToArray();

            if (sd.PeekTag().HasSameClassAndValue(new Asn1Tag(TagClass.ContextSpecific, 1)))
                crls = sd.ReadEncodedValue().ToArray();

            List<SignerInfoData> signers = [];
            AsnReader signerSet = sd.ReadSetOf(skipSortOrderValidation: true);
            while (signerSet.HasData)
                signers.Add(ReadSigner(signerSet));

            sd.ThrowIfNotEmpty();
            return new SignedData(outerType, version, [.. digestAlgorithms], contentType, wrapped, content, certificates, crls, [.. signers]);
        }

        private static SignerInfoData ReadSigner(AsnReader signerSet)
        {
            AsnReader si = signerSet.ReadSequence();
            int version = (int)si.ReadInteger();
            byte[] sid = si.ReadEncodedValue().ToArray();
            AlgorithmId digest = AlgorithmId.Read(si);

            byte[]? signedEncoded = null;
            List<Attribute> signed = [];
            Asn1Tag signedTag = new Asn1Tag(TagClass.ContextSpecific, 0, true);

            if (si.PeekTag().HasSameClassAndValue(signedTag))
            {
                signedEncoded = si.PeekEncodedValue().ToArray();
                AsnReader attrs = si.ReadSetOf(true, signedTag);
                while (attrs.HasData)
                {
                    AsnReader attr = attrs.ReadSequence();
                    signed.Add(new Attribute(attr.ReadObjectIdentifier(), attr.ReadEncodedValue().ToArray()));
                    attr.ThrowIfNotEmpty();
                }
            }

            AlgorithmId signatureAlgorithm = AlgorithmId.Read(si);
            byte[] signature = si.ReadOctetString();
            byte[]? unsigned = si.HasData ? si.ReadEncodedValue().ToArray() : null;
            si.ThrowIfNotEmpty();
            return new SignerInfoData(version, sid, digest, signedEncoded, [.. signed], signatureAlgorithm, signature, unsigned);
        }
    }
}
