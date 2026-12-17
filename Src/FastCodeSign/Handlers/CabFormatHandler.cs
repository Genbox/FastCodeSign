using System.Diagnostics.CodeAnalysis;
using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using Genbox.FastCodeSign.Abstracts;
using Genbox.FastCodeSign.Internal;
using Genbox.FastCodeSign.Internal.Cabinet;
using Genbox.FastCodeSign.Internal.Helpers;
using Genbox.FastCodeSign.Internal.WinPe;
using Genbox.FastCodeSign.Internal.WinPe.Spc;
using Genbox.FastCodeSign.Models;

namespace Genbox.FastCodeSign.Handlers;

/// <summary>
/// Handles Authenticode signatures in Windows cabinet files (cab), as the cabinet SIP signs them: the signature follows the cabinet data, and a record in the
/// per-cabinet reserved area points to it.
/// </summary>
public sealed class CabFormatHandler : IFormatHandler
{
    private const string SpcLinkOid = "1.3.6.1.4.1.311.2.1.28"; // SPC_LINK_OBJID
    private const string CabinetSizeHashOid = "1.3.6.1.4.1.311.2.5.1";

    public int MinValidSize => CabContext.HeaderSize;
    bool IFormatHandler.SupportsNestedSignatures => true;
    public string[] ValidExt => ["cab"];
    public bool IsValidHeader(ReadOnlySpan<byte> data) => data.StartsWith("MSCF"u8);

    IContext IFormatHandler.GetContext(ReadOnlySpan<byte> data) => CabContext.Create(data);

    ReadOnlySpan<byte> IFormatHandler.ExtractSignature(IContext context, ReadOnlySpan<byte> data)
    {
        CabContext obj = (CabContext)context;

        if (!obj.IsSigned)
            return ReadOnlySpan<byte>.Empty;

        ReadOnlySpan<byte> signature = data.Slice((int)obj.SignatureOffset, (int)obj.SignatureSize);
        int length = Asn1Helper.GetAsn1SequenceEncodedLength(signature);

        // Nothing covers the padding after the PKCS #7 structure, so like the PE certificate table, it must be zero
        if (signature[length..].ContainsAnyExcept((byte)0))
            throw new InvalidDataException("The cabinet contains non-zero data after the PKCS#7 signature.");

        return signature[..length];
    }

    // Windows skips reserved1 and the 22 bytes from the reserved area sizes to the signature size, then covers the rest up to the signature. That leaves out
    // cbCFFolder and cbCFData, but takes in the two last reserved bytes of the Authenticode record.
    byte[] IFormatHandler.ComputeHash(IContext context, ReadOnlySpan<byte> data, HashAlgorithmName hashAlgorithm)
    {
        byte[] prepared = CabContext.Prepare((CabContext)context, data);

        using IncrementalHash hasher = IncrementalHash.CreateHash(hashAlgorithm);
        hasher.AppendData(prepared.AsSpan(0, 4));
        hasher.AppendData(prepared.AsSpan(8, CabContext.HeaderSize - 8));
        hasher.AppendData(prepared.AsSpan(CabContext.SignatureRecordOffset + CabContext.SignatureReserveSize - 2));
        return hasher.GetHashAndReset();
    }

    long IFormatHandler.RemoveSignature(IContext context, Span<byte> data)
    {
        byte[] unsigned = CabContext.RemoveSignature((CabContext)context, data);

        unsigned.CopyTo(data);
        data[unsigned.Length..].Clear();
        return data.Length - unsigned.Length;
    }

    void IFormatHandler.WriteSignature(IContext context, IAllocation allocation, Signature signature)
    {
        byte[] encodedCms = (signature.SignedCms ?? throw new InvalidOperationException("The signature has no CMS.")).Encode();
        byte[] prepared = CabContext.Prepare((CabContext)context, allocation.GetReadOnlySpan());

        // The signature is padded to eight bytes, and its size includes the padding
        uint size = checked((uint)encodedCms.Length + Pad((uint)encodedCms.Length, 8));
        WriteUInt32LittleEndian(prepared.AsSpan(CabContext.SignatureRecordOffset + 4), (uint)prepared.Length);
        WriteUInt32LittleEndian(prepared.AsSpan(CabContext.SignatureRecordOffset + 8), size);

        allocation.SetLength(checked((uint)prepared.Length + size));
        Span<byte> data = allocation.GetSpan();
        prepared.CopyTo(data);
        encodedCms.CopyTo(data[prepared.Length..]);
        data[(prepared.Length + encodedCms.Length)..].Clear();
    }

    Signature IFormatHandler.CreateSignature(IContext context, ReadOnlySpan<byte> data, SignOptions signOptions, IFormatOptions? formatOptions, Action<CmsSigner>? configureSigner)
    {
        CabContext obj = (CabContext)context;
        CmsSigner signer = AuthenticodeCms.CreateSigner(signOptions);
        configureSigner?.Invoke(signer);

        byte[] prepared = CabContext.Prepare(obj, data);
        byte[] hash = ((IFormatHandler)this).ComputeHash(context, data, signOptions.HashAlgorithm);

        // Windows links the signature to the cabinet size, which is where the signature starts, with a hash of the CFHEADER cbCabinet field
        SpcLink link = new SpcLink(Moniker: new SpcSerializedObject(PageHashes.ClassId, EncodeCabinetSizeHash(CryptographicOperations.HashData(signOptions.HashAlgorithm, prepared.AsSpan(8, 4)))));
        SpcIndirectDataContent dataContent = new SpcIndirectDataContent(link.Encode(), new Oid(SpcLinkOid), signer.DigestAlgorithm, hash, null);

        return new Signature(AuthenticodeCms.Sign(dataContent, signer, signOptions.Silent), null);
    }

    // The cabinet size hash must match the cabinet, as Windows checks it
    void IFormatHandler.CheckSignedContent(IContext context, ReadOnlySpan<byte> data, SignedCms signedCms)
    {
        byte[] expected;
        HashAlgorithmName hash;

        try
        {
            SpcIndirectDataContent content = SpcIndirectDataContent.Decode(signedCms.ContentInfo.Content);
            if (content.DataType.Value != SpcLinkOid || content.Data == null || SpcLink.Decode(content.Data).Moniker is not SpcSerializedObject moniker || moniker.ClassId != PageHashes.ClassId)
                return;

            expected = DecodeCabinetSizeHash(moniker.SerializedData);
            hash = OidHelper.OidToHashAlgorithm(content.DigestAlgorithm.Value!);
        }
        catch (AsnContentException ex)
        {
            throw new InvalidDataException("The cabinet SpcLink is malformed.", ex);
        }

        if (!expected.AsSpan().SequenceEqual(CryptographicOperations.HashData(hash, data.Slice(8, 4))))
            throw new CryptographicException("The cabinet size hash does not match the file.");
    }

    bool IFormatHandler.ExtractHashFromSignedCms(SignedCms signedCms, [NotNullWhen(true)]out byte[]? digest, out HashAlgorithmName algo)
        => SpcIndirectDataContent.TryGetDigest(signedCms, out digest, out algo);

    // SET { SEQUENCE { type, SET { OCTET STRING hash } } }, as page hashes are serialized
    private static byte[] EncodeCabinetSizeHash(byte[] hash)
    {
        AsnWriter writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSetOf())
        using (writer.PushSequence())
        {
            writer.WriteObjectIdentifier(CabinetSizeHashOid);
            using (writer.PushSetOf())
                writer.WriteOctetString(hash);
        }

        return writer.Encode();
    }

    private static byte[] DecodeCabinetSizeHash(byte[] serialized)
    {
        AsnReader set = new AsnReader(serialized, AsnEncodingRules.DER).ReadSetOf();
        AsnReader attribute = set.ReadSequence();
        string oid = attribute.ReadObjectIdentifier();
        if (oid != CabinetSizeHashOid)
            throw new InvalidDataException($"Unknown cabinet hash type {oid}.");

        AsnReader values = attribute.ReadSetOf();
        byte[] hash = values.ReadOctetString();
        values.ThrowIfNotEmpty();
        attribute.ThrowIfNotEmpty();
        set.ThrowIfNotEmpty();
        return hash;
    }
}
